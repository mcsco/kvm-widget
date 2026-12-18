"""Phase 3.3 safe multi-disk relinking for offline persistent domains.

Invariants enforced:
- Offline-only for persistent domains without managed-save conflicts (rechecked right
  before ``defineXMLFlags`` after all expensive inspections finish).
- Explicit disk targeting by ``<target dev="...">`` and original source identity
  (never assumes ``vda``); rejects explicit ``<backingStore>`` / ``<dataStore>`` /
  ``<slices>`` / ``<encryption>`` disk XML so confirmation and resulting XML never diverge.
- Step-by-step non-recursive ``qemu-img info -U --output=json`` inspection (one layer at
  a time, validating each backing reference BEFORE following it, with cycle detection,
  bounded depth, per-layer corruption checks, and rejection of qcow2 external data files).
- Complete storage exclusivity across ``(st_dev, st_ino)`` and canonical paths covering
  peer active & inactive XML, peer backing chains (on-disk and XML ``<backingStore>``),
  hard links, pool-backed volumes, and peer qcow2 external data files (failing closed on
  any inspection error).
- Deterministic confirmation ``planFingerprint`` covering canonical path, filesystem
  ``(dev, ino, size, mtime_ns)``, format, virtual size, and ordered backing-chain
  identities, plus ``configFingerprint``.
- Never deletes, moves, copies, or modifies permissions on any disk image.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from backend.domains import (
    _domain_state_name,
    _import_libvirt,
    _lookup_domain_by_uuid,
    open_connection,
)
from backend.validation import BackendError, validate_path, validate_uuid
from backend.xml_config import (
    _canonicalize_element,
    check_snapshot_disk_conflict,
    compute_config_fingerprint,
    extract_disks_config,
    find_disk_element,
    mutate_inactive_domain_xml,
    parse_domain_xml,
    read_inactive_domain_xml,
    read_inactive_domain_xml_with_meta,
    validate_config_fingerprint,
)

ALLOWED_RELINK_FORMATS = frozenset({"qcow2", "raw"})
MAX_BACKING_CHAIN_DEPTH = 32
_PLAN_FP_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_URI_SCHEME_RE = re.compile(r"\A[a-zA-Z][a-zA-Z0-9+.-]*:")
QEMU_IMG_TIMEOUT_SECONDS = 10.0


def _check_managed_save(dom: Any, libvirt_mod: Any) -> tuple[bool, str | None]:
    no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1))
    try:
        return bool(dom.hasManagedSaveImage(0)), None
    except Exception as exc:
        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
        if err_code == no_support:
            return False, None
        return False, f"Unable to verify managed-save state: {exc}"


def compute_relink_plan_fingerprint(
    *,
    domain_uuid: str,
    target_dev: str,
    original_source: str,
    image_info: dict[str, Any],
    config_fingerprint: str,
) -> str:
    """Compute a deterministic SHA-256 fingerprint binding confirmation to the exact image & backing chain."""
    h = hashlib.sha256()

    def _feed(val: Any) -> None:
        h.update(str(val).encode("utf-8"))
        h.update(b"\x00")

    _feed(domain_uuid.lower())
    _feed(target_dev)
    _feed(original_source)
    _feed(config_fingerprint)
    _feed(image_info["canonicalPath"])
    _feed(image_info["dev"])
    _feed(image_info["ino"])
    _feed(image_info["sizeBytes"])
    _feed(image_info["mtimeNs"])
    _feed(image_info["format"])
    _feed(image_info["virtualSizeBytes"])

    chain = image_info.get("backingChain") or []
    _feed(len(chain))
    for layer in chain:
        _feed(layer.get("lookupPath") or layer["path"])
        _feed(layer["path"])
        _feed(layer["dev"])
        _feed(layer["ino"])
        _feed(layer["sizeBytes"])
        _feed(layer["mtimeNs"])
        _feed(layer["format"])
        _feed(layer["virtualSizeBytes"])

    return h.hexdigest()


def _verify_plan_file_identities_unchanged(
    clean_new_path: str,
    image_info: dict[str, Any],
) -> None:
    """Lightweight final stat/realpath recheck on the replacement image and every backing layer.

    Detects in-place file replacement, truncation, modification, or symlink retargeting
    that occurs during or after expensive peer dependency inspection.
    """
    try:
        current_top_canon = os.path.realpath(clean_new_path, strict=True)
    except OSError as exc:
        raise BackendError(
            "PLAN_CHANGED",
            f"Replacement image '{clean_new_path}' could not be re-verified before commit: {exc}",
            details={"path": clean_new_path},
        ) from exc
    if current_top_canon != image_info["canonicalPath"]:
        raise BackendError(
            "PLAN_CHANGED",
            "Replacement image path target changed on disk before commit. Review the updated plan and retry.",
            details={"expected": image_info["canonicalPath"], "actual": current_top_canon},
        )

    layers_to_verify: list[dict[str, Any]] = [
        {
            "lookupPath": image_info["canonicalPath"],
            "path": image_info["canonicalPath"],
            "dev": image_info["dev"],
            "ino": image_info["ino"],
            "sizeBytes": image_info["sizeBytes"],
            "mtimeNs": image_info["mtimeNs"],
        },
        *(image_info.get("backingChain") or []),
    ]

    for layer in layers_to_verify:
        lookup = str(layer.get("lookupPath") or layer["path"])
        expected_canon = str(layer["path"])
        try:
            actual_canon = os.path.realpath(lookup, strict=True)
            st = os.stat(actual_canon)
        except OSError as exc:
            raise BackendError(
                "PLAN_CHANGED",
                f"Disk image layer '{lookup}' became unavailable before commit: {exc}",
                details={"path": lookup},
            ) from exc

        if (
            not stat.S_ISREG(st.st_mode)
            or not os.access(actual_canon, os.R_OK)
            or actual_canon != expected_canon
            or int(st.st_dev) != int(layer["dev"])
            or int(st.st_ino) != int(layer["ino"])
            or int(st.st_size) != int(layer["sizeBytes"])
            or int(st.st_mtime_ns) != int(layer["mtimeNs"])
        ):
            raise BackendError(
                "PLAN_CHANGED",
                (
                    f"Image layer '{lookup}' changed on disk since the relink plan was reviewed. "
                    "Refresh and review the updated plan before retrying."
                ),
                details={"path": lookup, "expectedCanonical": expected_canon, "actualCanonical": actual_canon},
            )


def _validate_plan_fingerprint(value: Any) -> str:
    if not isinstance(value, str) or _PLAN_FP_RE.fullmatch(value) is None:
        raise BackendError(
            "INVALID_FINGERPRINT",
            "A valid relink plan fingerprint is required to confirm disk relinking.",
        )
    return value


def _check_traversal_warnings(path_str: str) -> list[str]:
    """Read-only diagnostic checking parent directory traversal & file read bits (never chmods)."""
    warnings: list[str] = []
    try:
        p = Path(path_str)
        st = p.stat()
        if (st.st_mode & stat.S_IROTH) == 0 and (st.st_mode & stat.S_IRGRP) == 0:
            warnings.append(
                "Replacement image is owner-readable only; ensure the host QEMU service account can read it."
            )
        restricted_parents: list[str] = []
        for parent in p.parents:
            if str(parent) == "/":
                break
            try:
                pst = parent.stat()
                if (pst.st_mode & stat.S_IXOTH) == 0 and (pst.st_mode & stat.S_IXGRP) == 0:
                    restricted_parents.append(str(parent))
            except OSError:
                break
        if restricted_parents:
            warnings.append(
                f"Parent directory '{restricted_parents[0]}' lacks group/other traverse permission; "
                "QEMU may require ACLs or a dedicated VM storage directory to access this image."
            )
    except OSError:
        pass
    return warnings


def _run_qemu_img_single_json(path_str: str) -> dict[str, Any]:
    """Inspect exactly ONE image via ``qemu-img info -U --output=json`` (never uses ``--backing-chain``)."""
    binary = shutil.which("qemu-img")
    if binary is None:
        raise BackendError(
            "TOOL_MISSING",
            "qemu-img is required to inspect replacement disk images.",
        )
    try:
        proc = subprocess.run(
            [binary, "info", "-U", "--output=json", path_str],
            capture_output=True,
            text=True,
            timeout=QEMU_IMG_TIMEOUT_SECONDS,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise BackendError(
            "IMAGE_INSPECTION_FAILED",
            f"qemu-img timed out while inspecting disk image ({QEMU_IMG_TIMEOUT_SECONDS:g}s).",
        ) from exc
    except OSError as exc:
        raise BackendError(
            "IMAGE_INSPECTION_FAILED",
            f"Unable to execute qemu-img: {exc}",
        ) from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip() or f"exit status {proc.returncode}"
        raise BackendError(
            "IMAGE_INSPECTION_FAILED",
            f"qemu-img rejected or could not inspect the disk image: {detail}",
        )
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise BackendError(
            "IMAGE_INSPECTION_FAILED",
            f"qemu-img returned invalid JSON output: {exc}",
        ) from exc
    if not isinstance(parsed, dict):
        raise BackendError("IMAGE_INSPECTION_FAILED", "Unexpected qemu-img single-image JSON payload.")
    return parsed


def _extract_external_data_file(info: dict[str, Any], image_lookup_path: str) -> str | None:
    """Return resolved external qcow2 data-file lookup path (relative to ``image_lookup_path``) if present.

    Never applies lexical ``os.path.normpath()`` so ``symlink/..`` segments traverse the filesystem
    identically to QEMU.
    """
    fmt_specific = info.get("format-specific")
    if isinstance(fmt_specific, dict):
        fmt_data = fmt_specific.get("data")
        if isinstance(fmt_data, dict):
            df = fmt_data.get("data-file")
            if isinstance(df, str) and df != "":
                if _URI_SCHEME_RE.match(df):
                    return df
                if os.path.isabs(df):
                    return df
                return os.path.join(os.path.dirname(image_lookup_path), df)
    children = info.get("children")
    if isinstance(children, list):
        for child in children:
            if isinstance(child, dict) and child.get("name") == "data-file":
                cinfo = child.get("info")
                if isinstance(cinfo, dict):
                    fn = cinfo.get("filename")
                    if isinstance(fn, str) and fn != "":
                        if _URI_SCHEME_RE.match(fn):
                            return fn
                        if os.path.isabs(fn):
                            return fn
                        return os.path.join(os.path.dirname(image_lookup_path), fn)
    return None


def _paths_resolve_same_file(path_a: str, path_b: str) -> bool:
    """Compare two filesystem paths by resolved canonical path and ``(st_dev, st_ino)`` when present."""
    canon_a = os.path.realpath(path_a)
    canon_b = os.path.realpath(path_b)
    if canon_a != canon_b:
        return False
    try:
        st_a = os.stat(path_a)
        st_b = os.stat(path_b)
        return (int(st_a.st_dev), int(st_a.st_ino)) == (int(st_b.st_dev), int(st_b.st_ino))
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _resolve_next_backing_path(
    current_lookup_path: str,
    backing_raw: str,
    *,
    full_backing_raw: str | None = None,
) -> str:
    """Validate and resolve a local backing reference relative to ``current_lookup_path`` (matching QEMU).

    Preserves leading/trailing spaces and ``symlink/..`` segments (never lexically collapsing ``..``
    before symlink traversal), and cross-checks resolved filesystem identity against QEMU's
    ``full-backing-filename`` when present.
    """
    if not isinstance(backing_raw, str) or backing_raw == "" or "\x00" in backing_raw or "\n" in backing_raw or "\r" in backing_raw:
        raise BackendError("UNSAFE_BACKING_CHAIN", "Backing file reference contains illegal characters.")
    if _URI_SCHEME_RE.match(backing_raw):
        raise BackendError(
            "UNSAFE_BACKING_CHAIN",
            f"Image references a non-local backing URI ('{backing_raw}'); rejected before following.",
            details={"backing": backing_raw},
        )
    if os.path.isabs(backing_raw):
        resolved = backing_raw
    else:
        resolved = os.path.join(os.path.dirname(current_lookup_path), backing_raw)

    if isinstance(full_backing_raw, str) and full_backing_raw != "":
        if _URI_SCHEME_RE.match(full_backing_raw):
            raise BackendError(
                "UNSAFE_BACKING_CHAIN",
                f"Image references a non-local backing URI ('{full_backing_raw}'); rejected before following.",
                details={"backing": full_backing_raw},
            )
        if not _paths_resolve_same_file(resolved, full_backing_raw):
            raise BackendError(
                "UNSAFE_BACKING_CHAIN",
                (
                    f"Ambiguous backing-file resolution for '{current_lookup_path}': "
                    f"expected '{os.path.realpath(resolved)}' but QEMU reported '{os.path.realpath(full_backing_raw)}'."
                ),
                details={
                    "path": current_lookup_path,
                    "expected": os.path.realpath(resolved),
                    "qemuReported": os.path.realpath(full_backing_raw),
                },
            )
    return resolved


def _stat_regular_readable(path_str: str, *, is_backing: bool = False) -> tuple[str, os.stat_result, bool]:
    """Stat and verify a local regular readable file, returning ``(canonical, stat_result, is_symlink)``."""
    not_found_code = "BACKING_FILE_MISSING" if is_backing else "FILE_NOT_FOUND"
    unreadable_code = "BACKING_FILE_MISSING" if is_backing else "FILE_UNREADABLE"
    invalid_code = "BACKING_FILE_MISSING" if is_backing else "INVALID_IMAGE"
    label = "Backing file" if is_backing else "Replacement disk image"

    try:
        lstat_res = os.lstat(path_str)
    except FileNotFoundError as exc:
        raise BackendError(not_found_code, f"{label} does not exist: '{path_str}'.", details={"path": path_str}) from exc
    except OSError as exc:
        raise BackendError(unreadable_code, f"Cannot inspect {label.lower()} '{path_str}': {exc}", details={"path": path_str}) from exc

    is_symlink = stat.S_ISLNK(lstat_res.st_mode)
    canonical = os.path.realpath(path_str)
    try:
        st = os.stat(canonical)
    except FileNotFoundError as exc:
        raise BackendError(not_found_code, f"{label} target does not exist: '{canonical}'.", details={"path": canonical}) from exc
    except OSError as exc:
        raise BackendError(unreadable_code, f"Cannot access {label.lower()} '{canonical}': {exc}", details={"path": canonical}) from exc

    if not stat.S_ISREG(st.st_mode):
        raise BackendError(invalid_code, f"{label} must be a regular disk image file: '{canonical}'.", details={"path": canonical})
    if not os.access(canonical, os.R_OK):
        raise BackendError(unreadable_code, f"{label} is not readable by the current user: '{canonical}'.", details={"path": canonical})

    return canonical, st, is_symlink


def inspect_replacement_image(
    new_path: Any,
    *,
    expected_driver_type: str | None = None,
) -> dict[str, Any]:
    """Validate a replacement disk file and its complete backing chain one image at a time."""
    clean_path = validate_path(new_path, must_be_absolute=True)
    if _URI_SCHEME_RE.match(clean_path):
        raise BackendError("INVALID_PATH", f"Replacement disk path must be a local file: '{clean_path}'.")

    warnings: list[str] = []
    visited_devinos: set[tuple[int, int]] = set()
    layers: list[dict[str, Any]] = []

    current_path = clean_path
    expected_layer_fmt: str | None = None

    for depth in range(MAX_BACKING_CHAIN_DEPTH + 1):
        if depth >= MAX_BACKING_CHAIN_DEPTH:
            raise BackendError(
                "UNSAFE_BACKING_CHAIN",
                f"Backing chain exceeds maximum supported depth ({MAX_BACKING_CHAIN_DEPTH}).",
                details={"path": clean_path},
            )

        is_backing = depth > 0
        canonical, st, is_symlink = _stat_regular_readable(current_path, is_backing=is_backing)
        devino = (int(st.st_dev), int(st.st_ino))
        if devino in visited_devinos:
            raise BackendError(
                "UNSAFE_BACKING_CHAIN",
                f"Backing chain contains a cycle referencing '{canonical}'.",
                details={"path": canonical},
            )
        visited_devinos.add(devino)

        # Depth 0 is written to libvirt XML as `canonical`, so QEMU opens `canonical` directly.
        # Depth >= 1 is opened by QEMU via `current_path` (lookup path), NOT `realpath`!
        lookup_path = canonical if depth == 0 else current_path

        if depth == 0:
            if is_symlink and canonical != clean_path:
                warnings.append(
                    f"Selected path is a symlink resolving to '{canonical}'; relinking will use the resolved path."
                )
            warnings.extend(_check_traversal_warnings(canonical))

        info = _run_qemu_img_single_json(lookup_path)
        detected_format = str(info.get("format") or "").strip().lower()
        if detected_format not in ALLOWED_RELINK_FORMATS:
            code = "UNSAFE_BACKING_CHAIN" if is_backing else "UNSUPPORTED_IMAGE_FORMAT"
            raise BackendError(
                code,
                (
                    f"{'Backing image' if is_backing else 'Replacement image'} format "
                    f"'{detected_format or 'unknown'}' is not supported for relinking "
                    f"(supported: {', '.join(sorted(ALLOWED_RELINK_FORMATS))})."
                ),
                details={"format": detected_format, "path": canonical},
            )

        if expected_layer_fmt is not None and detected_format != expected_layer_fmt:
            raise BackendError(
                "UNSAFE_BACKING_CHAIN",
                (
                    f"Backing image '{canonical}' format ('{detected_format}') does not match "
                    f"parent's declared backing format ('{expected_layer_fmt}')."
                ),
                details={"path": canonical, "expected": expected_layer_fmt, "detected": detected_format},
            )

        # Reject corrupt images on EVERY layer
        fmt_specific = info.get("format-specific") or {}
        if isinstance(fmt_specific, dict):
            fmt_data = fmt_specific.get("data") or {}
            if isinstance(fmt_data, dict) and fmt_data.get("corrupt") is True:
                raise BackendError(
                    "CORRUPT_IMAGE",
                    f"{'Backing image' if is_backing else 'Replacement image'} '{canonical}' is flagged as corrupt by qemu-img.",
                    details={"path": canonical},
                )

        # Reject qcow2 external data files on EVERY layer until ownership can be established safely
        ext_data_file = _extract_external_data_file(info, lookup_path)
        if ext_data_file is not None:
            raise BackendError(
                "UNSUPPORTED_IMAGE_DATA_FILE",
                (
                    f"Image '{canonical}' uses an external qcow2 data file ('{ext_data_file}'), "
                    "which is not supported for relinking; manage this disk in virt-manager."
                ),
                details={"path": canonical, "dataFile": ext_data_file},
            )

        if depth == 0 and expected_driver_type:
            exp_fmt = expected_driver_type.strip().lower()
            if exp_fmt and exp_fmt != detected_format:
                raise BackendError(
                    "IMAGE_FORMAT_MISMATCH",
                    (
                        f"Replacement image format ('{detected_format}') does not match the disk's configured "
                        f"driver format ('{exp_fmt}'). Convert the image or change disk format in virt-manager."
                    ),
                    details={"expectedFormat": exp_fmt, "detectedFormat": detected_format},
                )

        layers.append(
            {
                "lookupPath": lookup_path,
                "path": canonical,
                "dev": devino[0],
                "ino": devino[1],
                "sizeBytes": int(st.st_size),
                "mtimeNs": int(st.st_mtime_ns),
                "format": detected_format,
                "virtualSizeBytes": int(info.get("virtual-size") or 0),
                "actualSizeBytes": int(info.get("actual-size") or 0),
            }
        )

        # Validate backing reference BEFORE following it (preserve whitespace verbatim!)
        raw_backing = info.get("backing-filename")
        full_backing = info.get("full-backing-filename")
        if not isinstance(raw_backing, str) or raw_backing == "":
            raw_backing = full_backing if isinstance(full_backing, str) and full_backing != "" else ""
        if not raw_backing:
            break

        if depth == 0 and is_symlink and not os.path.isabs(raw_backing) and os.path.dirname(clean_path) != os.path.dirname(canonical):
            raise BackendError(
                "UNSAFE_BACKING_CHAIN",
                (
                    f"Selected symlink '{clean_path}' resolves into a different directory ('{canonical}') "
                    f"and uses a relative backing reference ('{raw_backing}'). Select the canonical image path directly."
                ),
                details={"path": clean_path, "canonical": canonical, "backing": raw_backing},
            )

        next_path = _resolve_next_backing_path(
            lookup_path,
            raw_backing,
            full_backing_raw=full_backing if isinstance(full_backing, str) else None,
        )
        backing_fmt = str(info.get("backing-filename-format") or "").strip().lower()
        if not backing_fmt:
            raise BackendError(
                "UNSAFE_BACKING_CHAIN",
                (
                    f"Image '{lookup_path}' references backing file '{raw_backing}' without an explicit "
                    "backing format; rejected for safety."
                ),
                details={"path": lookup_path, "backing": raw_backing},
            )
        if backing_fmt not in ALLOWED_RELINK_FORMATS:
            raise BackendError(
                "UNSAFE_BACKING_CHAIN",
                f"Image '{lookup_path}' declares unsupported backing format '{backing_fmt}'.",
                details={"path": lookup_path, "backing": raw_backing, "format": backing_fmt},
            )

        current_path = next_path
        expected_layer_fmt = backing_fmt

    top = layers[0]
    backing_chain = layers[1:]
    if backing_chain:
        warnings.append(
            f"Image depends on {len(backing_chain)} backing file(s): "
            + ", ".join(b["path"] for b in backing_chain)
        )

    return {
        "requestedPath": clean_path,
        "canonicalPath": top["path"],
        "dev": top["dev"],
        "ino": top["ino"],
        "sizeBytes": top["sizeBytes"],
        "mtimeNs": top["mtimeNs"],
        "format": top["format"],
        "virtualSizeBytes": top["virtualSizeBytes"],
        "actualSizeBytes": top["actualSizeBytes"],
        "backingChain": backing_chain,
        "warnings": warnings,
    }


def _file_identity_for_existing_path(
    path_str: str,
    *,
    fail_on_access_error: bool = False,
    context: str = "",
) -> tuple[str, tuple[int, int] | None]:
    """Return ``(canonical_path, (st_dev, st_ino) | None)`` via filesystem symlink resolution."""
    canonical = os.path.realpath(path_str)
    try:
        st = os.stat(canonical)
        return canonical, (int(st.st_dev), int(st.st_ino))
    except FileNotFoundError:
        return canonical, None
    except OSError as exc:
        if fail_on_access_error:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Unable to stat '{canonical}'{f' ({context})' if context else ''}: {exc}",
            ) from exc
        return canonical, None


def _collect_xml_data_store_paths(parent_el: ET.Element, conn: Any, *, context: str) -> list[str]:
    """Extract all external data-store paths from XML ``<dataStore>`` elements under ``parent_el``.

    Covers primary ``<disk><source><dataStore>``, direct ``<disk><dataStore>``, nested
    ``<backingStore><source><dataStore>``, and snapshot XML disk elements. Fails closed
    with ``DEPENDENCY_CHECK_FAILED`` on any unresolved or non-local data store.
    """
    paths: list[str] = []
    for ds_el in parent_el.findall(".//dataStore"):
        ds_type = (ds_el.attrib.get("type") or "").strip().lower()
        src = ds_el.find("source")
        if src is None:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"XML <dataStore> in {context} has no <source> element; cannot prove storage exclusivity.",
            )
        if "file" in src.attrib and src.attrib["file"] != "":
            paths.append(src.attrib["file"])
        elif "dev" in src.attrib and src.attrib["dev"] != "":
            paths.append(src.attrib["dev"])
        elif "pool" in src.attrib and "volume" in src.attrib:
            pool_name = src.attrib["pool"]
            vol_name = src.attrib["volume"]
            try:
                pool = conn.storagePoolLookupByName(pool_name)
                vol = pool.storageVolLookupByName(vol_name)
                vpath = vol.path()
            except Exception as exc:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to resolve XML <dataStore> volume '{pool_name}/{vol_name}' in {context}: {exc}",
                ) from exc
            if not vpath:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"XML <dataStore> volume '{pool_name}/{vol_name}' in {context} resolved to an empty path.",
                )
            paths.append(vpath)
        else:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                (
                    f"XML <dataStore type='{ds_type or 'unknown'}'> in {context} cannot be resolved "
                    "to a local path; cannot prove storage exclusivity."
                ),
            )
    return paths


def _collect_xml_nvram_paths(domain_root: ET.Element, conn: Any, *, context: str) -> list[str]:
    """Extract guest UEFI NVRAM storage paths from ``<os><nvram>`` (text and nested ``<source>`` forms).

    Fails closed on unresolved local file/block/volume NVRAM references.
    """
    os_el = domain_root.find("os")
    if os_el is None:
        return []
    nvram_el = os_el.find("nvram")
    if nvram_el is None:
        return []

    nvram_type = (nvram_el.attrib.get("type") or "").strip().lower()
    src_el = nvram_el.find("source")
    if src_el is not None:
        if "file" in src_el.attrib and src_el.attrib["file"] != "":
            return [src_el.attrib["file"]]
        if "dev" in src_el.attrib and src_el.attrib["dev"] != "":
            return [src_el.attrib["dev"]]
        if "pool" in src_el.attrib and "volume" in src_el.attrib:
            pool_name = src_el.attrib["pool"]
            vol_name = src_el.attrib["volume"]
            try:
                pool = conn.storagePoolLookupByName(pool_name)
                vol = pool.storageVolLookupByName(vol_name)
                vpath = vol.path()
            except Exception as exc:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to resolve UEFI NVRAM volume '{pool_name}/{vol_name}' in {context}: {exc}",
                ) from exc
            if not vpath:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"UEFI NVRAM volume '{pool_name}/{vol_name}' in {context} resolved to an empty path.",
                )
            return [vpath]
        if nvram_type in ("", "file", "block", "volume"):
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Unable to resolve <os><nvram><source> in {context}; cannot prove storage exclusivity.",
            )
        return []

    raw_text = (nvram_el.text or "").strip("\r\n")
    if raw_text and raw_text.strip() != "":
        return [raw_text]
    return []


def _collect_xml_backing_store_paths(disk_el: ET.Element, conn: Any) -> list[str]:
    """Extract all file/volume paths declared in nested ``<backingStore>`` XML elements.

    Fails closed if XML ``<backingStore>`` depth exceeds ``MAX_BACKING_CHAIN_DEPTH``.
    """
    paths: list[str] = []
    bs = disk_el.find("backingStore")
    depth = 0
    while bs is not None:
        if depth >= MAX_BACKING_CHAIN_DEPTH:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Peer XML <backingStore> chain exceeds maximum inspection depth ({MAX_BACKING_CHAIN_DEPTH}); cannot prove exclusivity.",
            )
        depth += 1
        src = bs.find("source")
        if src is not None:
            if "file" in src.attrib and src.attrib["file"] != "":
                paths.append(src.attrib["file"])
            elif "dev" in src.attrib and src.attrib["dev"] != "":
                paths.append(src.attrib["dev"])
            elif "pool" in src.attrib and "volume" in src.attrib:
                pool_name = src.attrib["pool"]
                vol_name = src.attrib["volume"]
                try:
                    pool = conn.storagePoolLookupByName(pool_name)
                    vol = pool.storageVolLookupByName(vol_name)
                    vpath = vol.path()
                    if vpath:
                        paths.append(vpath)
                except Exception as exc:
                    raise BackendError(
                        "DEPENDENCY_CHECK_FAILED",
                        f"Unable to resolve peer backingStore volume '{pool_name}/{vol_name}': {exc}",
                    ) from exc
        bs = bs.find("backingStore")
    return paths


_KNOWN_LIBVIRT_VOL_FORMATS = frozenset(
    {"raw", "qcow2", "qed", "vmdk", "vdi", "vpc", "bochs", "iso"}
)


def _inspect_unreadable_peer_via_libvirt(
    conn: Any,
    canonical: str,
    *,
    peer_name: str,
    peer_target: str,
    allow_unreadable_qcow2: bool = False,
) -> tuple[str | None, list[str]]:
    """Inspect a root/qemu-owned (e.g. 0600) peer disk through libvirt's own storage volume metadata.

    Returns ``(backing_path_or_none, external_data_paths)``. Fails closed with
    ``DEPENDENCY_CHECK_FAILED`` whenever the file is not tracked as a libvirt storage volume,
    its format/backing metadata cannot be established safely, or ``allow_unreadable_qcow2`` is
    ``False`` and the volume is not guaranteed to be a format without external data-file headers
    (such as ``raw``).
    """
    if conn is None:
        raise BackendError(
            "DEPENDENCY_CHECK_FAILED",
            f"Cannot read peer disk '{canonical}' on VM '{peer_name}' ({peer_target}) to verify backing dependencies.",
        )

    vol: Any = None
    try:
        vol = conn.storageVolLookupByPath(canonical)
    except Exception:
        # Try refreshing active directory pools that contain canonical's parent directory
        try:
            parent_dir = os.path.dirname(canonical)
            for p_obj in conn.listAllStoragePools(0):
                try:
                    if not bool(p_obj.isActive()):
                        continue
                    proot = ET.fromstring(str(p_obj.XMLDesc(0)))
                    tp_el = proot.find("./target/path")
                    if tp_el is None or not tp_el.text:
                        continue
                    tp_canon = os.path.realpath(tp_el.text, strict=True)
                    if parent_dir == tp_canon or parent_dir.startswith(tp_canon.rstrip("/") + "/"):
                        p_obj.refresh(0)
                except Exception:
                    continue
            vol = conn.storageVolLookupByPath(canonical)
        except Exception:
            vol = None

    if vol is None:
        raise BackendError(
            "DEPENDENCY_CHECK_FAILED",
            (
                f"Cannot read peer disk '{canonical}' on VM '{peer_name}' ({peer_target}) directly "
                "or via libvirt storage volume lookup to verify backing dependencies."
            ),
        )

    try:
        vxml = str(vol.XMLDesc(0))
        vroot = ET.fromstring(vxml)
    except Exception as exc:
        raise BackendError(
            "DEPENDENCY_CHECK_FAILED",
            f"Unable to read libvirt volume metadata for peer disk '{canonical}' on VM '{peer_name}' ({peer_target}): {exc}",
        ) from exc

    fmt_el = vroot.find("./target/format")
    det_fmt = str(fmt_el.attrib.get("type") or "").strip().lower() if fmt_el is not None else ""
    if det_fmt not in _KNOWN_LIBVIRT_VOL_FORMATS:
        raise BackendError(
            "DEPENDENCY_CHECK_FAILED",
            (
                f"Libvirt volume metadata for peer disk '{canonical}' on VM '{peer_name}' ({peer_target}) "
                f"has unsupported or missing format ('{det_fmt}'); cannot prove storage exclusivity."
            ),
        )

    # Absence of <dataStore> in libvirt storage volume XML does NOT prove that a qcow2 (or other
    # container format) header lacks an external data_file. When attaching an existing image
    # (relinking) or stopping a pool, require a directly readable header unless format is raw/iso.
    if not allow_unreadable_qcow2 and det_fmt not in ("raw", "iso"):
        raise BackendError(
            "DEPENDENCY_CHECK_FAILED",
            (
                f"Cannot read header of peer {det_fmt} disk '{canonical}' on VM '{peer_name}' ({peer_target}); "
                "libvirt volume metadata alone cannot prove absence of external data-file dependencies."
            ),
        )

    ext_data_paths: list[str] = []
    for ds_el in vroot.findall(".//dataStore"):
        src_el = ds_el.find("source")
        ds_path = ""
        if src_el is not None:
            ds_path = str(src_el.attrib.get("file") or src_el.attrib.get("dev") or "").strip()
        if not ds_path:
            p_el = ds_el.find("path")
            if p_el is not None and p_el.text:
                ds_path = p_el.text
        if not ds_path:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Peer volume '{canonical}' on VM '{peer_name}' ({peer_target}) declares an unresolvable <dataStore>.",
            )
        if _URI_SCHEME_RE.match(ds_path):
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Peer volume '{canonical}' on VM '{peer_name}' ({peer_target}) uses non-local <dataStore> '{ds_path}'.",
            )
        ext_data_paths.append(ds_path)

    backing_path: str | None = None
    bs_el = vroot.find("backingStore")
    if bs_el is not None:
        bp_el = bs_el.find("path")
        if bp_el is not None and bp_el.text:
            raw_bp = bp_el.text
            if _URI_SCHEME_RE.match(raw_bp):
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    (
                        f"Peer volume '{canonical}' on VM '{peer_name}' ({peer_target}) references non-local "
                        f"backing URI ('{raw_bp}'); cannot prove storage exclusivity."
                    ),
                )
            backing_path = raw_bp
        else:
            meaningful_children = [
                ch for ch in list(bs_el) if ch.tag not in ("permissions", "timestamps")
            ]
            if meaningful_children:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    (
                        f"Peer volume '{canonical}' on VM '{peer_name}' ({peer_target}) declares <backingStore> "
                        "without a resolvable local <path>; cannot prove storage exclusivity."
                    ),
                )

    return backing_path, ext_data_paths


def _collect_peer_on_disk_chain(
    top_lookup_path: str,
    peer_name: str,
    peer_target: str,
    *,
    conn: Any = None,
    allow_libvirt_unreadable_qcow2: bool = False,
) -> tuple[list[tuple[str, tuple[int, int] | None]], list[tuple[str, tuple[int, int] | None]]]:
    """Inspect a peer's existing local image step-by-step using QEMU lookup paths.

    Returns ``(backing_deps, external_data_deps)`` so callers can distinguish read-only
    backing files from writable external qcow2 data files. Fails closed on depth limit
    overflow, backing cycles, unreadable layers, or uninspectable non-local URIs.
    """
    cur_lookup = top_lookup_path
    try:
        st0 = os.stat(cur_lookup)
    except FileNotFoundError:
        return [], []
    except OSError as exc:
        raise BackendError(
            "DEPENDENCY_CHECK_FAILED",
            f"Unable to stat peer disk '{cur_lookup}' on VM '{peer_name}' ({peer_target}): {exc}",
        ) from exc
    if not stat.S_ISREG(st0.st_mode):
        return [], []

    backing_deps: list[tuple[str, tuple[int, int] | None]] = []
    external_data_deps: list[tuple[str, tuple[int, int] | None]] = []
    visited: set[tuple[int, int]] = set()

    for depth in range(MAX_BACKING_CHAIN_DEPTH + 1):
        if depth >= MAX_BACKING_CHAIN_DEPTH:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                (
                    f"Backing chain of VM '{peer_name}' ({peer_target}) exceeds maximum "
                    f"inspection depth ({MAX_BACKING_CHAIN_DEPTH}); cannot prove storage exclusivity."
                ),
            )

        canonical, devino = _file_identity_for_existing_path(
            cur_lookup,
            fail_on_access_error=True,
            context=f"VM '{peer_name}' ({peer_target})",
        )
        if devino is None:
            if depth == 0:
                return backing_deps, external_data_deps
            backing_deps.append((canonical, None))
            break
        if devino in visited:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                (
                    f"Backing chain of VM '{peer_name}' ({peer_target}) contains a cycle "
                    f"referencing '{canonical}'; cannot prove storage exclusivity."
                ),
            )
        visited.add(devino)

        if depth > 0:
            backing_deps.append((canonical, devino))

        if not os.access(canonical, os.R_OK):
            lv_backing, lv_ext_data = _inspect_unreadable_peer_via_libvirt(
                conn,
                canonical,
                peer_name=peer_name,
                peer_target=peer_target,
                allow_unreadable_qcow2=allow_libvirt_unreadable_qcow2,
            )
            for ds_p in lv_ext_data:
                external_data_deps.append(
                    _file_identity_for_existing_path(
                        ds_p,
                        fail_on_access_error=True,
                        context=f"VM '{peer_name}' ({peer_target}) dataStore",
                    )
                )
            if not lv_backing:
                break
            cur_lookup = (
                lv_backing
                if os.path.isabs(lv_backing)
                else os.path.join(os.path.dirname(cur_lookup), lv_backing)
            )
            continue

        try:
            info = _run_qemu_img_single_json(cur_lookup)
        except BackendError as exc:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Unable to inspect backing dependencies of peer disk '{cur_lookup}' on VM '{peer_name}' ({peer_target}): {exc.message}",
            ) from exc

        ext_df = _extract_external_data_file(info, cur_lookup)
        if ext_df is not None:
            if _URI_SCHEME_RE.match(ext_df):
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    (
                        f"Peer disk '{cur_lookup}' on VM '{peer_name}' ({peer_target}) uses a non-local "
                        f"external data file ('{ext_df}'); cannot prove storage exclusivity."
                    ),
                )
            external_data_deps.append(
                _file_identity_for_existing_path(
                    ext_df,
                    fail_on_access_error=True,
                    context=f"VM '{peer_name}' ({peer_target}) data-file",
                )
            )

        raw_backing = info.get("backing-filename")
        full_backing = info.get("full-backing-filename")
        if not isinstance(raw_backing, str) or raw_backing == "":
            raw_backing = full_backing if isinstance(full_backing, str) and full_backing != "" else ""
        if not raw_backing:
            break
        if _URI_SCHEME_RE.match(raw_backing):
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                (
                    f"Peer disk '{cur_lookup}' on VM '{peer_name}' ({peer_target}) references a non-local "
                    f"backing URI ('{raw_backing}'); cannot prove storage exclusivity."
                ),
            )
        next_lookup = (
            raw_backing
            if os.path.isabs(raw_backing)
            else os.path.join(os.path.dirname(cur_lookup), raw_backing)
        )
        if isinstance(full_backing, str) and full_backing != "":
            if _URI_SCHEME_RE.match(full_backing):
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    (
                        f"Peer disk '{cur_lookup}' on VM '{peer_name}' ({peer_target}) references a non-local "
                        f"backing URI ('{full_backing}'); cannot prove storage exclusivity."
                    ),
                )
            if not _paths_resolve_same_file(next_lookup, full_backing):
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    (
                        f"Ambiguous peer backing-file resolution on VM '{peer_name}' ({peer_target}): "
                        f"expected '{os.path.realpath(next_lookup)}' but QEMU reported '{os.path.realpath(full_backing)}'."
                    ),
                )
        cur_lookup = next_lookup

    return backing_deps, external_data_deps


def _check_replacement_exclusivity(
    conn: Any,
    libvirt_mod: Any,
    *,
    domain_uuid: str,
    target_dev: str,
    image_info: dict[str, Any],
) -> None:
    """Ensure replacement image and its backing chain do not conflict with any peer VM or other disk.

    Checks canonical paths AND ``(st_dev, st_ino)`` identities across peer active XML,
    peer inactive XML, pool-backed volumes, peer XML ``<backingStore>`` chains, on-disk
    qcow2 backing chains, peer snapshots (including their on-disk backing chains), hard links,
    and writable qcow2 external data files across every replacement layer. Fails closed on error.
    """
    inactive_flag = int(getattr(libvirt_mod, "VIR_DOMAIN_XML_INACTIVE", 2))
    repl_top_path: str = image_info["canonicalPath"]
    repl_top_devino: tuple[int, int] = (int(image_info["dev"]), int(image_info["ino"]))

    repl_backing_paths: set[str] = {b["path"] for b in image_info["backingChain"]}
    repl_backing_devinos: set[tuple[int, int]] = {(int(b["dev"]), int(b["ino"])) for b in image_info["backingChain"]}

    def _matches_top(canon: str, devino: tuple[int, int] | None) -> bool:
        return canon == repl_top_path or (devino is not None and devino == repl_top_devino)

    def _matches_backing(canon: str, devino: tuple[int, int] | None) -> bool:
        return canon in repl_backing_paths or (devino is not None and devino in repl_backing_devinos)

    def _matches_any_replacement_layer(canon: str, devino: tuple[int, int] | None) -> bool:
        return _matches_top(canon, devino) or _matches_backing(canon, devino)

    def _check_on_disk_deps(
        lookup_path: str,
        *,
        peer_name: str,
        label: str,
        details_extra: dict[str, Any] | None = None,
    ) -> None:
        p_backing, p_ext_data = _collect_peer_on_disk_chain(lookup_path, peer_name, label, conn=conn)
        for dep_canon, dep_devino in p_backing:
            if _matches_top(dep_canon, dep_devino):
                details = {"peer": peer_name, "peerTarget": label, "path": repl_top_path}
                if details_extra:
                    details.update(details_extra)
                raise BackendError(
                    "DISK_IN_USE",
                    (
                        f"Replacement image '{repl_top_path}' is a backing image dependency of "
                        f"VM '{peer_name}' ({label}); mounting it writably would corrupt that VM's disk."
                    ),
                    details=details,
                )
        for ed_canon, ed_devino in p_ext_data:
            if _matches_any_replacement_layer(ed_canon, ed_devino):
                details = {"peer": peer_name, "peerTarget": label, "path": ed_canon}
                if details_extra:
                    details.update(details_extra)
                raise BackendError(
                    "DISK_IN_USE",
                    (
                        f"Image '{ed_canon}' is a writable external qcow2 data file of "
                        f"VM '{peer_name}' ({label}); referencing it in the replacement image or "
                        "its backing chain would cause concurrent corruption."
                    ),
                    details=details,
                )

    def _check_xml_data_stores(
        disk_el: ET.Element,
        *,
        peer_name: str,
        label: str,
        details_extra: dict[str, Any] | None = None,
    ) -> None:
        ctx = f"VM '{peer_name}' ({label})"
        for ds_path in _collect_xml_data_store_paths(disk_el, conn, context=ctx):
            ds_canon, ds_devino = _file_identity_for_existing_path(
                ds_path,
                fail_on_access_error=True,
                context=f"{ctx} dataStore",
            )
            if _matches_any_replacement_layer(ds_canon, ds_devino):
                details = {"peer": peer_name, "peerTarget": label, "path": ds_canon}
                if details_extra:
                    details.update(details_extra)
                raise BackendError(
                    "DISK_IN_USE",
                    (
                        f"Image '{ds_canon}' is declared as an XML <dataStore> external data file of "
                        f"VM '{peer_name}' ({label}); attaching it would cause concurrent corruption."
                    ),
                    details=details,
                )

    def _check_xml_nvram(
        domain_root: ET.Element,
        *,
        peer_name: str,
        label: str,
        details_extra: dict[str, Any] | None = None,
    ) -> None:
        ctx = f"VM '{peer_name}' ({label})"
        for nv_path in _collect_xml_nvram_paths(domain_root, conn, context=ctx):
            nv_canon, nv_devino = _file_identity_for_existing_path(
                nv_path,
                fail_on_access_error=True,
                context=f"{ctx} nvram",
            )
            if _matches_any_replacement_layer(nv_canon, nv_devino):
                details = {"peer": peer_name, "peerTarget": label, "path": nv_canon}
                if details_extra:
                    details.update(details_extra)
                raise BackendError(
                    "DISK_IN_USE",
                    (
                        f"Image '{nv_canon}' is used as guest UEFI NVRAM storage by "
                        f"VM '{peer_name}' ({label}); attaching it as a VM disk is unsafe."
                    ),
                    details=details,
                )

    try:
        all_doms = conn.listAllDomains(0)
    except Exception as exc:
        raise BackendError(
            "DEPENDENCY_CHECK_FAILED",
            f"Unable to enumerate peer VMs to verify replacement disk exclusivity: {exc}",
        ) from exc

    for peer in all_doms:
        peer_uuid = peer.UUIDString().lower()
        peer_name = peer.name()
        xml_sources: list[str] = []

        try:
            peer_active = bool(peer.isActive())
            peer_persistent = bool(peer.isPersistent())
            if peer_active:
                xml_sources.append(peer.XMLDesc(0))
            if peer_persistent:
                xml_sources.append(peer.XMLDesc(inactive_flag))
        except Exception as exc:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Unable to inspect disk references for peer VM '{peer_name}': {exc}",
            ) from exc

        for xtext in xml_sources:
            try:
                proot = ET.fromstring(xtext)
            except ET.ParseError as exc:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to parse XML for peer VM '{peer_name}': {exc}",
                ) from exc

            # 0. Protect guest UEFI NVRAM storage across both target and peer domains
            _check_xml_nvram(proot, peer_name=peer_name, label="uefi-nvram")

            devices_el = proot.find("devices")
            if devices_el is None:
                continue

            for disk_el in devices_el.findall("disk"):
                t_el = disk_el.find("target")
                peer_target = t_el.attrib.get("dev", "").strip() if t_el is not None else ""
                if peer_uuid == domain_uuid and peer_target == target_dev:
                    continue

                device_kind = disk_el.attrib.get("device", "disk")
                is_writable = (device_kind == "disk") and (disk_el.find("readonly") is None)
                src_el = disk_el.find("source")
                top_path_raw: str | None = None

                if src_el is not None:
                    if "file" in src_el.attrib and src_el.attrib["file"] != "":
                        top_path_raw = src_el.attrib["file"]
                    elif "dev" in src_el.attrib and src_el.attrib["dev"] != "":
                        top_path_raw = src_el.attrib["dev"]
                    elif "pool" in src_el.attrib and "volume" in src_el.attrib:
                        pool_name = src_el.attrib["pool"]
                        vol_name = src_el.attrib["volume"]
                        try:
                            pool = conn.storagePoolLookupByName(pool_name)
                            vol = pool.storageVolLookupByName(vol_name)
                            top_path_raw = vol.path()
                        except Exception as exc:
                            raise BackendError(
                                "DEPENDENCY_CHECK_FAILED",
                                (
                                    f"Unable to resolve pool volume '{pool_name}/{vol_name}' "
                                    f"on VM '{peer_name}' ({peer_target}): {exc}"
                                ),
                            ) from exc

                # 1. Check top-level peer disk identity (including hard links and pool volumes)
                if top_path_raw:
                    p_canon, p_devino = _file_identity_for_existing_path(
                        top_path_raw,
                        fail_on_access_error=True,
                        context=f"VM '{peer_name}' ({peer_target})",
                    )
                    if _matches_top(p_canon, p_devino):
                        if is_writable or (peer_uuid != domain_uuid and peer_active):
                            raise BackendError(
                                "DISK_IN_USE",
                                (
                                    f"Replacement image '{repl_top_path}' is already attached to "
                                    f"VM '{peer_name}' ({peer_target})."
                                ),
                                details={"peer": peer_name, "peerTarget": peer_target, "path": repl_top_path},
                            )
                    if is_writable and _matches_backing(p_canon, p_devino):
                        raise BackendError(
                            "DISK_IN_USE",
                            (
                                f"Backing file '{p_canon}' of the replacement image is mounted "
                                f"writably by VM '{peer_name}' ({peer_target})."
                            ),
                            details={"peer": peer_name, "peerTarget": peer_target, "path": p_canon},
                        )

                    # 2. Check peer's on-disk backing chain & writable external data files
                    # Pass top_path_raw (QEMU lookup path), NOT p_canon!
                    _check_on_disk_deps(top_path_raw, peer_name=peer_name, label=peer_target)

                # 3. Check peer's XML <backingStore> chain & any on-disk deps reachable from it
                for bs_path in _collect_xml_backing_store_paths(disk_el, conn):
                    bs_canon, bs_devino = _file_identity_for_existing_path(
                        bs_path,
                        fail_on_access_error=True,
                        context=f"VM '{peer_name}' ({peer_target}) backingStore",
                    )
                    if _matches_top(bs_canon, bs_devino):
                        raise BackendError(
                            "DISK_IN_USE",
                            (
                                f"Replacement image '{repl_top_path}' is referenced in the XML "
                                f"<backingStore> chain of VM '{peer_name}' ({peer_target})."
                            ),
                            details={"peer": peer_name, "peerTarget": peer_target, "path": repl_top_path},
                        )
                    _check_on_disk_deps(bs_path, peer_name=peer_name, label=f"{peer_target} backingStore")

                # 3b. Check explicit XML <dataStore> external data files (primary & <backingStore>)
                _check_xml_data_stores(disk_el, peer_name=peer_name, label=peer_target)

        # 4. Check peer snapshots' embedded <domain> and <disks> references AND traverse
        # their on-disk backing chains. Fail closed on incomplete snapshot metadata.
        no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1))
        try:
            peer_snaps = peer.listAllSnapshots(0)
        except Exception as exc:
            err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
            if err_code == no_support:
                peer_snaps = []
            else:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to inspect snapshots of peer VM '{peer_name}' for disk exclusivity: {exc}",
                ) from exc

        for snap in peer_snaps:
            try:
                snap_name = snap.getName()
                sroot = ET.fromstring(snap.getXMLDesc(0))
            except Exception as exc:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to inspect snapshot XML of peer VM '{peer_name}': {exc}",
                ) from exc
            snap_dom = sroot.find("domain")
            snap_devs = snap_dom.find("devices") if snap_dom is not None else None
            if snap_dom is None or snap_devs is None:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    (
                        f"Snapshot '{snap_name}' of VM '{peer_name}' lacks complete embedded "
                        "<domain><devices> metadata; cannot prove storage exclusivity."
                    ),
                    details={"peer": peer_name, "snapshot": snap_name},
                )
            _check_xml_nvram(
                snap_dom,
                peer_name=peer_name,
                label=f"uefi-nvram snapshot:{snap_name}",
                details_extra={"snapshot": snap_name},
            )
            for disk_el in snap_devs.findall("disk"):
                t_el = disk_el.find("target")
                starget = t_el.attrib.get("dev", "").strip() if t_el is not None else ""
                if not starget:
                    raise BackendError(
                        "DEPENDENCY_CHECK_FAILED",
                        (
                            f"Snapshot '{snap_name}' of VM '{peer_name}' contains a disk element "
                            "missing its <target dev>; cannot prove storage exclusivity."
                        ),
                        details={"peer": peer_name, "snapshot": snap_name},
                    )
                if peer_uuid == domain_uuid and starget == target_dev:
                    continue
                device_kind = disk_el.attrib.get("device", "disk")
                is_writable = (device_kind == "disk") and (disk_el.find("readonly") is None)
                src_el = disk_el.find("source")
                top_snap_path: str | None = None
                if src_el is not None:
                    if "file" in src_el.attrib and src_el.attrib["file"] != "":
                        top_snap_path = src_el.attrib["file"]
                    elif "dev" in src_el.attrib and src_el.attrib["dev"] != "":
                        top_snap_path = src_el.attrib["dev"]
                    elif "pool" in src_el.attrib and "volume" in src_el.attrib:
                        pool_name = src_el.attrib["pool"]
                        vol_name = src_el.attrib["volume"]
                        try:
                            pool = conn.storagePoolLookupByName(pool_name)
                            vol = pool.storageVolLookupByName(vol_name)
                            if vol.path():
                                top_snap_path = vol.path()
                        except Exception as exc:
                            raise BackendError(
                                "DEPENDENCY_CHECK_FAILED",
                                f"Unable to resolve snapshot pool volume '{pool_name}/{vol_name}' on VM '{peer_name}': {exc}",
                            ) from exc

                snap_label = f"{starget} snapshot:{snap_name}"
                if top_snap_path:
                    sp_canon, sp_devino = _file_identity_for_existing_path(
                        top_snap_path,
                        fail_on_access_error=True,
                        context=f"VM '{peer_name}' ({snap_label})",
                    )
                    if _matches_top(sp_canon, sp_devino):
                        raise BackendError(
                            "DISK_IN_USE",
                            (
                                f"Replacement image '{repl_top_path}' is referenced by snapshot "
                                f"'{snap_name}' of VM '{peer_name}' ({starget})."
                            ),
                            details={"peer": peer_name, "snapshot": snap_name, "peerTarget": starget, "path": repl_top_path},
                        )
                    if is_writable and _matches_backing(sp_canon, sp_devino):
                        raise BackendError(
                            "DISK_IN_USE",
                            (
                                f"Backing file '{sp_canon}' of the replacement image is referenced as a "
                                f"writable disk by snapshot '{snap_name}' of VM '{peer_name}' ({starget})."
                            ),
                            details={"peer": peer_name, "snapshot": snap_name, "peerTarget": starget, "path": sp_canon},
                        )
                    # Traverse on-disk backing chain & external data files of snapshot-referenced image!
                    _check_on_disk_deps(
                        top_snap_path,
                        peer_name=peer_name,
                        label=snap_label,
                        details_extra={"snapshot": snap_name},
                    )

                for bs_path in _collect_xml_backing_store_paths(disk_el, conn):
                    bs_canon, bs_devino = _file_identity_for_existing_path(
                        bs_path,
                        fail_on_access_error=True,
                        context=f"VM '{peer_name}' ({snap_label}) backingStore",
                    )
                    if _matches_top(bs_canon, bs_devino):
                        raise BackendError(
                            "DISK_IN_USE",
                            (
                                f"Replacement image '{repl_top_path}' is referenced in the snapshot "
                                f"<backingStore> chain of VM '{peer_name}' ({snap_label})."
                            ),
                            details={"peer": peer_name, "snapshot": snap_name, "peerTarget": starget, "path": repl_top_path},
                        )
                    _check_on_disk_deps(
                        bs_path,
                        peer_name=peer_name,
                        label=f"{snap_label} backingStore",
                        details_extra={"snapshot": snap_name},
                    )
                _check_xml_data_stores(
                    disk_el,
                    peer_name=peer_name,
                    label=snap_label,
                    details_extra={"snapshot": snap_name},
                )

            # Also inspect external snapshot <disks><disk><source file=.../></disk></disks> if present
            snap_ext_disks = sroot.find("disks")
            if snap_ext_disks is not None:
                for sd in snap_ext_disks.findall("disk"):
                    sd_name = sd.attrib.get("name", "").strip() or "disk"
                    sd_src = sd.find("source")
                    if sd_src is not None and "file" in sd_src.attrib and sd_src.attrib["file"] != "":
                        sd_path = sd_src.attrib["file"]
                        sd_canon, sd_devino = _file_identity_for_existing_path(
                            sd_path,
                            fail_on_access_error=True,
                            context=f"VM '{peer_name}' snapshot '{snap_name}' disk '{sd_name}'",
                        )
                        if _matches_any_replacement_layer(sd_canon, sd_devino):
                            raise BackendError(
                                "DISK_IN_USE",
                                (
                                    f"Image '{sd_canon}' is referenced by snapshot '{snap_name}' "
                                    f"of VM '{peer_name}' ({sd_name})."
                                ),
                                details={"peer": peer_name, "snapshot": snap_name, "peerTarget": sd_name, "path": sd_canon},
                            )
                        _check_on_disk_deps(
                            sd_path,
                            peer_name=peer_name,
                            label=f"{sd_name} snapshot:{snap_name}",
                            details_extra={"snapshot": snap_name},
                        )
                    _check_xml_data_stores(
                        sd,
                        peer_name=peer_name,
                        label=f"{sd_name} snapshot:{snap_name}",
                        details_extra={"snapshot": snap_name},
                    )


def _locate_relinkable_disk(root: ET.Element, target_dev: str) -> dict[str, Any]:
    """Find ``target_dev`` in domain XML and verify it is a safe relinkable file-backed disk."""
    disk_el = find_disk_element(root, target_dev)
    disks = extract_disks_config(root)
    match = next((d for d in disks if d["target"] == target_dev), None)
    if match is None:
        raise BackendError("DEVICE_NOT_FOUND", f"Disk target '{target_dev}' not found.")
    if match["device"] != "disk" or match["readonly"]:
        raise BackendError(
            "DISK_NOT_RELINKABLE",
            f"Disk '{target_dev}' is read-only or removable media ({match['device']}); only writable file disks can be relinked.",
            details={"target": target_dev, "device": match["device"]},
        )
    if match["type"] != "file" or match["sourceKind"] not in ("file", "none"):
        raise BackendError(
            "DISK_NOT_RELINKABLE",
            f"Disk '{target_dev}' uses '{match['type'] or match['sourceKind']}' storage; only file-backed disks can be relinked here.",
            details={"target": target_dev, "type": match["type"]},
        )
    if disk_el.find("backingStore") is not None:
        raise BackendError(
            "UNSUPPORTED_BACKING_STORE_XML",
            (
                f"Disk '{target_dev}' defines an explicit <backingStore> chain in VM XML; "
                "relinking is disabled here to prevent retaining mismatched backing-store XML. "
                "Edit this disk in virt-manager."
            ),
            details={"target": target_dev},
        )
    for unsupported_tag in ("dataStore", "slices", "encryption"):
        if disk_el.find(unsupported_tag) is not None or (
            disk_el.find("source") is not None and disk_el.find("source").find(unsupported_tag) is not None
        ):
            raise BackendError(
                "UNSUPPORTED_DISK_XML",
                (
                    f"Disk '{target_dev}' uses <{unsupported_tag}> XML configuration, "
                    "which is not supported for direct relinking; edit in virt-manager."
                ),
                details={"target": target_dev, "element": unsupported_tag},
            )
    return match


def inspect_disk_relink_plan(
    uri: str,
    domain_uuid: str,
    *,
    target_dev: Any,
    new_path: Any,
) -> dict[str, Any]:
    """Read-only inspection building a fingerprint-bound relink confirmation plan."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    if not isinstance(target_dev, str) or not target_dev.strip():
        raise BackendError("INVALID_PARAM", "Disk target device name is required.")
    clean_target = target_dev.strip()
    clean_new_path = validate_path(new_path, must_be_absolute=True)

    conn, _state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        dom_name = dom.name()
        dom_state = _domain_state_name(dom)

        blockers: list[str] = []
        warnings: list[str] = []

        if not dom.isPersistent():
            raise BackendError(
                "INVALID_STATE",
                f"Domain '{dom_name}' is transient and has no persistent XML to relink.",
                details={"uuid": normalized},
            )

        inactive_xml, secure_used = read_inactive_domain_xml_with_meta(dom, libvirt, require_secure=False)
        root, ns_map = parse_domain_xml(inactive_xml)
        config_fp = compute_config_fingerprint(normalized, inactive_xml) if secure_used else None

        disk_info = _locate_relinkable_disk(root, clean_target)
        original_source = str(disk_info.get("source") or "")
        original_exists = bool(original_source) and os.path.exists(original_source)
        current_driver = disk_info.get("driverType")

        if not secure_used:
            blockers.append("Full secure XML is unavailable on this connection; relinking requires read-write access.")
        if getattr(ns_map, "unsupported_reason", None):
            blockers.append(str(getattr(ns_map, "unsupported_reason")))
        if dom_state != "shutoff":
            blockers.append(f"Shut down '{dom_name}' before relinking a disk (current state: {dom_state}).")

        has_ms, ms_err = _check_managed_save(dom, libvirt)
        if ms_err:
            blockers.append(ms_err)
        elif has_ms:
            blockers.append("Clear managed-save state before relinking a disk.")

        try:
            check_snapshot_disk_conflict(dom, libvirt, clean_target)
        except BackendError as exc:
            blockers.append(exc.message)

        image_info: dict[str, Any] | None = None
        try:
            image_info = inspect_replacement_image(
                clean_new_path,
                expected_driver_type=current_driver,
            )
            warnings.extend(image_info["warnings"])
        except BackendError as exc:
            blockers.append(exc.message)

        canonical_new = image_info["canonicalPath"] if image_info else clean_new_path
        detected_format = image_info["format"] if image_info else (current_driver or "")

        if original_source and image_info is not None:
            orig_canon, orig_devino = _file_identity_for_existing_path(original_source)
            repl_devino = (int(image_info["dev"]), int(image_info["ino"]))
            if (orig_canon == canonical_new or (orig_devino is not None and orig_devino == repl_devino)) and original_exists:
                blockers.append(f"Disk '{clean_target}' is already linked to '{canonical_new}'.")

        if image_info is not None:
            try:
                _check_replacement_exclusivity(
                    conn,
                    libvirt,
                    domain_uuid=normalized,
                    target_dev=clean_target,
                    image_info=image_info,
                )
            except BackendError as exc:
                blockers.append(exc.message)

        if not current_driver and detected_format:
            warnings.append(
                f"Disk '{clean_target}' has no explicit <driver type>; relinking will set driver type='{detected_format}'."
            )

        can_proceed = (len(blockers) == 0) and (config_fp is not None) and (image_info is not None)
        plan_fp = (
            compute_relink_plan_fingerprint(
                domain_uuid=normalized,
                target_dev=clean_target,
                original_source=original_source,
                image_info=image_info,
                config_fingerprint=config_fp,
            )
            if can_proceed and config_fp is not None and image_info is not None
            else None
        )

        return {
            "uuid": normalized,
            "name": dom_name,
            "target": clean_target,
            "bus": disk_info.get("bus") or "",
            "driverType": current_driver,
            "detectedFormat": detected_format or None,
            "originalSource": original_source,
            "originalExists": original_exists,
            "newPath": clean_new_path,
            "newPathCanonical": canonical_new,
            "virtualSizeBytes": image_info["virtualSizeBytes"] if image_info else None,
            "actualSizeBytes": image_info["actualSizeBytes"] if image_info else None,
            "backingChain": [b["path"] for b in image_info["backingChain"]] if image_info else [],
            "warnings": warnings,
            "blockers": blockers,
            "canProceed": can_proceed,
            "configFingerprint": config_fp,
            "planFingerprint": plan_fp,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def relink_domain_disk(
    uri: str,
    domain_uuid: str,
    *,
    target_dev: Any,
    new_path: Any,
    expected_original_source: Any,
    expected_config_fingerprint: Any,
    expected_plan_fingerprint: Any,
) -> dict[str, Any]:
    """Relink a specific offline persistent domain disk via ``mutate_inactive_domain_xml``.

    Performs expensive image and peer-exclusivity inspections BEFORE the final inactive
    XML fingerprint and offline/managed-save checks immediately prior to ``defineXMLFlags()``.
    Never deletes, moves, or changes permissions on either the original or replacement file.
    """
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    if not isinstance(target_dev, str) or not target_dev.strip():
        raise BackendError("INVALID_PARAM", "Disk target device name is required.")
    clean_target = target_dev.strip()
    if not isinstance(expected_original_source, str):
        raise BackendError("INVALID_PARAM", "Expected original disk source must be a string.")
    expected_cfg_fp = validate_config_fingerprint(expected_config_fingerprint)
    expected_plan_fp = _validate_plan_fingerprint(expected_plan_fingerprint)
    clean_new_path = validate_path(new_path, must_be_absolute=True)

    conn, _state, _err = open_connection(uri, require_write=True)
    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        dom_name = dom.name()

        if _domain_state_name(dom) != "shutoff":
            raise BackendError(
                "INVALID_STATE",
                f"Shut down '{dom_name}' before relinking disk '{clean_target}'.",
                details={"uuid": normalized, "target": clean_target},
            )

        backup_xml = read_inactive_domain_xml(dom, libvirt, require_secure=True)
        current_fp = compute_config_fingerprint(normalized, backup_xml)
        if current_fp != expected_cfg_fp:
            raise BackendError(
                "CONFIG_CHANGED",
                "VM configuration changed externally since the relink plan was reviewed. Refresh and retry.",
                details={"uuid": normalized, "target": clean_target},
            )

        cur_root, _cur_ns = parse_domain_xml(backup_xml)
        disk_info = _locate_relinkable_disk(cur_root, clean_target)
        actual_original = str(disk_info.get("source") or "")
        if actual_original != expected_original_source:
            raise BackendError(
                "PLAN_CHANGED",
                f"Original source of disk '{clean_target}' changed before confirmation. Refresh and retry.",
                details={"uuid": normalized, "target": clean_target},
            )

        current_driver = disk_info.get("driverType")
        image_info = inspect_replacement_image(
            clean_new_path,
            expected_driver_type=current_driver,
        )
        canonical_new = image_info["canonicalPath"]
        detected_format = image_info["format"]

        if actual_original:
            orig_canon, orig_devino = _file_identity_for_existing_path(actual_original)
            repl_devino = (int(image_info["dev"]), int(image_info["ino"]))
            if (orig_canon == canonical_new or (orig_devino is not None and orig_devino == repl_devino)) and os.path.exists(actual_original):
                raise BackendError(
                    "INVALID_PARAM",
                    f"Disk '{clean_target}' is already linked to '{canonical_new}'.",
                    details={"uuid": normalized, "target": clean_target},
                )

        fresh_plan_fp = compute_relink_plan_fingerprint(
            domain_uuid=normalized,
            target_dev=clean_target,
            original_source=actual_original,
            image_info=image_info,
            config_fingerprint=current_fp,
        )
        if fresh_plan_fp != expected_plan_fp:
            raise BackendError(
                "PLAN_CHANGED",
                "Disk relink plan changed after confirmation (image, backing chain, or VM config changed). Review the updated plan.",
                details={"uuid": normalized, "target": clean_target},
            )

        # Capture canonical snapshots of all OTHER disks so verify() proves unrelated disks were untouched.
        other_disks_before: dict[str, tuple[Any, ...]] = {}
        devices_el = cur_root.find("devices")
        if devices_el is not None:
            for d_el in devices_el.findall("disk"):
                t_el = d_el.find("target")
                t_name = t_el.attrib.get("dev", "").strip() if t_el is not None else ""
                if t_name and t_name != clean_target:
                    other_disks_before[t_name] = _canonicalize_element(d_el)

        def _fast_state_gate(d: Any) -> None:
            if not d.isPersistent():
                raise BackendError(
                    "INVALID_STATE",
                    f"VM '{dom_name}' is no longer persistent; relink aborted.",
                    details={"uuid": normalized, "target": clean_target},
                )
            if _domain_state_name(d) != "shutoff":
                raise BackendError(
                    "INVALID_STATE",
                    f"VM '{dom_name}' became active before relinking disk '{clean_target}'; aborted.",
                    details={"uuid": normalized, "target": clean_target},
                )
            has_ms, ms_err = _check_managed_save(d, libvirt)
            if ms_err:
                raise BackendError("DEPENDENCY_CHECK_FAILED", ms_err, details={"uuid": normalized})
            if has_ms:
                raise BackendError(
                    "HAS_MANAGED_SAVE",
                    "Clear managed-save state before relinking a disk.",
                    details={"uuid": normalized},
                )
            check_snapshot_disk_conflict(d, libvirt, clean_target)

        def precheck(d: Any, _root: ET.Element, _xml: str) -> None:
            _fast_state_gate(d)
            _check_replacement_exclusivity(
                conn,
                libvirt,
                domain_uuid=normalized,
                target_dev=clean_target,
                image_info=image_info,
            )

        def predefine_inspect(_d: Any) -> None:
            # Expensive image + peer exclusivity re-verification runs BEFORE the final tight
            # inactive XML fingerprint & fast-state gate!
            rechecked = inspect_replacement_image(
                clean_new_path,
                expected_driver_type=current_driver,
            )
            rechecked_plan_fp = compute_relink_plan_fingerprint(
                domain_uuid=normalized,
                target_dev=clean_target,
                original_source=actual_original,
                image_info=rechecked,
                config_fingerprint=current_fp,
            )
            if rechecked_plan_fp != expected_plan_fp:
                raise BackendError(
                    "PLAN_CHANGED",
                    "Replacement image or backing chain changed immediately before saving; aborted.",
                    details={"uuid": normalized, "target": clean_target},
                )
            _check_replacement_exclusivity(
                conn,
                libvirt,
                domain_uuid=normalized,
                target_dev=clean_target,
                image_info=rechecked,
            )
            _verify_plan_file_identities_unchanged(clean_new_path, image_info)

        def predefine_recheck(d: Any) -> None:
            # Fast-only gate right after the final XML fingerprint check and right before defineXMLFlags():
            # revalidates offline/managed-save/snapshot state AND lightweight file/backing-layer identities.
            _fast_state_gate(d)
            _verify_plan_file_identities_unchanged(clean_new_path, image_info)

        def mutate(root: ET.Element) -> None:
            disk_el = find_disk_element(root, clean_target)
            source_el = disk_el.find("source")
            if source_el is None:
                source_el = ET.SubElement(disk_el, "source")
            source_el.set("file", canonical_new)

            if not current_driver and detected_format:
                driver_el = disk_el.find("driver")
                if driver_el is None:
                    driver_el = ET.SubElement(disk_el, "driver")
                    driver_el.set("name", "qemu")
                driver_el.set("type", detected_format)

        def verify(defined_xml: str) -> str | None:
            vroot = ET.fromstring(defined_xml)
            vdisk = find_disk_element(vroot, clean_target)
            vsrc = vdisk.find("source")
            if vsrc is None or vsrc.attrib.get("file") != canonical_new:
                return (
                    f"Expected disk '{clean_target}' source file '{canonical_new}', "
                    f"got '{vsrc.attrib.get('file') if vsrc is not None else None}'."
                )
            if vdisk.find("backingStore") is not None:
                return f"Unexpected <backingStore> element remained on relinked disk '{clean_target}'."
            vdrv = vdisk.find("driver")
            if vdrv is not None and vdrv.attrib.get("type") and vdrv.attrib.get("type") != detected_format:
                return f"Expected disk '{clean_target}' driver type '{detected_format}', got '{vdrv.attrib.get('type')}'."

            vdevices = vroot.find("devices")
            other_disks_after: dict[str, tuple[Any, ...]] = {}
            if vdevices is not None:
                for d_el in vdevices.findall("disk"):
                    t_el = d_el.find("target")
                    t_name = t_el.attrib.get("dev", "").strip() if t_el is not None else ""
                    if t_name and t_name != clean_target:
                        other_disks_after[t_name] = _canonicalize_element(d_el)
            if other_disks_after != other_disks_before:
                return "Unrelated disk configuration changed unexpectedly during relink."
            return None

        result = mutate_inactive_domain_xml(
            conn,
            dom,
            libvirt,
            expected_fingerprint=expected_cfg_fp,
            precheck_fn=precheck,
            predefine_inspect_fn=predefine_inspect,
            predefine_recheck_fn=predefine_recheck,
            mutator_fn=mutate,
            verify_fn=verify,
        )

        return {
            "uuid": normalized,
            "name": dom_name,
            "target": clean_target,
            "originalSource": actual_original,
            "newPath": canonical_new,
            "format": detected_format,
            "previousFingerprint": result["previousFingerprint"],
            "configFingerprint": result["newFingerprint"],
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
