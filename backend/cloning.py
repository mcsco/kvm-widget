"""Phase 3.5.3 safe asynchronous VM cloning via ``virt-clone``.

Invariants enforced:
- Offline-first: source VM must be persistent, shut off, and free of managed-save state,
  revalidated via secure XML immediately before launching ``virt-clone`` AND rechecked
  afterward to detect concurrent source activation or modification during copying.
- Preflight aligned with actual ``virt-clone`` behavior: explicitly rejects shareable disks,
  transient disks, writable removable media (e.g. writable floppies/LUNs), diskless/read-only-only
  VMs, non-file writable disks, backing chains, external qcow2 data files, corrupt or zero-capacity
  source images, and unsupported NVRAM configurations.
- Fail-closed destination validation: checks domain-name collisions, rejects any existing
  destination file, binds destination directory ``(realpath, st_dev, st_ino)`` identities,
  source format, and virtual capacity into ``planFingerprint``, reuses Phase 3.3 complete
  peer/backing/dataStore/NVRAM/snapshot dependency checks, and verifies available capacity.
- Complete post-clone isolation & integrity verification: revalidates destination directory
  identities, rejects unexpected destination symlinks, rechecks exclusivity against ALL other
  domains (excluding only the verified clone), verifies exact writable disk target sets,
  confirms detected image format/virtual capacity/XML driver match and checks qcow2 integrity,
  rejects external data files or backing refs, confirms distinct UUID, disjoint unique MACs,
  isolated writable disk inodes, and exact reviewed destination NVRAM isolation, and finishes
  with a lightweight fresh-UUID XML fingerprint and file-identity revalidation immediately
  before reporting success (acknowledging the non-atomic boundary across independent libvirt
  API calls).
- Zero unproven destructive cleanup: on cancellation, failure, or any post-launch verification
  exception, all potentially created artifacts are preserved untouched and explicitly reported
  in ``partialArtifacts`` (distinguishing ``VIR_ERR_NO_DOMAIN`` from lookup failures).
- Bounded process-group cancellation & clean stream release: spawns ``virt-clone`` in its own
  session, retains its process-group ID through early leader exit, monitors real stdout pipes
  via non-blocking ``selectors``, delivers ``SIGTERM`` → ``SIGKILL`` to the full process group
  until termination completes before collecting artifacts, and always closes stdout cleanly.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import queue
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable

from backend.disks import (
    _collect_peer_on_disk_chain,
    _collect_xml_backing_store_paths,
    _collect_xml_data_store_paths,
    _collect_xml_nvram_paths,
    _extract_external_data_file,
    _file_identity_for_existing_path,
    _run_qemu_img_single_json,
    inspect_replacement_image,
)
from backend.domains import (
    _domain_state_name,
    _import_libvirt,
    _lookup_domain_by_uuid,
    open_connection,
)
from backend.job_deadline import JobDeadline
from backend.validation import (
    BackendError,
    validate_path,
    validate_resource_name,
    validate_uuid,
)
from backend.xml_config import (
    compute_config_fingerprint,
    extract_disks_config,
    extract_interfaces_config,
    parse_domain_xml,
    read_inactive_domain_xml,
    read_inactive_domain_xml_with_meta,
    validate_config_fingerprint,
)

_PLAN_FP_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_MIN_SPACE_HEADROOM_BYTES = 16 * 1024 * 1024  # 16 MiB minimum safety headroom
DEFAULT_CANCEL_GRACE_SECONDS = 3.0


def _check_managed_save(dom: Any, libvirt_mod: Any) -> tuple[bool, str | None]:
    no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1))
    try:
        return bool(dom.hasManagedSaveImage(0)), None
    except Exception as exc:
        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
        if err_code == no_support:
            return False, None
        return False, f"Unable to verify managed-save state: {exc}"


def _format_bytes_human(num_bytes: int) -> str:
    val = float(max(0, num_bytes))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} TiB"


def _compute_clone_plan_fingerprint(
    *,
    source_uuid: str,
    source_name: str,
    source_config_fp: str,
    new_name: str,
    writable_disks: list[dict[str, Any]],
    nvram_plan: dict[str, Any] | None,
) -> str:
    h = hashlib.sha256()

    def _feed(val: Any) -> None:
        h.update(str(val).encode("utf-8"))
        h.update(b"\x00")

    _feed(source_uuid.lower())
    _feed(source_name)
    _feed(source_config_fp)
    _feed(new_name)
    _feed(len(writable_disks))
    for d in writable_disks:
        _feed(d["target"])
        _feed(d["sourceCanonical"])
        _feed(d["sourceDev"])
        _feed(d["sourceIno"])
        _feed(d["sourceSizeBytes"])
        _feed(d["sourceMtimeNs"])
        _feed(d["sourceFormat"])
        _feed(d["sourceVirtualSizeBytes"])
        _feed(d["destPath"])
        _feed(d["destDirCanonical"])
        _feed(d["destDirDev"])
        _feed(d["destDirIno"])
    if nvram_plan:
        _feed("nvram")
        _feed(nvram_plan["sourcePath"])
        _feed(nvram_plan["sourceExists"])
        _feed(nvram_plan["destPath"])
        _feed(nvram_plan["destDirCanonical"])
        _feed(nvram_plan["destDirDev"])
        _feed(nvram_plan["destDirIno"])
    else:
        _feed("no-nvram")
    return h.hexdigest()


def _validate_clone_plan_fingerprint(value: Any) -> str:
    if not isinstance(value, str) or _PLAN_FP_RE.fullmatch(value) is None:
        raise BackendError(
            "INVALID_FINGERPRINT",
            "A valid clone plan fingerprint is required to start cloning.",
        )
    return value


def _collect_all_existing_storage_identities(
    conn: Any,
    libvirt_mod: Any,
    *,
    exclude_uuids: set[str] | None = None,
) -> tuple[set[str], set[tuple[int, int]]]:
    """Fail-closed collection of ALL storage paths & ``(st_dev, st_ino)`` across domains.

    When ``exclude_uuids`` is provided, skips only domains whose lowercase UUID is in that set
    (used post-clone to check peer exclusivity across every domain except the verified clone).
    Reuses Phase 3.3 dependency helpers covering active/inactive XML, pool volumes,
    XML ``<backingStore>``, XML ``<dataStore>``, UEFI ``<os><nvram>``, on-disk backing
    chains & external data files, and all snapshot XML/on-disk chains. Fails closed with
    ``DEPENDENCY_CHECK_FAILED`` on any inspection error.
    """
    inactive_flag = int(getattr(libvirt_mod, "VIR_DOMAIN_XML_INACTIVE", 2))
    no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1))
    excluded_norm = {u.lower() for u in exclude_uuids} if exclude_uuids else set()
    paths: set[str] = set()
    devinos: set[tuple[int, int]] = set()

    def _record_path(raw_p: str, *, context: str) -> None:
        canon, devino = _file_identity_for_existing_path(raw_p, fail_on_access_error=True, context=context)
        paths.add(canon)
        if devino is not None:
            devinos.add(devino)

    def _record_on_disk_chain(raw_p: str, *, peer_name: str, label: str) -> None:
        # Brand-new destination creation (wizard / importer / clone) enforces destination
        # non-existence and allocates a brand-new inode, so libvirt-managed 0600 peer qcow2
        # volumes can be inspected via libvirt volume metadata while untracked unreadable files
        # still fail closed.
        backing_deps, ext_deps = _collect_peer_on_disk_chain(
            raw_p, peer_name, label, conn=conn, allow_libvirt_unreadable_qcow2=True
        )
        for dep_c, dep_di in backing_deps + ext_deps:
            paths.add(dep_c)
            if dep_di is not None:
                devinos.add(dep_di)

    try:
        all_doms = conn.listAllDomains(0)
    except Exception as exc:
        raise BackendError(
            "DEPENDENCY_CHECK_FAILED",
            f"Unable to enumerate existing domains to verify destination storage uniqueness: {exc}",
        ) from exc

    for dom in all_doms:
        if excluded_norm:
            try:
                dom_uuid = dom.UUIDString().lower()
            except Exception as exc:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to read UUID of existing domain during exclusivity check: {exc}",
                ) from exc
            if dom_uuid in excluded_norm:
                continue
        peer_name = dom.name()
        xmls: list[str] = []
        try:
            if dom.isActive():
                xmls.append(dom.XMLDesc(0))
            if dom.isPersistent():
                xmls.append(dom.XMLDesc(inactive_flag))
        except Exception as exc:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Unable to inspect existing domain '{peer_name}' storage references: {exc}",
            ) from exc

        for xtext in xmls:
            try:
                root = ET.fromstring(xtext)
            except ET.ParseError as exc:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to parse XML for domain '{peer_name}': {exc}",
                ) from exc

            for nv in _collect_xml_nvram_paths(root, conn, context=f"VM '{peer_name}'"):
                _record_path(nv, context=f"VM '{peer_name}' nvram")

            devs = root.find("devices")
            if devs is None:
                continue
            for disk_el in devs.findall("disk"):
                t_el = disk_el.find("target")
                tdev = t_el.attrib.get("dev", "").strip() if t_el is not None else "disk"
                src = disk_el.find("source")
                top_p: str | None = None
                if src is not None:
                    if "file" in src.attrib and src.attrib["file"] != "":
                        top_p = src.attrib["file"]
                    elif "dev" in src.attrib and src.attrib["dev"] != "":
                        top_p = src.attrib["dev"]
                    elif "pool" in src.attrib and "volume" in src.attrib:
                        pool_name = src.attrib["pool"]
                        vol_name = src.attrib["volume"]
                        try:
                            p = conn.storagePoolLookupByName(pool_name)
                            v = p.storageVolLookupByName(vol_name)
                            top_p = v.path()
                        except Exception as exc:
                            raise BackendError(
                                "DEPENDENCY_CHECK_FAILED",
                                f"Unable to resolve pool volume '{pool_name}/{vol_name}' on VM '{peer_name}': {exc}",
                            ) from exc
                if top_p:
                    _record_path(top_p, context=f"VM '{peer_name}' ({tdev})")
                    _record_on_disk_chain(top_p, peer_name=peer_name, label=tdev)

                for bs in _collect_xml_backing_store_paths(disk_el, conn):
                    _record_path(bs, context=f"VM '{peer_name}' ({tdev}) backingStore")
                    _record_on_disk_chain(bs, peer_name=peer_name, label=f"{tdev} backingStore")

                for ds in _collect_xml_data_store_paths(disk_el, conn, context=f"VM '{peer_name}' ({tdev})"):
                    _record_path(ds, context=f"VM '{peer_name}' ({tdev}) dataStore")

        # Also inspect all snapshots of every existing domain (failing closed on incomplete metadata)
        try:
            snaps = dom.listAllSnapshots(0)
        except Exception as exc:
            err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
            if err_code == no_support:
                snaps = []
            else:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to inspect snapshots of VM '{peer_name}': {exc}",
                ) from exc

        for snap in snaps:
            try:
                sname = snap.getName()
                sroot = ET.fromstring(snap.getXMLDesc(0))
            except Exception as exc:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to inspect snapshot XML of VM '{peer_name}': {exc}",
                ) from exc
            sdom = sroot.find("domain")
            sdevs = sdom.find("devices") if sdom is not None else None
            if sdom is None or sdevs is None:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Snapshot '{sname}' of VM '{peer_name}' lacks complete embedded <domain><devices> metadata.",
                )
            for nv in _collect_xml_nvram_paths(sdom, conn, context=f"VM '{peer_name}' snapshot:{sname}"):
                _record_path(nv, context=f"VM '{peer_name}' snapshot:{sname} nvram")
            for disk_el in sdevs.findall("disk"):
                t_el = disk_el.find("target")
                starget = t_el.attrib.get("dev", "").strip() if t_el is not None else ""
                if not starget:
                    raise BackendError(
                        "DEPENDENCY_CHECK_FAILED",
                        f"Snapshot '{sname}' of VM '{peer_name}' has a disk missing <target dev>.",
                    )
                slabel = f"{starget} snapshot:{sname}"
                src = disk_el.find("source")
                sp: str | None = None
                if src is not None:
                    if "file" in src.attrib and src.attrib["file"] != "":
                        sp = src.attrib["file"]
                    elif "dev" in src.attrib and src.attrib["dev"] != "":
                        sp = src.attrib["dev"]
                    elif "pool" in src.attrib and "volume" in src.attrib:
                        pool_name = src.attrib["pool"]
                        vol_name = src.attrib["volume"]
                        try:
                            p = conn.storagePoolLookupByName(pool_name)
                            v = p.storageVolLookupByName(vol_name)
                            sp = v.path()
                        except Exception as exc:
                            raise BackendError(
                                "DEPENDENCY_CHECK_FAILED",
                                f"Unable to resolve snapshot volume '{pool_name}/{vol_name}' on VM '{peer_name}': {exc}",
                            ) from exc
                if sp:
                    _record_path(sp, context=f"VM '{peer_name}' ({slabel})")
                    _record_on_disk_chain(sp, peer_name=peer_name, label=slabel)
                for bs in _collect_xml_backing_store_paths(disk_el, conn):
                    _record_path(bs, context=f"VM '{peer_name}' ({slabel}) backingStore")
                    _record_on_disk_chain(bs, peer_name=peer_name, label=f"{slabel} backingStore")
                for ds in _collect_xml_data_store_paths(disk_el, conn, context=f"VM '{peer_name}' ({slabel})"):
                    _record_path(ds, context=f"VM '{peer_name}' ({slabel}) dataStore")

            sext = sroot.find("disks")
            if sext is not None:
                for sd in sext.findall("disk"):
                    sd_name = sd.attrib.get("name", "").strip() or "disk"
                    sd_src = sd.find("source")
                    if sd_src is not None and "file" in sd_src.attrib and sd_src.attrib["file"] != "":
                        sdp = sd_src.attrib["file"]
                        _record_path(sdp, context=f"VM '{peer_name}' snapshot:{sname} ({sd_name})")
                        _record_on_disk_chain(sdp, peer_name=peer_name, label=f"{sd_name} snapshot:{sname}")
                    for ds in _collect_xml_data_store_paths(sd, conn, context=f"VM '{peer_name}' snapshot:{sname} ({sd_name})"):
                        _record_path(ds, context=f"VM '{peer_name}' snapshot:{sname} ({sd_name}) dataStore")

    return paths, devinos


def _dir_identity_strict(dir_path: str) -> tuple[str, int, int]:
    """Return ``(canonical_dir, st_dev, st_ino)`` strictly requiring an existing directory."""
    canon = os.path.realpath(dir_path, strict=True)
    st = os.stat(canon)
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(f"Not a directory: '{canon}'")
    return canon, int(st.st_dev), int(st.st_ino)


def _suggest_dest_disk_path(
    *,
    source_path: str,
    new_name: str,
    target_dev: str,
    multi_disk: bool,
    storage_dir: str | None,
) -> str:
    src_p = Path(source_path)
    dest_dir = Path(storage_dir) if storage_dir else src_p.parent
    ext = src_p.suffix if src_p.suffix else ".qcow2"
    filename = f"{new_name}-{target_dev}{ext}" if multi_disk else f"{new_name}{ext}"
    return str(dest_dir / filename)


def _suggest_dest_nvram_path(source_nvram: str, new_name: str) -> str:
    src_p = Path(source_nvram)
    ext = src_p.suffix if src_p.suffix else ".fd"
    return str(src_p.parent / f"{new_name}_VARS{ext}")


def _build_virt_clone_argv(
    *,
    virt_clone_bin: str,
    uri: str,
    source_name: str,
    new_name: str,
    writable_disks: list[dict[str, Any]],
    nvram_plan: dict[str, Any] | None,
) -> list[str]:
    # Use --opt=value form for user/domain strings so names can never be parsed as flags.
    argv = [
        virt_clone_bin,
        "--connect",
        uri,
        f"--original={source_name}",
        f"--name={new_name}",
    ]
    for d in writable_disks:
        argv.append(f"--file={d['destPath']}")
    if nvram_plan is not None:
        argv.append(f"--nvram={nvram_plan['destPath']}")
    return argv


def inspect_clone_plan(
    uri: str,
    domain_uuid: str,
    *,
    new_name: Any,
    storage_dir: Any = None,
    custom_files: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Read-only preflight validation building a fingerprint-bound clone plan."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    clean_new_name = validate_resource_name(new_name)

    clean_storage_dir: str | None = None
    if storage_dir is not None and str(storage_dir) != "":
        clean_storage_dir = validate_path(storage_dir, must_be_absolute=True)

    conn, _state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        source_name = dom.name()
        dom_state = _domain_state_name(dom)

        blockers: list[str] = []
        warnings: list[str] = []

        virt_clone_bin = shutil.which("virt-clone")
        if virt_clone_bin is None:
            blockers.append("virt-clone is not installed on this host.")

        if not dom.isPersistent():
            blockers.append(f"Source VM '{source_name}' is transient and cannot be cloned here.")

        if dom_state != "shutoff":
            blockers.append(
                f"Shut down '{source_name}' before cloning (current state: {dom_state})."
            )

        has_ms, ms_err = _check_managed_save(dom, libvirt)
        if ms_err:
            blockers.append(ms_err)
        elif has_ms:
            blockers.append(f"Clear managed-save state on '{source_name}' before cloning.")

        if clean_new_name == source_name:
            blockers.append(f"Clone name must differ from source VM name '{source_name}'.")

        try:
            all_names = {d.name() for d in conn.listAllDomains(0)}
        except Exception as exc:
            all_names = set()
            blockers.append(f"Unable to verify clone name uniqueness: {exc}")
        if clean_new_name in all_names:
            blockers.append(f"A VM named '{clean_new_name}' already exists.")

        inactive_xml, secure_used = read_inactive_domain_xml_with_meta(dom, libvirt, require_secure=False)
        root, ns_map = parse_domain_xml(inactive_xml)
        config_fp = compute_config_fingerprint(normalized, inactive_xml) if secure_used else None
        if not secure_used:
            blockers.append("Full secure XML is unavailable on this connection; cloning requires read-write access.")
        if getattr(ns_map, "unsupported_reason", None):
            blockers.append(str(getattr(ns_map, "unsupported_reason")))

        if clean_storage_dir is not None:
            try:
                _dir_identity_strict(clean_storage_dir)
            except OSError:
                blockers.append(f"Destination storage directory does not exist: '{clean_storage_dir}'.")

        try:
            existing_storage_paths, _existing_devinos = _collect_all_existing_storage_identities(conn, libvirt)
        except BackendError as exc:
            existing_storage_paths = set()
            blockers.append(exc.message)

        all_disks = extract_disks_config(root)
        devices_el = root.find("devices")
        disk_elements_by_target: dict[str, ET.Element] = {}
        if devices_el is not None:
            for d_el in devices_el.findall("disk"):
                t_el = d_el.find("target")
                if t_el is not None and t_el.attrib.get("dev"):
                    disk_elements_by_target[t_el.attrib["dev"].strip()] = d_el

        # Count writable non-readonly disks (excluding shareable/transient which are rejected below)
        writable_candidates = [
            d for d in all_disks
            if d["device"] == "disk" and not d["readonly"]
        ]
        multi_disk = len(writable_candidates) > 1

        planned_disks: list[dict[str, Any]] = []
        writable_plans: list[dict[str, Any]] = []
        seen_dest_paths: set[str] = set()
        required_by_fs: dict[int, dict[str, Any]] = {}
        total_required_bytes = 0

        for d in all_disks:
            target = str(d.get("target") or "")
            disk_el = disk_elements_by_target.get(target)

            # Align strictly with virt-clone disk selection: reject shareable & transient disks!
            if disk_el is not None and disk_el.find("shareable") is not None:
                blockers.append(
                    f"Disk '{target}' is marked <shareable/>; virt-clone skips shareable disks when "
                    "mapping --file arguments. Clone this VM in virt-manager."
                )
                continue
            if disk_el is not None and disk_el.find("transient") is not None:
                blockers.append(
                    f"Disk '{target}' is marked <transient/>; cloning VMs with transient disks is "
                    "not supported here. Clone this VM in virt-manager."
                )
                continue

            if d["readonly"]:
                planned_disks.append(
                    {
                        "target": target,
                        "action": "share_readonly",
                        "sourcePath": d.get("source") or "",
                        "destPath": None,
                        "sizeBytes": 0,
                    }
                )
                continue

            if d["device"] != "disk":
                blockers.append(
                    f"Writable {d['device']} device '{target}' is not supported for cloning here "
                    "(virt-clone requires an explicit destination for writable removable media). "
                    "Make it read-only or clone this VM in virt-manager."
                )
                continue

            if d["type"] != "file" or d["sourceKind"] != "file" or not d.get("source"):
                blockers.append(
                    f"Writable disk '{target}' uses '{d['type'] or d['sourceKind']}' storage; "
                    "only local standalone file-backed disks are supported for cloning here. Use virt-manager."
                )
                continue

            if disk_el is not None:
                for bad_tag in ("backingStore", "dataStore", "slices", "encryption"):
                    if disk_el.find(bad_tag) is not None or (
                        disk_el.find("source") is not None and disk_el.find("source").find(bad_tag) is not None
                    ):
                        blockers.append(
                            f"Writable disk '{target}' declares <{bad_tag}> XML; clone this VM in virt-manager."
                        )
                        break
                else:
                    bad_tag = ""
                if bad_tag:
                    continue

            src_path = str(d["source"])
            # Inspect actual image header via Phase 3.3 step-by-step qemu-img inspector:
            # rejects corrupt images, external qcow2 data-files, and non-standalone backing chains!
            try:
                img_info = inspect_replacement_image(src_path, expected_driver_type=d.get("driverType"))
            except BackendError as exc:
                blockers.append(f"Source disk '{target}': {exc.message}")
                continue
            if img_info.get("backingChain"):
                blockers.append(
                    f"Source disk '{target}' depends on an on-disk backing chain; cloning VMs with "
                    "backing-chain overlays is disabled here to ensure complete storage isolation. Use virt-manager."
                )
                continue
            src_format = str(img_info.get("format") or "").strip().lower()
            src_vsize = int(img_info.get("virtualSizeBytes") or 0)
            if src_vsize <= 0:
                blockers.append(
                    f"Source disk '{target}' has zero virtual capacity and cannot be cloned safely."
                )
                continue

            src_canon = img_info["canonicalPath"]
            try:
                src_st = os.stat(src_canon)
            except OSError as exc:
                blockers.append(f"Source disk '{target}' ('{src_canon}') could not be stated: {exc}")
                continue

            if custom_files and target in custom_files:
                dest_path = validate_path(custom_files[target], must_be_absolute=True)
            else:
                dest_path = _suggest_dest_disk_path(
                    source_path=src_canon,
                    new_name=clean_new_name,
                    target_dev=target,
                    multi_disk=multi_disk,
                    storage_dir=clean_storage_dir,
                )

            dest_dir = os.path.dirname(dest_path)
            try:
                dest_dir_canon, dest_dir_dev, dest_dir_ino = _dir_identity_strict(dest_dir)
            except OSError:
                blockers.append(f"Destination directory for disk '{target}' does not exist: '{dest_dir}'.")
                continue

            if not os.access(dest_dir_canon, os.W_OK | os.X_OK):
                warnings.append(
                    f"Destination directory '{dest_dir_canon}' is not directly writable by the current user; "
                    "ensure it belongs to a writable libvirt storage pool or choose a writable directory."
                )

            # Bind destination path inside the resolved canonical directory
            dest_final = os.path.join(dest_dir_canon, os.path.basename(dest_path))
            if os.path.lexists(dest_path) or os.path.lexists(dest_final):
                blockers.append(
                    f"Destination disk path already exists: '{dest_final}'. Pre-existing files will not be overwritten."
                )
            if dest_final in seen_dest_paths:
                blockers.append(f"Duplicate destination disk path '{dest_final}' planned for multiple disks.")
            seen_dest_paths.add(dest_final)

            if dest_final in existing_storage_paths:
                blockers.append(
                    f"Destination disk path '{dest_final}' is already referenced by an existing VM."
                )

            allocated_bytes = int(src_st.st_blocks) * 512 if hasattr(src_st, "st_blocks") else int(src_st.st_size)
            disk_required = max(int(src_st.st_size), allocated_bytes)
            total_required_bytes += disk_required

            try:
                vfs = os.statvfs(dest_dir_canon)
                avail = int(vfs.f_bavail) * int(vfs.f_frsize)
                bucket = required_by_fs.setdefault(
                    dest_dir_dev, {"dir": dest_dir_canon, "required": 0, "available": avail}
                )
                bucket["required"] += disk_required
            except OSError as exc:
                blockers.append(f"Unable to check free space on '{dest_dir_canon}': {exc}")

            entry = {
                "target": target,
                "action": "clone",
                "sourcePath": src_path,
                "sourceCanonical": src_canon,
                "sourceDev": int(img_info["dev"]),
                "sourceIno": int(img_info["ino"]),
                "sourceSizeBytes": int(img_info["sizeBytes"]),
                "sourceMtimeNs": int(img_info["mtimeNs"]),
                "sourceFormat": src_format,
                "sourceVirtualSizeBytes": src_vsize,
                "destPath": dest_final,
                "destDirCanonical": dest_dir_canon,
                "destDirDev": dest_dir_dev,
                "destDirIno": dest_dir_ino,
                "sizeBytes": disk_required,
            }
            planned_disks.append(entry)
            writable_plans.append(entry)

        # Explicitly reject diskless / read-only-only VMs (virt-clone requires at least one --file or --auto-clone)
        if not writable_plans and not any("shareable" in b.lower() or "transient" in b.lower() for b in blockers):
            blockers.append(
                f"Source VM '{source_name}' has no cloneable writable file-backed disks; "
                "cloning diskless or read-only-only VMs is not supported here. Use virt-manager."
            )

        # UEFI NVRAM isolation plan
        nvram_plan: dict[str, Any] | None = None
        os_el = root.find("os")
        nvram_el = os_el.find("nvram") if os_el is not None else None
        if nvram_el is not None:
            try:
                nvram_paths = _collect_xml_nvram_paths(root, conn, context=f"VM '{source_name}'")
            except BackendError as exc:
                nvram_paths = []
                blockers.append(exc.message)
            nvram_type = (nvram_el.attrib.get("type") or "").strip().lower()
            if nvram_type not in ("", "file"):
                blockers.append(
                    f"Source VM uses non-file UEFI NVRAM type '{nvram_type}'; clone this VM in virt-manager."
                )
            elif nvram_paths:
                src_nvram = nvram_paths[0]
                dest_nvram_raw = _suggest_dest_nvram_path(src_nvram, clean_new_name)
                nvram_dir = os.path.dirname(dest_nvram_raw)
                try:
                    nv_dir_canon, nv_dir_dev, nv_dir_ino = _dir_identity_strict(nvram_dir)
                except OSError:
                    blockers.append(f"Destination UEFI NVRAM directory does not exist: '{nvram_dir}'.")
                    nv_dir_canon, nv_dir_dev, nv_dir_ino = nvram_dir, -1, -1

                dest_nvram = os.path.join(nv_dir_canon, os.path.basename(dest_nvram_raw))
                if os.path.lexists(dest_nvram_raw) or os.path.lexists(dest_nvram):
                    blockers.append(f"Destination UEFI NVRAM file already exists: '{dest_nvram}'.")
                elif dest_nvram in seen_dest_paths:
                    blockers.append(f"Destination UEFI NVRAM path '{dest_nvram}' collides with a planned disk path.")
                elif dest_nvram in existing_storage_paths:
                    blockers.append(f"Destination UEFI NVRAM path '{dest_nvram}' is already referenced by another VM.")

                src_nvram_exists = os.path.exists(src_nvram)
                nvram_size = 0
                if src_nvram_exists:
                    try:
                        nvram_size = int(os.stat(src_nvram).st_size)
                    except OSError:
                        nvram_size = 512 * 1024
                else:
                    nvram_size = 512 * 1024
                total_required_bytes += nvram_size

                if nv_dir_dev >= 0:
                    try:
                        vfs = os.statvfs(nv_dir_canon)
                        avail = int(vfs.f_bavail) * int(vfs.f_frsize)
                        bucket = required_by_fs.setdefault(
                            nv_dir_dev, {"dir": nv_dir_canon, "required": 0, "available": avail}
                        )
                        bucket["required"] += nvram_size
                    except OSError:
                        pass

                nvram_plan = {
                    "sourcePath": src_nvram,
                    "sourceExists": src_nvram_exists,
                    "destPath": dest_nvram,
                    "destDirCanonical": nv_dir_canon,
                    "destDirDev": nv_dir_dev,
                    "destDirIno": nv_dir_ino,
                    "sizeBytes": nvram_size,
                }

        # Validate available capacity per target filesystem (with headroom)
        min_available: int | None = None
        for bucket in required_by_fs.values():
            avail = int(bucket["available"])
            req = int(bucket["required"])
            headroom = max(_MIN_SPACE_HEADROOM_BYTES, req // 20) if req > 0 else 0
            needed = req + headroom
            if min_available is None or avail < min_available:
                min_available = avail
            if needed > avail:
                blockers.append(
                    f"Insufficient free space on '{bucket['dir']}': "
                    f"need ~{_format_bytes_human(needed)} (including safety headroom), "
                    f"available {_format_bytes_human(avail)}."
                )

        can_proceed = (len(blockers) == 0) and (config_fp is not None) and (virt_clone_bin is not None) and (len(writable_plans) > 0)
        plan_fp = (
            _compute_clone_plan_fingerprint(
                source_uuid=normalized,
                source_name=source_name,
                source_config_fp=config_fp,
                new_name=clean_new_name,
                writable_disks=writable_plans,
                nvram_plan=nvram_plan,
            )
            if can_proceed and config_fp is not None
            else None
        )
        argv_preview = (
            _build_virt_clone_argv(
                virt_clone_bin=virt_clone_bin,
                uri=uri,
                source_name=source_name,
                new_name=clean_new_name,
                writable_disks=writable_plans,
                nvram_plan=nvram_plan,
            )
            if virt_clone_bin is not None and len(writable_plans) > 0
            else []
        )

        return {
            "sourceUuid": normalized,
            "sourceName": source_name,
            "newName": clean_new_name,
            "storageDir": clean_storage_dir,
            "disks": planned_disks,
            "nvram": nvram_plan,
            "spaceSummary": {
                "requiredBytes": total_required_bytes,
                "availableBytes": min_available,
            },
            "warnings": warnings,
            "blockers": blockers,
            "canProceed": can_proceed,
            "configFingerprint": config_fp,
            "planFingerprint": plan_fp,
            "argvPreview": argv_preview,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _verify_source_and_dest_dirs_prelaunch(
    conn: Any,
    libvirt_mod: Any,
    *,
    source_uuid: str,
    expected_config_fp: str,
    clone_name: str,
    writable_plans: list[dict[str, Any]],
    nvram_plan: dict[str, Any] | None,
) -> str:
    """Tight pre-launch revalidation immediately before spawning ``virt-clone``.

    Returns the verified secure inactive source XML snapshot.
    """
    dom = _lookup_domain_by_uuid(conn, source_uuid, libvirt_mod)
    if not dom.isPersistent():
        raise BackendError("INVALID_STATE", f"Source VM '{dom.name()}' is no longer persistent; clone aborted.")
    cur_state = _domain_state_name(dom)
    if cur_state != "shutoff":
        raise BackendError(
            "INVALID_STATE",
            f"Source VM '{dom.name()}' became active ({cur_state}) before clone launch; aborted.",
        )
    has_ms, ms_err = _check_managed_save(dom, libvirt_mod)
    if ms_err:
        raise BackendError("DEPENDENCY_CHECK_FAILED", ms_err)
    if has_ms:
        raise BackendError("HAS_MANAGED_SAVE", f"Source VM '{dom.name()}' entered managed-save before launch; aborted.")

    src_xml = read_inactive_domain_xml(dom, libvirt_mod, require_secure=True)
    if compute_config_fingerprint(source_uuid, src_xml) != expected_config_fp:
        raise BackendError("CONFIG_CHANGED", "Source VM configuration changed immediately before clone launch; aborted.")

    try:
        conn.lookupByName(clone_name)
        raise BackendError("DOMAIN_EXISTS", f"A VM named '{clone_name}' already exists; clone aborted.")
    except BackendError:
        raise
    except Exception:
        pass

    # Verify source files unchanged, destination directory identities unchanged, and destination paths absent
    for d in writable_plans:
        try:
            src_c = os.path.realpath(d["sourcePath"], strict=True)
            st = os.stat(src_c)
        except OSError as exc:
            raise BackendError("PLAN_CHANGED", f"Source disk '{d['target']}' changed or disappeared: {exc}") from exc
        if (
            src_c != d["sourceCanonical"]
            or int(st.st_dev) != int(d["sourceDev"])
            or int(st.st_ino) != int(d["sourceIno"])
            or int(st.st_size) != int(d["sourceSizeBytes"])
            or int(st.st_mtime_ns) != int(d["sourceMtimeNs"])
        ):
            raise BackendError("PLAN_CHANGED", f"Source disk '{d['target']}' changed before clone launch; aborted.")

        try:
            dc, dd, di = _dir_identity_strict(os.path.dirname(d["destPath"]))
        except OSError as exc:
            raise BackendError("PLAN_CHANGED", f"Destination directory for '{d['target']}' disappeared: {exc}") from exc
        if (dc, dd, di) != (d["destDirCanonical"], int(d["destDirDev"]), int(d["destDirIno"])):
            raise BackendError("PLAN_CHANGED", f"Destination directory for '{d['target']}' changed before launch; aborted.")
        if os.path.lexists(d["destPath"]):
            raise BackendError("DESTINATION_EXISTS", f"Destination path '{d['destPath']}' already exists; aborted.")

    if nvram_plan is not None:
        try:
            nc, nd, ni = _dir_identity_strict(os.path.dirname(nvram_plan["destPath"]))
        except OSError as exc:
            raise BackendError("PLAN_CHANGED", f"Destination NVRAM directory disappeared: {exc}") from exc
        if (nc, nd, ni) != (nvram_plan["destDirCanonical"], int(nvram_plan["destDirDev"]), int(nvram_plan["destDirIno"])):
            raise BackendError("PLAN_CHANGED", "Destination NVRAM directory changed before launch; aborted.")
        if os.path.lexists(nvram_plan["destPath"]):
            raise BackendError("DESTINATION_EXISTS", f"Destination NVRAM '{nvram_plan['destPath']}' already exists; aborted.")

    return src_xml


def _check_qcow2_integrity(path_str: str) -> None:
    """Run read-only ``qemu-img check`` on a cloned qcow2 image to detect structural corruption."""
    binary = shutil.which("qemu-img")
    if binary is None:
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            "qemu-img is unavailable to verify cloned qcow2 image integrity.",
        )
    try:
        proc = subprocess.run(
            [binary, "check", "-f", "qcow2", "--output=json", path_str],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Unable to run qcow2 integrity check on '{path_str}': {exc}",
        ) from exc

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"exit status {proc.returncode}").strip()
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Cloned qcow2 image '{path_str}' failed integrity check: {detail}",
        )
    try:
        parsed = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError as exc:
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Unable to parse qemu-img check output for '{path_str}': {exc}",
        ) from exc
    if not isinstance(parsed, dict):
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Unexpected qemu-img check output for '{path_str}'.",
        )
    if int(parsed.get("corruptions") or 0) > 0 or int(parsed.get("check-errors") or 0) > 0:
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Cloned qcow2 image '{path_str}' reported corruptions during verification.",
        )


def verify_cloned_domain(
    conn: Any,
    libvirt_mod: Any,
    *,
    source_uuid: str,
    source_xml: str,
    clone_name: str,
    expected_writable_plans: list[dict[str, Any]],
    expected_nvram_plan: dict[str, Any] | None,
) -> dict[str, Any]:
    """Post-clone verification confirming destination definition, integrity, and complete peer isolation."""
    src_root = ET.fromstring(source_xml)
    src_macs = {i["mac"] for i in extract_interfaces_config(src_root) if i.get("mac")}
    src_disks = {
        d["target"]: d["source"]
        for d in extract_disks_config(src_root)
        if d["device"] == "disk" and not d["readonly"] and d.get("source")
    }
    src_disk_identities: set[tuple[str, tuple[int, int] | None]] = {
        _file_identity_for_existing_path(p) for p in src_disks.values()
    }
    src_nvram_paths = _collect_xml_nvram_paths(src_root, conn, context="source VM")
    src_nvram_identities: set[tuple[str, tuple[int, int] | None]] = {
        _file_identity_for_existing_path(p) for p in src_nvram_paths
    }
    all_src_identities = src_disk_identities | src_nvram_identities

    try:
        clone_dom = conn.lookupByName(clone_name)
    except Exception as exc:
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Cloned domain '{clone_name}' was not found in libvirt after virt-clone exited: {exc}",
        ) from exc

    clone_uuid = clone_dom.UUIDString().lower()
    if clone_uuid == source_uuid.lower():
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Cloned domain '{clone_name}' shares the same UUID ({clone_uuid}) as the source VM.",
        )
    if not clone_dom.isPersistent():
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Cloned domain '{clone_name}' is not persistent.",
        )

    clone_xml = read_inactive_domain_xml(clone_dom, libvirt_mod, require_secure=False)
    verified_clone_fp = compute_config_fingerprint(clone_uuid, clone_xml)
    clone_root = ET.fromstring(clone_xml)

    # Recheck storage exclusivity across ALL other domains (including source, peers, backing chains,
    # dataStores, NVRAM, and snapshots), excluding ONLY the verified clone domain itself!
    try:
        peer_paths, peer_devinos = _collect_all_existing_storage_identities(
            conn,
            libvirt_mod,
            exclude_uuids={clone_uuid},
        )
    except BackendError as exc:
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Unable to verify peer storage exclusivity after cloning: {exc.message}",
        ) from exc

    # 1. Verify disjoint MAC addresses (and uniqueness within the clone)
    clone_ifaces = extract_interfaces_config(clone_root)
    clone_macs: list[str] = []
    seen_clone_macs: set[str] = set()
    for iface in clone_ifaces:
        m = iface.get("mac")
        if not m:
            continue
        if m in src_macs:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned domain '{clone_name}' shares MAC address '{m}' with the source VM.",
            )
        if m in seen_clone_macs:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned domain '{clone_name}' contains duplicate MAC address '{m}'.",
            )
        seen_clone_macs.add(m)
        clone_macs.append(m)

    # 2. Require EXACT match between planned and resulting writable disk target sets!
    clone_disks_cfg = extract_disks_config(clone_root)
    clone_devices_el = clone_root.find("devices")
    clone_disk_els_by_target: dict[str, ET.Element] = {}
    if clone_devices_el is not None:
        for d_el in clone_devices_el.findall("disk"):
            t_el = d_el.find("target")
            if t_el is not None and t_el.attrib.get("dev"):
                clone_disk_els_by_target[t_el.attrib["dev"].strip()] = d_el

    clone_writable_by_target: dict[str, dict[str, Any]] = {}
    for d in clone_disks_cfg:
        if d["readonly"]:
            continue
        t = str(d.get("target") or "")
        if d["device"] != "disk":
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned domain '{clone_name}' contains unexpected writable {d['device']} device '{t}'.",
            )
        if d["type"] != "file" or d["sourceKind"] != "file" or not d.get("source"):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned domain '{clone_name}' has unexpected non-file writable disk '{t}'.",
            )
        clone_writable_by_target[t] = d

    expected_plans_by_target = {str(p["target"]): p for p in expected_writable_plans}
    if set(clone_writable_by_target.keys()) != set(expected_plans_by_target.keys()):
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            (
                f"Cloned domain '{clone_name}' writable disks {sorted(clone_writable_by_target.keys())} "
                f"do not match planned targets {sorted(expected_plans_by_target.keys())}."
            ),
        )

    verified_disks: list[dict[str, str]] = []
    verified_disk_snapshots: list[dict[str, Any]] = []
    seen_clone_disk_identities: set[tuple[str, tuple[int, int]]] = set()

    for target, exp_plan in expected_plans_by_target.items():
        clone_disk_cfg = clone_writable_by_target[target]
        actual_dest = str(clone_disk_cfg["source"])
        expected_dest = str(exp_plan["destPath"])
        c_el = clone_disk_els_by_target.get(target)
        if c_el is not None:
            for bad_tag in ("backingStore", "dataStore", "shareable", "transient", "slices", "encryption"):
                if c_el.find(bad_tag) is not None or (
                    c_el.find("source") is not None and c_el.find("source").find(bad_tag) is not None
                ):
                    raise BackendError(
                        "CLONE_VERIFICATION_FAILED",
                        f"Cloned disk '{target}' unexpectedly declares <{bad_tag}> XML.",
                    )

        # Revalidate destination directory identity strictly against the reviewed plan
        try:
            dc, dd, di = _dir_identity_strict(os.path.dirname(expected_dest))
        except OSError as exc:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Destination directory for cloned disk '{target}' disappeared: {exc}",
            ) from exc
        if (dc, dd, di) != (
            str(exp_plan["destDirCanonical"]),
            int(exp_plan["destDirDev"]),
            int(exp_plan["destDirIno"]),
        ):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Destination directory identity for cloned disk '{target}' changed during cloning.",
            )

        # Reject symlinks at the destination path and compare directly against expected_dest
        # (never re-resolving expected_dest through a newly planted symlink!).
        if os.path.islink(expected_dest) or os.path.islink(actual_dest):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned disk '{target}' ('{actual_dest}') is a symbolic link; symlinks are not permitted.",
            )
        try:
            dest_canon = os.path.realpath(actual_dest, strict=True)
            lst = os.lstat(dest_canon)
        except OSError as exc:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned disk '{target}' ('{actual_dest}') does not exist on disk: {exc}",
            ) from exc
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned disk '{target}' ('{dest_canon}') is not a regular file.",
            )
        dest_devino = (int(lst.st_dev), int(lst.st_ino))

        if dest_canon != expected_dest:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned disk '{target}' resolved to '{dest_canon}', expected reviewed destination '{expected_dest}'.",
            )

        # Verify exclusivity against ALL other domains (source + peers + snapshots + backing chains)
        if dest_canon in peer_paths or dest_devino in peer_devinos:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned disk '{target}' ('{dest_canon}') is shared with another VM or snapshot.",
            )

        for src_canon, src_devino in all_src_identities:
            if dest_canon == src_canon or (src_devino is not None and dest_devino == src_devino):
                raise BackendError(
                    "CLONE_VERIFICATION_FAILED",
                    f"Cloned disk '{target}' ('{dest_canon}') is not isolated from source VM storage.",
                )

        if any(dest_canon == c or dest_devino == di for c, di in seen_clone_disk_identities):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned disk '{target}' ('{dest_canon}') shares storage with another disk on the clone.",
            )
        seen_clone_disk_identities.add((dest_canon, dest_devino))

        # Inspect cloned image header: format, virtual capacity, XML driver match, corruption,
        # external data files, and unexpected backing dependencies!
        try:
            info = _run_qemu_img_single_json(dest_canon)
        except BackendError as exc:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Unable to inspect cloned disk '{target}' ('{dest_canon}'): {exc.message}",
            ) from exc

        fmt_specific = info.get("format-specific") or {}
        if isinstance(fmt_specific, dict):
            fmt_data = fmt_specific.get("data") or {}
            if isinstance(fmt_data, dict) and fmt_data.get("corrupt") is True:
                raise BackendError(
                    "CLONE_VERIFICATION_FAILED",
                    f"Cloned disk '{target}' ('{dest_canon}') is flagged as corrupt by qemu-img.",
                )

        detected_format = str(info.get("format") or "").strip().lower()
        expected_format = str(exp_plan.get("sourceFormat") or "").strip().lower()
        if not detected_format or (expected_format and detected_format != expected_format):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                (
                    f"Cloned disk '{target}' format ('{detected_format or 'unknown'}') does not match "
                    f"source format ('{expected_format}')."
                ),
            )

        raw_vsize = info.get("virtual-size")
        expected_vsize = int(exp_plan.get("sourceVirtualSizeBytes") or 0)
        if isinstance(raw_vsize, bool) or not isinstance(raw_vsize, int) or raw_vsize <= 0:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned disk '{target}' ('{dest_canon}') has invalid or zero virtual capacity.",
            )
        if expected_vsize > 0 and raw_vsize != expected_vsize:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                (
                    f"Cloned disk '{target}' virtual capacity ({raw_vsize} bytes) does not match "
                    f"source capacity ({expected_vsize} bytes)."
                ),
            )

        xml_driver_type = str(clone_disk_cfg.get("driverType") or "").strip().lower()
        if xml_driver_type != detected_format:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                (
                    f"Cloned disk '{target}' XML driver format ('{xml_driver_type or 'unspecified'}') "
                    f"does not match detected image format ('{detected_format}')."
                ),
            )

        ext_df = _extract_external_data_file(info, dest_canon)
        if ext_df is not None:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned disk '{target}' ('{dest_canon}') references an external qcow2 data file ('{ext_df}').",
            )
        raw_backing = info.get("backing-filename") or info.get("full-backing-filename")
        if isinstance(raw_backing, str) and raw_backing != "":
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned disk '{target}' ('{dest_canon}') unexpectedly references a backing image ('{raw_backing}').",
            )

        if detected_format == "qcow2":
            _check_qcow2_integrity(dest_canon)

        verified_disks.append({"target": target, "path": dest_canon})
        verified_disk_snapshots.append(
            {
                "target": target,
                "path": dest_canon,
                "destDirCanonical": str(exp_plan["destDirCanonical"]),
                "destDirDev": int(exp_plan["destDirDev"]),
                "destDirIno": int(exp_plan["destDirIno"]),
                "dev": int(lst.st_dev),
                "ino": int(lst.st_ino),
                "sizeBytes": int(lst.st_size),
                "mtimeNs": int(lst.st_mtime_ns),
            }
        )

    # 3. Verify UEFI NVRAM against the reviewed plan (directory identity, no symlinks, peer exclusivity)
    verified_nvram: str | None = None
    verified_nvram_snapshot: dict[str, Any] | None = None
    clone_nvrams = _collect_xml_nvram_paths(clone_root, conn, context=f"clone '{clone_name}'")
    if expected_nvram_plan is not None:
        if not clone_nvrams:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned domain '{clone_name}' is missing planned UEFI NVRAM '{expected_nvram_plan['destPath']}'.",
            )
        expected_nv = str(expected_nvram_plan["destPath"])
        try:
            nc, nd, ni = _dir_identity_strict(os.path.dirname(expected_nv))
        except OSError as exc:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Destination UEFI NVRAM directory disappeared during cloning: {exc}",
            ) from exc
        if (nc, nd, ni) != (
            str(expected_nvram_plan["destDirCanonical"]),
            int(expected_nvram_plan["destDirDev"]),
            int(expected_nvram_plan["destDirIno"]),
        ):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                "Destination UEFI NVRAM directory identity changed during cloning.",
            )
        if os.path.islink(expected_nv) or os.path.islink(clone_nvrams[0]):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned domain '{clone_name}' UEFI NVRAM ('{clone_nvrams[0]}') is a symbolic link.",
            )
        nv_canon, nv_devino = _file_identity_for_existing_path(clone_nvrams[0])
        if nv_canon != expected_nv:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                (
                    f"Cloned domain '{clone_name}' UEFI NVRAM path '{nv_canon}' does not match "
                    f"reviewed destination '{expected_nv}'."
                ),
            )
        if expected_nvram_plan.get("sourceExists") and nv_devino is None:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned domain '{clone_name}' UEFI NVRAM file '{nv_canon}' was not created on disk.",
            )
        nv_lst: os.stat_result | None = None
        if nv_devino is not None:
            try:
                nv_lst = os.lstat(nv_canon)
            except OSError as exc:
                raise BackendError(
                    "CLONE_VERIFICATION_FAILED",
                    f"Unable to stat cloned UEFI NVRAM '{nv_canon}': {exc}",
                ) from exc
            if stat.S_ISLNK(nv_lst.st_mode) or not stat.S_ISREG(nv_lst.st_mode):
                raise BackendError(
                    "CLONE_VERIFICATION_FAILED",
                    f"Cloned domain '{clone_name}' UEFI NVRAM ('{nv_canon}') is not a regular file.",
                )
        if nv_canon in peer_paths or (nv_devino is not None and nv_devino in peer_devinos):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned domain '{clone_name}' UEFI NVRAM ('{nv_canon}') is shared with another VM.",
            )
        for src_canon, src_devino in all_src_identities:
            if nv_canon == src_canon or (nv_devino is not None and src_devino is not None and nv_devino == src_devino):
                raise BackendError(
                    "CLONE_VERIFICATION_FAILED",
                    f"Cloned domain '{clone_name}' UEFI NVRAM ('{nv_canon}') is not isolated from source storage.",
                )
        for d_canon, d_devino in seen_clone_disk_identities:
            if nv_canon == d_canon or (nv_devino is not None and nv_devino == d_devino):
                raise BackendError(
                    "CLONE_VERIFICATION_FAILED",
                    f"Cloned domain '{clone_name}' UEFI NVRAM ('{nv_canon}') collides with a clone disk.",
                )
        verified_nvram = nv_canon
        verified_nvram_snapshot = {
            "path": nv_canon,
            "destDirCanonical": str(expected_nvram_plan["destDirCanonical"]),
            "destDirDev": int(expected_nvram_plan["destDirDev"]),
            "destDirIno": int(expected_nvram_plan["destDirIno"]),
            "exists": nv_lst is not None,
            "dev": int(nv_lst.st_dev) if nv_lst is not None else None,
            "ino": int(nv_lst.st_ino) if nv_lst is not None else None,
            "sizeBytes": int(nv_lst.st_size) if nv_lst is not None else None,
            "mtimeNs": int(nv_lst.st_mtime_ns) if nv_lst is not None else None,
        }
    elif clone_nvrams:
        nv_canon, nv_devino = _file_identity_for_existing_path(clone_nvrams[0])
        if nv_canon in peer_paths or (nv_devino is not None and nv_devino in peer_devinos):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned domain '{clone_name}' shares UEFI NVRAM ('{nv_canon}') with another VM.",
            )
        for src_canon, src_devino in all_src_identities:
            if nv_canon == src_canon or (nv_devino is not None and src_devino is not None and nv_devino == src_devino):
                raise BackendError(
                    "CLONE_VERIFICATION_FAILED",
                    f"Cloned domain '{clone_name}' shares UEFI NVRAM ('{nv_canon}') with source storage.",
                )

    # 4. Lightweight final revalidation immediately before reporting success:
    #    Catches concurrent XML or destination-file changes that occurred during peer inspection
    #    or qemu-img integrity checks (within the non-atomic boundary of separate libvirt calls).
    try:
        fresh_clone_dom = conn.lookupByUUIDString(clone_uuid)
    except Exception as exc:
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Cloned domain '{clone_name}' ({clone_uuid}) disappeared during final verification: {exc}",
        ) from exc
    if not fresh_clone_dom.isPersistent():
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Cloned domain '{clone_name}' lost persistence during final verification.",
        )
    fresh_name = fresh_clone_dom.name()
    if fresh_name != clone_name:
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Cloned domain name changed from '{clone_name}' to '{fresh_name}' during final verification.",
        )
    fresh_clone_xml = read_inactive_domain_xml(fresh_clone_dom, libvirt_mod, require_secure=False)
    if compute_config_fingerprint(clone_uuid, fresh_clone_xml) != verified_clone_fp:
        raise BackendError(
            "CLONE_VERIFICATION_FAILED",
            f"Cloned domain '{clone_name}' configuration changed during integrity verification; review manually.",
        )

    for snap in verified_disk_snapshots:
        p = snap["path"]
        try:
            dc, dd, di = _dir_identity_strict(os.path.dirname(p))
        except OSError as exc:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Destination directory for cloned disk '{snap['target']}' disappeared during final revalidation: {exc}",
            ) from exc
        if (dc, dd, di) != (snap["destDirCanonical"], snap["destDirDev"], snap["destDirIno"]):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Destination directory for cloned disk '{snap['target']}' changed during final revalidation.",
            )
        if os.path.islink(p):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned disk '{snap['target']}' became a symbolic link during final revalidation.",
            )
        try:
            cur_canon = os.path.realpath(p, strict=True)
            cur_lst = os.lstat(cur_canon)
        except OSError as exc:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned disk '{snap['target']}' disappeared during final revalidation: {exc}",
            ) from exc
        if (
            cur_canon != p
            or stat.S_ISLNK(cur_lst.st_mode)
            or not stat.S_ISREG(cur_lst.st_mode)
            or int(cur_lst.st_dev) != snap["dev"]
            or int(cur_lst.st_ino) != snap["ino"]
            or int(cur_lst.st_size) != snap["sizeBytes"]
            or int(cur_lst.st_mtime_ns) != snap["mtimeNs"]
        ):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned disk '{snap['target']}' ('{p}') changed on disk during final verification.",
            )

    if verified_nvram_snapshot is not None:
        np = verified_nvram_snapshot["path"]
        try:
            nc, nd, ni = _dir_identity_strict(os.path.dirname(np))
        except OSError as exc:
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Destination UEFI NVRAM directory disappeared during final revalidation: {exc}",
            ) from exc
        if (nc, nd, ni) != (
            verified_nvram_snapshot["destDirCanonical"],
            verified_nvram_snapshot["destDirDev"],
            verified_nvram_snapshot["destDirIno"],
        ):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                "Destination UEFI NVRAM directory changed during final revalidation.",
            )
        if os.path.islink(np):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Cloned UEFI NVRAM '{np}' became a symbolic link during final revalidation.",
            )
        if verified_nvram_snapshot["exists"]:
            try:
                cur_nc = os.path.realpath(np, strict=True)
                cur_nlst = os.lstat(cur_nc)
            except OSError as exc:
                raise BackendError(
                    "CLONE_VERIFICATION_FAILED",
                    f"Cloned UEFI NVRAM '{np}' disappeared during final revalidation: {exc}",
                ) from exc
            if (
                cur_nc != np
                or stat.S_ISLNK(cur_nlst.st_mode)
                or not stat.S_ISREG(cur_nlst.st_mode)
                or int(cur_nlst.st_dev) != verified_nvram_snapshot["dev"]
                or int(cur_nlst.st_ino) != verified_nvram_snapshot["ino"]
                or int(cur_nlst.st_size) != verified_nvram_snapshot["sizeBytes"]
                or int(cur_nlst.st_mtime_ns) != verified_nvram_snapshot["mtimeNs"]
            ):
                raise BackendError(
                    "CLONE_VERIFICATION_FAILED",
                    f"Cloned UEFI NVRAM '{np}' changed on disk during final verification.",
                )
        elif os.path.lexists(np):
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Unexpected UEFI NVRAM file appeared at '{np}' during final verification.",
            )

    return {
        "cloneUuid": clone_uuid,
        "cloneName": clone_name,
        "macs": clone_macs,
        "disks": verified_disks,
        "nvram": verified_nvram,
    }


def _verify_source_unchanged_postclone(
    conn: Any,
    libvirt_mod: Any,
    *,
    source_uuid: str,
    expected_config_fp: str,
    writable_plans: list[dict[str, Any]],
) -> None:
    """Detect whether the source VM became active or changed during cloning."""
    dom = _lookup_domain_by_uuid(conn, source_uuid, libvirt_mod)
    if not dom.isPersistent():
        raise BackendError("CLONE_SOURCE_CHANGED", f"Source VM '{dom.name()}' lost persistence during cloning.")
    cur_state = _domain_state_name(dom)
    if cur_state != "shutoff":
        raise BackendError(
            "CLONE_SOURCE_CHANGED",
            f"Source VM '{dom.name()}' became active ({cur_state}) during cloning; clone consistency cannot be guaranteed.",
        )
    has_ms, ms_err = _check_managed_save(dom, libvirt_mod)
    if ms_err or has_ms:
        raise BackendError(
            "CLONE_SOURCE_CHANGED",
            f"Source VM '{dom.name()}' entered managed-save state during cloning; clone consistency cannot be guaranteed.",
        )
    src_xml = read_inactive_domain_xml(dom, libvirt_mod, require_secure=True)
    if compute_config_fingerprint(source_uuid, src_xml) != expected_config_fp:
        raise BackendError(
            "CLONE_SOURCE_CHANGED",
            f"Source VM '{dom.name()}' configuration changed during cloning; review the clone manually.",
        )
    for d in writable_plans:
        try:
            src_c = os.path.realpath(d["sourcePath"], strict=True)
            st = os.stat(src_c)
        except OSError as exc:
            raise BackendError("CLONE_SOURCE_CHANGED", f"Source disk '{d['target']}' changed during cloning: {exc}") from exc
        if (
            src_c != d["sourceCanonical"]
            or int(st.st_dev) != int(d["sourceDev"])
            or int(st.st_ino) != int(d["sourceIno"])
            or int(st.st_size) != int(d["sourceSizeBytes"])
            or int(st.st_mtime_ns) != int(d["sourceMtimeNs"])
        ):
            raise BackendError(
                "CLONE_SOURCE_CHANGED",
                f"Source disk '{d['target']}' was modified during cloning; clone consistency cannot be guaranteed.",
            )


def _report_partial_artifacts(
    uri: str,
    *,
    source_uuid: str,
    clone_name: str,
    planned_dest_paths: list[str],
) -> list[str]:
    """Inspect and report any potentially created artifacts WITHOUT deleting anything automatically.

    Preserves every file and domain untouched so unproven cleanup can never destroy
    pre-existing files or another client's VM/storage.
    """
    libvirt = _import_libvirt()
    no_domain = int(getattr(libvirt, "VIR_ERR_NO_DOMAIN", 42))
    artifacts: list[str] = []

    conn, _st, _err = open_connection(uri, require_write=False)
    if conn is None:
        artifacts.append(f"Domain '{clone_name}' (status unknown: libvirt unavailable; inspect manually)")
    else:
        try:
            try:
                dom = conn.lookupByName(clone_name)
                if dom.UUIDString().lower() != source_uuid.lower():
                    artifacts.append(f"Domain '{clone_name}' (UUID {dom.UUIDString().lower()}; preserved for manual review)")
            except Exception as exc:
                err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
                if err_code != no_domain:
                    artifacts.append(
                        f"Domain '{clone_name}' (status unknown: lookup failed ({exc}); inspect manually)"
                    )
        finally:
            try:
                conn.close()
            except Exception:
                pass

    for path in planned_dest_paths:
        if os.path.lexists(path):
            artifacts.append(f"{path} (preserved for manual review/removal)")

    return artifacts


def _pgid_alive(pgid: int) -> bool:
    """Return True while at least one live (non-zombie) process remains in process group ``pgid``."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    except OSError:
        return False

    # On Linux, killpg(pgid, 0) still succeeds for dead zombies awaiting reaping by a parent/subreaper.
    # Inspect /proc/<pid>/stat so dead zombies do not stall cancellation after SIGTERM/SIGKILL.
    if os.path.isdir("/proc"):
        found_live = False
        try:
            with os.scandir("/proc") as entries:
                for ent in entries:
                    if not ent.name.isdigit():
                        continue
                    try:
                        with open(f"/proc/{ent.name}/stat", "r", encoding="utf-8", errors="replace") as fh:
                            raw = fh.read()
                    except OSError:
                        continue
                    rp = raw.rfind(")")
                    if rp < 0:
                        continue
                    fields = raw[rp + 2 :].split()
                    if len(fields) < 3:
                        continue
                    state = fields[0]
                    try:
                        pgrp = int(fields[2])
                    except ValueError:
                        continue
                    if pgrp == pgid and state not in ("Z", "X", "x"):
                        found_live = True
                        break
            return found_live
        except OSError:
            pass
    return True


def _signal_clone_proc(proc: Any, sig: int, *, pgid: int | None = None) -> None:
    """Deliver ``sig`` to the retained clone process group ``pgid`` (surviving leader exit), else to ``proc``."""
    if isinstance(pgid, int) and pgid > 0:
        try:
            os.killpg(pgid, sig)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    pid = getattr(proc, "pid", None)
    if isinstance(pid, int) and pid > 0:
        try:
            if os.getpgid(pid) == pid:
                os.killpg(pid, sig)
                return
        except ProcessLookupError:
            return
        except OSError:
            pass
    try:
        if sig == signal.SIGKILL:
            proc.kill()
        else:
            proc.terminate()
    except OSError:
        pass


def _ensure_pgid_terminated(
    proc: Any,
    pgid: int | None,
    *,
    termination_started_at: float | None,
    grace_seconds: float,
    kill_wait_seconds: float = 1.0,
) -> bool:
    """Ensure the entire clone process group has terminated before collecting artifacts or returning.

    Returns ``True`` when termination is confirmed (neither ``proc`` nor any live member of
    ``pgid`` remains alive), or ``False`` if the bounded kill deadline expires with surviving
    processes still running.
    """
    if proc is not None and proc.poll() is not None:
        try:
            proc.wait(timeout=0.5)
        except Exception:
            pass

    def _any_alive() -> bool:
        if proc is not None and proc.poll() is None:
            return True
        if pgid is not None and pgid > 0 and _pgid_alive(pgid):
            return True
        return False

    if not _any_alive():
        return True

    grace = max(0.05, float(grace_seconds))
    started = termination_started_at
    if started is None:
        started = time.monotonic()
        _signal_clone_proc(proc, signal.SIGTERM, pgid=pgid)

    while _any_alive():
        if proc is not None and proc.poll() is not None:
            try:
                proc.wait(timeout=0.1)
            except Exception:
                pass
        if not _any_alive():
            return True
        if (time.monotonic() - started) >= grace:
            _signal_clone_proc(proc, signal.SIGKILL, pgid=pgid)
            kill_deadline = time.monotonic() + max(0.05, float(kill_wait_seconds))
            while _any_alive() and time.monotonic() < kill_deadline:
                if proc is not None and proc.poll() is not None:
                    try:
                        proc.wait(timeout=0.05)
                    except Exception:
                        pass
                time.sleep(0.02)
            return not _any_alive()
        time.sleep(0.02)
    return True


def run_clone_job(
    uri: str,
    domain_uuid: str,
    *,
    new_name: Any,
    expected_config_fingerprint: Any,
    expected_plan_fingerprint: Any,
    storage_dir: Any = None,
    custom_files: dict[str, str] | None = None,
    emit: Callable[[dict[str, Any]], None],
    timeout: float | None = None,
    cancel_check: Callable[[], bool] | None = None,
    cancel_grace_seconds: float = DEFAULT_CANCEL_GRACE_SECONDS,
    kill_wait_seconds: float = 1.0,
) -> dict[str, Any]:
    """Execute a validated asynchronous ``virt-clone`` job with bounded process-group cancellation and full verification."""
    deadline = JobDeadline(timeout, cancel_check)
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    clean_new_name = validate_resource_name(new_name)
    expected_cfg_fp = validate_config_fingerprint(expected_config_fingerprint)
    expected_plan_fp = _validate_clone_plan_fingerprint(expected_plan_fingerprint)

    cancel_event = threading.Event()
    proc_holder: list[Any] = [None]
    pgid_holder: list[int | None] = [None]
    signal_term_at: list[float | None] = [None]
    prev_sigterm = None
    prev_sigint = None

    def _handle_cancel_signal(_signum: int, _frame: Any) -> None:
        # Defer termination & reporting cleanly (never abort mid-verification without reporting artifacts)
        cancel_event.set()
        if signal_term_at[0] is None:
            signal_term_at[0] = time.monotonic()
        active_proc = proc_holder[0]
        active_pgid = pgid_holder[0]
        if active_pgid is not None or active_proc is not None:
            try:
                _signal_clone_proc(active_proc, signal.SIGTERM, pgid=active_pgid)
            except Exception:
                pass

    try:
        if threading.current_thread() is threading.main_thread():
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_cancel_signal)
            prev_sigint = signal.signal(signal.SIGINT, _handle_cancel_signal)

        emit({"event": "stage", "stage": "validating", "message": f"Re-validating clone plan for '{clean_new_name}'…"})
        plan = inspect_clone_plan(
            uri,
            normalized,
            new_name=clean_new_name,
            storage_dir=storage_dir,
            custom_files=custom_files,
        )
        if not plan["canProceed"]:
            raise BackendError(
                "CLONE_BLOCKED",
                "; ".join(plan["blockers"]) or "Clone preflight checks failed.",
                details={"blockers": plan["blockers"]},
            )
        if plan["configFingerprint"] != expected_cfg_fp:
            raise BackendError(
                "CONFIG_CHANGED",
                "Source VM configuration changed since the clone plan was reviewed. Review and retry.",
            )
        if plan["planFingerprint"] != expected_plan_fp:
            raise BackendError(
                "PLAN_CHANGED",
                "Clone plan changed before launch (source disks or destination changed). Review and retry.",
            )

        writable_plans = [d for d in plan["disks"] if d["action"] == "clone" and d.get("destPath")]
        writable_dests: dict[str, str] = {d["target"]: d["destPath"] for d in writable_plans}
        nvram_plan: dict[str, Any] | None = plan.get("nvram")
        planned_dest_paths: list[str] = list(writable_dests.values())
        if nvram_plan is not None:
            planned_dest_paths.append(nvram_plan["destPath"])

        if cancel_event.is_set() or deadline():
            raise BackendError(
                "CLONE_CANCELLED",
                f"Clone of '{plan['sourceName']}' was cancelled before launch.",
                details={"partialArtifacts": [], "cloneName": clean_new_name},
            )

        # Tight pre-launch revalidation immediately before spawning virt-clone
        conn_pre, _st, last_err = open_connection(uri, require_write=True)
        if conn_pre is None:
            raise BackendError("LIBVIRT_UNAVAILABLE", last_err or "Unable to connect to libvirt.")
        try:
            source_xml_snapshot = _verify_source_and_dest_dirs_prelaunch(
                conn_pre,
                libvirt,
                source_uuid=normalized,
                expected_config_fp=expected_cfg_fp,
                clone_name=clean_new_name,
                writable_plans=writable_plans,
                nvram_plan=nvram_plan,
            )
        finally:
            try:
                conn_pre.close()
            except Exception:
                pass

        if cancel_event.is_set() or deadline():
            raise BackendError(
                "CLONE_CANCELLED",
                f"Clone of '{plan['sourceName']}' was cancelled before launch.",
                details={"partialArtifacts": [], "cloneName": clean_new_name},
            )

        argv = plan["argvPreview"]
        emit({"event": "stage", "stage": "cloning", "message": f"Cloning '{plan['sourceName']}' → '{clean_new_name}'…"})
        emit({"event": "log", "line": "$ " + " ".join(argv)})

        if cancel_event.is_set() or deadline():
            raise BackendError("CLONE_CANCELLED", "Clone cancelled before launch.", details={"partialArtifacts": []})

        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            shell=False,
            start_new_session=True,
        )
        proc_holder[0] = proc
        clone_pgid: int | None = None
        proc_pid = getattr(proc, "pid", None)
        if isinstance(proc_pid, int) and proc_pid > 0:
            try:
                if os.getpgid(proc_pid) == proc_pid:
                    clone_pgid = proc_pid
            except OSError:
                clone_pgid = None
        pgid_holder[0] = clone_pgid

        stdout_fd: int | None = None
        if proc.stdout is not None and hasattr(proc.stdout, "fileno"):
            try:
                stdout_fd = proc.stdout.fileno()
            except (OSError, ValueError, TypeError):
                stdout_fd = None

        termination_started_at: float | None = None
        killed = False
        termination_confirmed = True
        eof_seen = False

        if stdout_fd is not None:
            # Non-blocking selector loop on the real pipe FD (zero reader thread -> never blocks on close!)
            sel = selectors.DefaultSelector()
            sel.register(stdout_fd, selectors.EVENT_READ)
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            line_buf = ""

            def _emit_buffered_lines(text_chunk: str) -> None:
                nonlocal line_buf
                line_buf += text_chunk
                while "\n" in line_buf:
                    raw_line, line_buf = line_buf.split("\n", 1)
                    cleaned = raw_line.rstrip("\r")
                    if cleaned:
                        emit({"event": "log", "line": cleaned})

            try:
                while True:
                    if not eof_seen:
                        events_ready = sel.select(timeout=0.05)
                        if events_ready:
                            for _ in range(16):
                                try:
                                    chunk = os.read(stdout_fd, 4096)
                                except BlockingIOError:
                                    break
                                except OSError:
                                    eof_seen = True
                                    break
                                if not chunk:
                                    eof_seen = True
                                    break
                                _emit_buffered_lines(decoder.decode(chunk, final=False))
                                if not sel.select(timeout=0):
                                    break
                            if eof_seen:
                                try:
                                    sel.unregister(stdout_fd)
                                except (KeyError, ValueError):
                                    pass
                    else:
                        time.sleep(0.05)

                    if not cancel_event.is_set() and deadline():
                        cancel_event.set()

                    if cancel_event.is_set():
                        # Reap leader if it already exited so zombie PID does not mask group exit
                        if proc.poll() is not None:
                            try:
                                proc.wait(timeout=0.1)
                            except Exception:
                                pass
                        group_alive = (clone_pgid is not None and _pgid_alive(clone_pgid)) or (proc.poll() is None)
                        if termination_started_at is None:
                            termination_started_at = signal_term_at[0] or time.monotonic()
                            if group_alive:
                                _signal_clone_proc(proc, signal.SIGTERM, pgid=clone_pgid)
                        elif not group_alive:
                            break
                        elif not killed and (time.monotonic() - termination_started_at) >= max(0.05, float(cancel_grace_seconds)):
                            killed = True
                            _signal_clone_proc(proc, signal.SIGKILL, pgid=clone_pgid)
                            kill_deadline = time.monotonic() + max(0.05, float(kill_wait_seconds))
                            while time.monotonic() < kill_deadline:
                                if proc.poll() is not None:
                                    try:
                                        proc.wait(timeout=0.05)
                                    except Exception:
                                        pass
                                if proc.poll() is not None and (clone_pgid is None or not _pgid_alive(clone_pgid)):
                                    break
                                time.sleep(0.02)
                            still_alive = (proc.poll() is None) or (clone_pgid is not None and _pgid_alive(clone_pgid))
                            termination_confirmed = not still_alive
                            break
                        # Stay in loop until the entire process group exits or grace escalates to SIGKILL
                        continue

                    if proc.poll() is not None:
                        # Drain any immediately ready buffered bytes without blocking on descendants holding stdout
                        drain_deadline = time.monotonic() + 0.2
                        while not eof_seen and time.monotonic() < drain_deadline:
                            if not sel.select(timeout=0.02):
                                break
                            try:
                                chunk = os.read(stdout_fd, 4096)
                            except OSError:
                                eof_seen = True
                                break
                            if not chunk:
                                eof_seen = True
                                break
                            _emit_buffered_lines(decoder.decode(chunk, final=False))
                        break

                tail = decoder.decode(b"", final=True)
                if tail:
                    _emit_buffered_lines(tail)
                if line_buf.rstrip("\r"):
                    emit({"event": "log", "line": line_buf.rstrip("\r")})
            finally:
                try:
                    sel.close()
                except Exception:
                    pass
                if proc.stdout is not None:
                    try:
                        proc.stdout.close()
                    except Exception:
                        pass
                if cancel_event.is_set() and not killed:
                    termination_confirmed = _ensure_pgid_terminated(
                        proc,
                        clone_pgid,
                        termination_started_at=termination_started_at or signal_term_at[0],
                        grace_seconds=cancel_grace_seconds,
                        kill_wait_seconds=kill_wait_seconds,
                    )
                try:
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        else:
            # Pure-Python iterable fallback (used only by non-FD mocks in unit tests)
            line_queue: queue.Queue[str | None] = queue.Queue()

            def _reader() -> None:
                try:
                    assert proc.stdout is not None
                    for raw_line in proc.stdout:
                        line_queue.put(raw_line.rstrip("\r\n"))
                except Exception:
                    pass
                finally:
                    line_queue.put(None)

            reader_thread = threading.Thread(target=_reader, daemon=True)
            reader_thread.start()

            try:
                while True:
                    try:
                        item = line_queue.get(timeout=0.05)
                        if item is None:
                            eof_seen = True
                        elif item:
                            emit({"event": "log", "line": item})
                        for _ in range(31):
                            if eof_seen:
                                break
                            item = line_queue.get_nowait()
                            if item is None:
                                eof_seen = True
                                break
                            if item:
                                emit({"event": "log", "line": item})
                    except queue.Empty:
                        pass

                    if not cancel_event.is_set() and deadline():
                        cancel_event.set()

                    if cancel_event.is_set():
                        if termination_started_at is None:
                            termination_started_at = time.monotonic()
                            if proc.poll() is None:
                                _signal_clone_proc(proc, signal.SIGTERM)
                        elif proc.poll() is None and not killed:
                            if (time.monotonic() - termination_started_at) >= max(0.05, float(cancel_grace_seconds)):
                                killed = True
                                _signal_clone_proc(proc, signal.SIGKILL, pgid=clone_pgid)
                                try:
                                    proc.wait(timeout=max(0.05, float(kill_wait_seconds)))
                                except subprocess.TimeoutExpired:
                                    pass
                                still_alive = (proc.poll() is None) or (clone_pgid is not None and _pgid_alive(clone_pgid))
                                termination_confirmed = not still_alive
                                break

                    if proc.poll() is not None:
                        drain_deadline = time.monotonic() + 0.25
                        while not eof_seen and time.monotonic() < drain_deadline:
                            try:
                                item = line_queue.get(timeout=0.05)
                            except queue.Empty:
                                break
                            if item is None:
                                eof_seen = True
                                break
                            if item:
                                emit({"event": "log", "line": item})
                        break
            finally:
                reader_thread.join(timeout=0.2)
                if not reader_thread.is_alive() and proc.stdout is not None and hasattr(proc.stdout, "close"):
                    try:
                        proc.stdout.close()
                    except Exception:
                        pass

        if cancel_event.is_set():
            if termination_confirmed and ((proc.poll() is None) or (clone_pgid is not None and _pgid_alive(clone_pgid))):
                termination_confirmed = _ensure_pgid_terminated(
                    proc,
                    clone_pgid,
                    termination_started_at=termination_started_at or signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
            emit({"event": "stage", "stage": "reporting", "message": "Clone cancelled; preserving any partial artifacts for manual review…"})
            artifacts = _report_partial_artifacts(
                uri,
                source_uuid=normalized,
                clone_name=clean_new_name,
                planned_dest_paths=planned_dest_paths,
            )
            if not termination_confirmed:
                raise BackendError(
                    "CLONE_TERMINATION_UNCONFIRMED",
                    (
                        f"Cancellation deadline expired while processes for clone '{clean_new_name}' "
                        "may still be running. Destination files may continue to change and require manual inspection."
                    ),
                    details={
                        "partialArtifacts": artifacts,
                        "cloneName": clean_new_name,
                        "terminationConfirmed": False,
                    },
                )
            raise BackendError(
                "CLONE_CANCELLED",
                (
                    f"Clone of '{plan['sourceName']}' was cancelled. "
                    + (
                        "Partial artifacts were preserved untouched for manual review."
                        if artifacts
                        else "No partial destination artifacts were found."
                    )
                ),
                details={"partialArtifacts": artifacts, "cloneName": clean_new_name},
            )

        if proc.returncode != 0:
            emit({"event": "stage", "stage": "reporting", "message": "virt-clone failed; preserving any partial artifacts for manual review…"})
            artifacts = _report_partial_artifacts(
                uri,
                source_uuid=normalized,
                clone_name=clean_new_name,
                planned_dest_paths=planned_dest_paths,
            )
            raise BackendError(
                "CLONE_FAILED",
                f"virt-clone exited with status {proc.returncode}.",
                details={"exitCode": proc.returncode, "partialArtifacts": artifacts, "cloneName": clean_new_name},
            )

        emit({"event": "stage", "stage": "verifying", "message": f"Verifying clone '{clean_new_name}' definition and storage isolation…"})
        conn_post: Any = None
        try:
            conn_post, _st2, last_err2 = open_connection(uri, require_write=False)
            if conn_post is None:
                raise BackendError(
                    "CLONE_VERIFICATION_FAILED",
                    f"Unable to reconnect to libvirt to verify clone '{clean_new_name}': {last_err2}",
                )
            _verify_source_unchanged_postclone(
                conn_post,
                libvirt,
                source_uuid=normalized,
                expected_config_fp=expected_cfg_fp,
                writable_plans=writable_plans,
            )
            verified = verify_cloned_domain(
                conn_post,
                libvirt,
                source_uuid=normalized,
                source_xml=source_xml_snapshot,
                clone_name=clean_new_name,
                expected_writable_plans=writable_plans,
                expected_nvram_plan=nvram_plan,
            )
        except BackendError as exc:
            cancelled_during_verify = cancel_event.is_set() or deadline()
            if cancelled_during_verify:
                verify_term_ok = _ensure_pgid_terminated(
                    proc,
                    clone_pgid,
                    termination_started_at=signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
                artifacts = _report_partial_artifacts(
                    uri,
                    source_uuid=normalized,
                    clone_name=clean_new_name,
                    planned_dest_paths=planned_dest_paths,
                )
                if not verify_term_ok:
                    raise BackendError(
                        "CLONE_TERMINATION_UNCONFIRMED",
                        (
                            f"Cancellation received while verifying clone '{clean_new_name}', but surviving "
                            "processes could not be confirmed terminated. Destination files may still change and require manual inspection."
                        ),
                        details={
                            "partialArtifacts": artifacts,
                            "cloneName": clean_new_name,
                            "terminationConfirmed": False,
                            "verificationError": exc.message,
                        },
                    ) from exc
                raise BackendError(
                    "CLONE_CANCELLED",
                    (
                        f"Cancellation was received while verifying clone '{clean_new_name}'. "
                        "Created artifacts were preserved for manual review."
                    ),
                    details={
                        "partialArtifacts": artifacts,
                        "cloneName": clean_new_name,
                        "verificationError": exc.message,
                    },
                ) from exc
            artifacts = _report_partial_artifacts(
                uri,
                source_uuid=normalized,
                clone_name=clean_new_name,
                planned_dest_paths=planned_dest_paths,
            )
            raise BackendError(
                exc.code,
                exc.message,
                details={**(exc.details or {}), "partialArtifacts": artifacts, "cloneName": clean_new_name},
            ) from exc
        except Exception as exc:
            cancelled_during_verify = cancel_event.is_set() or deadline()
            if cancelled_during_verify:
                verify_term_ok = _ensure_pgid_terminated(
                    proc,
                    clone_pgid,
                    termination_started_at=signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
                artifacts = _report_partial_artifacts(
                    uri,
                    source_uuid=normalized,
                    clone_name=clean_new_name,
                    planned_dest_paths=planned_dest_paths,
                )
                if not verify_term_ok:
                    raise BackendError(
                        "CLONE_TERMINATION_UNCONFIRMED",
                        (
                            f"Cancellation received while verifying clone '{clean_new_name}', but surviving "
                            "processes could not be confirmed terminated. Destination files may still change and require manual inspection."
                        ),
                        details={
                            "partialArtifacts": artifacts,
                            "cloneName": clean_new_name,
                            "terminationConfirmed": False,
                            "verificationError": str(exc),
                        },
                    ) from exc
                raise BackendError(
                    "CLONE_CANCELLED",
                    (
                        f"Cancellation was received while verifying clone '{clean_new_name}'. "
                        "Created artifacts were preserved for manual review."
                    ),
                    details={
                        "partialArtifacts": artifacts,
                        "cloneName": clean_new_name,
                        "verificationError": str(exc),
                    },
                ) from exc
            artifacts = _report_partial_artifacts(
                uri,
                source_uuid=normalized,
                clone_name=clean_new_name,
                planned_dest_paths=planned_dest_paths,
            )
            raise BackendError(
                "CLONE_VERIFICATION_FAILED",
                f"Unexpected error verifying clone '{clean_new_name}': {exc}",
                details={"partialArtifacts": artifacts, "cloneName": clean_new_name},
            ) from exc
        finally:
            if conn_post is not None:
                try:
                    conn_post.close()
                except Exception:
                    pass

        # If a cancel signal arrived during final verification, enforce full process-group termination
        # before collecting artifacts so no surviving descendant can modify destination files afterward!
        if cancel_event.is_set() or deadline():
            verify_term_ok = _ensure_pgid_terminated(
                proc,
                clone_pgid,
                termination_started_at=signal_term_at[0],
                grace_seconds=cancel_grace_seconds,
                kill_wait_seconds=kill_wait_seconds,
            )
            artifacts = _report_partial_artifacts(
                uri,
                source_uuid=normalized,
                clone_name=clean_new_name,
                planned_dest_paths=planned_dest_paths,
            )
            if not verify_term_ok:
                raise BackendError(
                    "CLONE_TERMINATION_UNCONFIRMED",
                    (
                        f"Cancellation received while verifying clone '{clean_new_name}', but surviving "
                        "processes could not be confirmed terminated. Destination files may still change and require manual inspection."
                    ),
                    details={
                        "partialArtifacts": artifacts,
                        "cloneName": clean_new_name,
                        "terminationConfirmed": False,
                    },
                )
            raise BackendError(
                "CLONE_CANCELLED",
                (
                    f"Cancellation was received while verifying clone '{clean_new_name}'. "
                    "Created artifacts were preserved for manual review."
                ),
                details={"partialArtifacts": artifacts, "cloneName": clean_new_name},
            )

        return {
            "sourceUuid": normalized,
            "sourceName": plan["sourceName"],
            "cloneUuid": verified["cloneUuid"],
            "cloneName": verified["cloneName"],
            "disks": verified["disks"],
            "nvram": verified["nvram"],
            "macs": verified["macs"],
        }
    except BackendError as exc:
        deadline.raise_if_expired(exc)
        raise
    finally:
        if prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)
        if prev_sigint is not None:
            signal.signal(signal.SIGINT, prev_sigint)


def main_stream_clone(
    request: dict[str, Any],
    *,
    default_uri: str,
    allow_test_uri: bool,
) -> int:
    """Streaming stdin/stdout CLI entrypoint for asynchronous ``virt-clone`` jobs."""
    from backend.validation import validate_uri

    def _emit(obj: dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
        sys.stdout.flush()

    req_id = request.get("id")
    params = request.get("params") if isinstance(request.get("params"), dict) else {}
    try:
        requested_uri = params["uri"] if "uri" in params else default_uri
        uri = validate_uri(requested_uri, allow_test=allow_test_uri)
        result = run_clone_job(
            uri,
            params.get("uuid"),
            new_name=params.get("newName"),
            expected_config_fingerprint=params.get("configFingerprint"),
            expected_plan_fingerprint=params.get("planFingerprint"),
            storage_dir=params.get("storageDir"),
            custom_files=params.get("customFiles") if isinstance(params.get("customFiles"), dict) else None,
            emit=_emit,
            timeout=request.get("timeout"),
        )
        _emit({"event": "done", "id": req_id, "ok": True, "data": result})
        return 0
    except BackendError as exc:
        _emit(
            {
                "event": "done",
                "id": req_id,
                "ok": False,
                "error": {"code": exc.code, "message": exc.message, "details": exc.details or {}},
            }
        )
        return 0
    except Exception as exc:
        _emit(
            {
                "event": "done",
                "id": req_id,
                "ok": False,
                "error": {"code": "INTERNAL_ERROR", "message": f"Unexpected clone error: {exc}", "details": {}},
            }
        )
        return 0
