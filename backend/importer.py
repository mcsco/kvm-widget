"""Phase 6 OVA/VMDK Importer — archive validation, safe conversion, and local KVM import.

Security & reliability invariants:
- Supported inputs: ``.ova`` (tar archive containing a single ``.vmdk``), ``.vmdk``, and
  ``.vmdk.gz`` (gzip-compressed VMDK), preserving verbatim filesystem paths.
- Archive inspection BEFORE extraction: rejects path traversal (``..``, absolute paths,
  drive prefixes, NUL bytes), symlinks, hardlinks, device nodes, FIFOs, duplicate members,
  excessive member counts, oversized uncompressed payloads, 0-VMDK and multi-VMDK appliances.
- Decompression & extraction stream into an exclusively job-owned ``0700`` staging directory
  (``tempfile.mkdtemp``) opened with ``O_EXCL | O_NOFOLLOW``, enforcing strict byte ceilings
  and free-space checks to block zip/gzip bombs.
- VMDK validation uses explicit ``qemu-img info -U -f vmdk --output=json`` (``shell=False``)
  plus descriptor header checks rejecting ``backing-filename``, ``parentFileNameHint``,
  multi-extent / external extent file references, corrupt headers, and oversized virtual disks.
- Output conversion runs ``qemu-img convert -p -f vmdk -O qcow2`` in a process group with
  non-blocking ``selectors`` progress streaming, bounded ``SIGTERM`` → ``SIGKILL`` cancellation
  (``IMPORT_CANCELLED`` / ``IMPORT_TERMINATION_UNCONFIRMED``), and post-conversion integrity
  verification (``qemu-img info -U`` + read-only ``qemu-img check -f qcow2``).
- Full local KVM import (``convertOnly=False``) reuses Phase 5.2 safeguards: fingerprint-bound
  plans, network UUID + active validation, lossless ``virt-install`` character checks,
  ``--tpm=none`` when TPM disabled, pre-launch revalidation after event emissions, and
  ``verify_created_domain()`` post-creation verification.
- Recovery policy: exclusively job-owned staging directories are verified by inode/UID via
  descriptor-relative operations before automatic removal (refusing removal and reporting
  ``cleanupWarnings`` / ``residualStagingDirs`` if identity/ownership changed); destination
  ``.qcow2`` files and libvirt VM domains are NEVER auto-deleted and are preserved and reported
  via ``partialArtifacts`` on failure or cancellation.
"""

from __future__ import annotations

import codecs
import ctypes
import errno
import gzip
import hashlib
import json
import os
import platform
import posixpath
import re
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from backend.cloning import (
    DEFAULT_CANCEL_GRACE_SECONDS,
    _collect_all_existing_storage_identities,
    _dir_identity_strict,
    _ensure_pgid_terminated,
    _format_bytes_human,
    _pgid_alive,
    _signal_clone_proc,
)
from backend.disks import _run_qemu_img_single_json
from backend.domains import _import_libvirt, open_connection
from backend.networking import discover_network_options
from backend.storage import (
    _lookup_pool_by_uuid,
    _parse_pool_xml_meta,
    detect_qemu_identity,
    diagnose_storage_path,
)
from backend.job_deadline import JobDeadline
from backend.validation import (
    BackendError,
    validate_path,
    validate_resource_name,
    validate_uuid,
)
from backend.wizard import (
    _ALLOWED_DISK_BUSES,
    _ALLOWED_FIRMWARE,
    _ALLOWED_NET_TYPES,
    _ALLOWED_NIC_MODELS,
    _MIN_SPACE_HEADROOM_BYTES,
    _PLAN_FP_RE,
    _find_unsafe_virt_install_chars,
    _is_win11_or_newer,
    _report_create_partial_artifacts,
    _validate_os_variant,
    detect_swtpm,
    detect_uefi_firmware,
    recommended_defaults_for_os,
    verify_created_domain,
)

DEFAULT_MAX_OVA_MEMBERS = 64
DEFAULT_MAX_UNCOMPRESSED_BYTES = 256 * 1024 * 1024 * 1024  # 256 GiB cap
DEFAULT_MAX_VIRTUAL_DISK_BYTES = 2 * 1024 * 1024 * 1024 * 1024  # 2 TiB cap
_STREAM_CHUNK_BYTES = 1024 * 1024  # 1 MiB streaming chunks
_GZIP_MAGIC = b"\x1f\x8b"
_VMDK_EXTENT_RE = re.compile(r'^\s*(?:RW|RDONLY|NOACCESS)\s+\d+\s+[A-Z0-9_]+\s+"([^"]+)"', re.IGNORECASE)
_VMDK_PARENT_RE = re.compile(r"^\s*parentFileNameHint\s*=", re.IGNORECASE)


def _validate_import_plan_fingerprint(value: Any) -> str:
    if not isinstance(value, str) or _PLAN_FP_RE.fullmatch(value) is None:
        raise BackendError(
            "INVALID_FINGERPRINT",
            "A valid import planFingerprint is required.",
        )
    return value


def _detect_source_kind(path_str: str) -> str:
    low = path_str.lower()
    if low.endswith(".vmdk.gz"):
        return "vmdk.gz"
    if low.endswith(".ova"):
        return "ova"
    if low.endswith(".vmdk"):
        return "vmdk"
    raise BackendError(
        "UNSUPPORTED_SOURCE_FORMAT",
        f"Unsupported source image '{path_str}'. Expected a .ova, .vmdk, or .vmdk.gz file.",
    )


def _normalize_safe_tar_member_name(raw_name: str) -> str:
    """Validate and normalize a tar member path, rejecting traversal and absolute/unsafe names."""
    if not isinstance(raw_name, str) or raw_name == "":
        raise BackendError("ARCHIVE_PATH_TRAVERSAL", "Archive contains an empty member path.")
    if "\x00" in raw_name or "\n" in raw_name or "\r" in raw_name:
        raise BackendError("ARCHIVE_PATH_TRAVERSAL", f"Archive member path contains control characters: {raw_name!r}.")
    if raw_name.startswith("/") or raw_name.startswith("\\") or "\\" in raw_name:
        raise BackendError("ARCHIVE_PATH_TRAVERSAL", f"Archive member path must be relative POSIX path: {raw_name!r}.")
    parts = raw_name.split("/")
    for seg in parts:
        if seg == "..":
            raise BackendError("ARCHIVE_PATH_TRAVERSAL", f"Archive member path contains '..' traversal: {raw_name!r}.")
        if ":" in seg and len(seg) >= 2 and seg[1] == ":":
            raise BackendError("ARCHIVE_PATH_TRAVERSAL", f"Archive member path contains drive prefix: {raw_name!r}.")
    norm = posixpath.normpath(raw_name)
    if norm in ("", ".", "..") or norm.startswith("../") or norm.startswith("/"):
        raise BackendError("ARCHIVE_PATH_TRAVERSAL", f"Archive member path resolves outside staging directory: {raw_name!r}.")
    return norm


def _inspect_vmdk_descriptor_text(raw_bytes: bytes, *, is_text_descriptor: bool, path_label: str) -> None:
    """Inspect VMDK descriptor text for forbidden parent backing hints or external file extents."""
    text = raw_bytes.decode("latin-1", errors="ignore")
    lines = text.splitlines()
    for line in lines:
        if _VMDK_PARENT_RE.match(line):
            raise BackendError(
                "VMDK_BACKING_FILE_FORBIDDEN",
                f"VMDK '{path_label}' declares a parent backing image (parentFileNameHint), which is forbidden.",
            )
        if is_text_descriptor:
            m = _VMDK_EXTENT_RE.match(line)
            if m:
                raise BackendError(
                    "VMDK_EXTERNAL_EXTENT_FORBIDDEN",
                    f"Descriptor VMDK '{path_label}' references external extent '{m.group(1)}'; only self-contained monolithic VMDK images are supported.",
                )


def _run_qemu_img_info_vmdk(vmdk_path: str) -> dict[str, Any]:
    """Run ``qemu-img info -U -f vmdk --output=json`` with explicit format flag."""
    binary = shutil.which("qemu-img")
    if binary is None:
        raise BackendError("TOOL_MISSING", "qemu-img is not installed on this host.")
    try:
        proc = subprocess.run(
            [binary, "info", "-U", "-f", "vmdk", "--output=json", vmdk_path],
            capture_output=True,
            text=True,
            timeout=20,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise BackendError("TIMEOUT", f"qemu-img info timed out inspecting '{vmdk_path}'.") from exc
    except OSError as exc:
        raise BackendError("INVALID_VMDK", f"Failed to execute qemu-img on '{vmdk_path}': {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip() or f"exit status {proc.returncode}"
        raise BackendError("INVALID_VMDK", f"qemu-img rejected VMDK '{vmdk_path}': {err}")
    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise BackendError("INVALID_VMDK", f"qemu-img returned invalid JSON for '{vmdk_path}': {exc}") from exc
    if not isinstance(parsed, dict):
        raise BackendError("INVALID_VMDK", f"Unexpected qemu-img output for '{vmdk_path}'.")
    return parsed


def inspect_vmdk_file(
    vmdk_path: str,
    *,
    max_virtual_bytes: int = DEFAULT_MAX_VIRTUAL_DISK_BYTES,
) -> dict[str, Any]:
    """Validate a local VMDK file (explicit ``-f vmdk``, no backing files, no external extents)."""
    try:
        st = os.stat(vmdk_path)
    except OSError as exc:
        raise BackendError("INVALID_VMDK", f"Cannot access VMDK '{vmdk_path}': {exc}") from exc
    if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
        raise BackendError("INVALID_VMDK", f"VMDK '{vmdk_path}' is not a non-empty regular file.")

    # Inspect raw header for text descriptors / parentFileNameHint / external extents
    try:
        with open(vmdk_path, "rb") as fh:
            head = fh.read(65536)
    except OSError as exc:
        raise BackendError("INVALID_VMDK", f"Cannot read VMDK '{vmdk_path}': {exc}") from exc

    is_binary_vmdk = head.startswith(b"KDMV") or head.startswith(b"COWD")
    is_text_desc = (not is_binary_vmdk) and (b"# Disk DescriptorFile" in head or b"parentFileNameHint" in head)
    if is_text_desc:
        _inspect_vmdk_descriptor_text(head, is_text_descriptor=True, path_label=vmdk_path)
    elif b"parentFileNameHint" in head:
        _inspect_vmdk_descriptor_text(head, is_text_descriptor=False, path_label=vmdk_path)

    info = _run_qemu_img_info_vmdk(vmdk_path)
    det_fmt = str(info.get("format") or "").strip().lower()
    if det_fmt != "vmdk":
        raise BackendError("INVALID_VMDK", f"File '{vmdk_path}' is not a valid VMDK (detected '{det_fmt}').")
    if info.get("corrupt") is True:
        raise BackendError("CORRUPT_VMDK", f"VMDK '{vmdk_path}' header reports image corruption.")
    if info.get("backing-filename"):
        raise BackendError(
            "VMDK_BACKING_FILE_FORBIDDEN",
            f"VMDK '{vmdk_path}' references backing file '{info.get('backing-filename')}', which is forbidden.",
        )

    fmt_spec = info.get("format-specific")
    if isinstance(fmt_spec, dict):
        fmt_data = fmt_spec.get("data")
        if isinstance(fmt_data, dict):
            if fmt_data.get("corrupt") is True:
                raise BackendError("CORRUPT_VMDK", f"VMDK '{vmdk_path}' metadata reports corruption.")
            if fmt_data.get("data-file"):
                raise BackendError(
                    "VMDK_EXTERNAL_EXTENT_FORBIDDEN",
                    f"VMDK '{vmdk_path}' references an external data file.",
                )
            extents = fmt_data.get("extents")
            if isinstance(extents, list):
                if len(extents) > 1:
                    raise BackendError(
                        "VMDK_MULTI_EXTENT_UNSUPPORTED",
                        f"VMDK '{vmdk_path}' has {len(extents)} extents; only single-file monolithic VMDKs are supported.",
                    )
                if len(extents) == 1 and isinstance(extents[0], dict):
                    ext_file = extents[0].get("filename")
                    if ext_file:
                        try:
                            if os.path.realpath(str(ext_file), strict=True) != os.path.realpath(vmdk_path, strict=True):
                                raise BackendError(
                                    "VMDK_EXTERNAL_EXTENT_FORBIDDEN",
                                    f"VMDK '{vmdk_path}' extent points to a different file '{ext_file}'.",
                                )
                        except OSError as exc:
                            raise BackendError(
                                "VMDK_EXTERNAL_EXTENT_FORBIDDEN",
                                f"VMDK '{vmdk_path}' extent '{ext_file}' cannot be verified: {exc}",
                            ) from exc

    virt_size = info.get("virtual-size")
    if isinstance(virt_size, bool) or not isinstance(virt_size, int) or virt_size <= 0:
        raise BackendError("INVALID_VMDK", f"VMDK '{vmdk_path}' has invalid virtual size ({virt_size!r}).")
    if virt_size > max_virtual_bytes:
        raise BackendError(
            "VMDK_OVERSIZED",
            f"VMDK '{vmdk_path}' virtual capacity ({_format_bytes_human(virt_size)}) exceeds safety cap ({_format_bytes_human(max_virtual_bytes)}).",
        )

    actual_size = info.get("actual-size")
    return {
        "format": "vmdk",
        "virtualSizeBytes": virt_size,
        "actualSizeBytes": int(actual_size) if isinstance(actual_size, int) and not isinstance(actual_size, bool) else int(st.st_size),
    }


def inspect_import_source(
    source_path: Any,
    *,
    max_ova_members: int = DEFAULT_MAX_OVA_MEMBERS,
    max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
    max_virtual_bytes: int = DEFAULT_MAX_VIRTUAL_DISK_BYTES,
    cancel_check: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Read-only inspection of a ``.ova``, ``.vmdk``, or ``.vmdk.gz`` source file."""
    if cancel_check is not None and cancel_check():
        raise BackendError("IMPORT_CANCELLED", "Import cancelled while inspecting source image.")
    clean_path = validate_path(source_path, must_be_absolute=True)
    kind = _detect_source_kind(clean_path)

    try:
        canonical = os.path.realpath(clean_path, strict=True)
        st = os.stat(canonical)
    except OSError as exc:
        raise BackendError("SOURCE_NOT_FOUND", f"Source image '{clean_path}' is unavailable: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise BackendError("INVALID_SOURCE", f"Source '{clean_path}' is not a regular file.")
    if st.st_size <= 0:
        raise BackendError("INVALID_SOURCE", f"Source '{clean_path}' is empty (0 bytes).")
    if not os.access(canonical, os.R_OK):
        raise BackendError("SOURCE_UNREADABLE", f"Source '{clean_path}' is not readable by the current user.")

    base_meta: dict[str, Any] = {
        "sourcePath": clean_path,
        "canonicalPath": canonical,
        "kind": kind,
        "sizeBytes": int(st.st_size),
        "dev": int(st.st_dev),
        "ino": int(st.st_ino),
        "mtimeNs": int(st.st_mtime_ns),
        "vmdkMember": None,
        "vmdkMemberSizeBytes": None,
        "ovfPresent": False,
        "memberCount": 1,
        "totalUncompressedBytes": int(st.st_size),
        "virtualSizeBytes": None,
    }

    if kind == "vmdk":
        vinfo = inspect_vmdk_file(canonical, max_virtual_bytes=max_virtual_bytes)
        base_meta["virtualSizeBytes"] = vinfo["virtualSizeBytes"]
        return base_meta

    if kind == "vmdk.gz":
        try:
            with open(canonical, "rb") as fh:
                magic = fh.read(2)
        except OSError as exc:
            raise BackendError("SOURCE_UNREADABLE", f"Cannot read '{canonical}': {exc}") from exc
        if magic != _GZIP_MAGIC:
            raise BackendError("INVALID_ARCHIVE", f"File '{canonical}' does not have a valid gzip header.")
        return base_meta

    # kind == "ova": inspect POSIX tar archive INCREMENTALLY BEFORE any extraction
    seen_paths: set[str] = set()
    vmdk_members: list[tarfile.TarInfo] = []
    ovf_present = False
    total_uncompressed = 0
    member_count = 0

    try:
        with tarfile.open(canonical, mode="r:*") as tf:
            for m in tf:
                if cancel_check is not None and cancel_check():
                    raise BackendError("IMPORT_CANCELLED", "Import cancelled while inspecting OVA archive.")
                member_count += 1
                if member_count > max_ova_members:
                    raise BackendError(
                        "ARCHIVE_TOO_MANY_MEMBERS",
                        f"OVA archive exceeds safety limit of {max_ova_members} member(s).",
                    )
                if m.issym() or m.islnk():
                    raise BackendError(
                        "ARCHIVE_UNSAFE_LINK",
                        f"OVA archive contains forbidden link member '{m.name}'.",
                    )
                if not (m.isfile() or m.isdir()):
                    raise BackendError(
                        "ARCHIVE_UNSAFE_MEMBER",
                        f"OVA archive contains unsupported special file member '{m.name}'.",
                    )
                norm = _normalize_safe_tar_member_name(m.name)
                if norm in seen_paths:
                    raise BackendError(
                        "ARCHIVE_DUPLICATE_MEMBER",
                        f"OVA archive contains duplicate member '{norm}'.",
                    )
                seen_paths.add(norm)
                if m.size < 0:
                    raise BackendError("INVALID_ARCHIVE", f"OVA member '{m.name}' has invalid negative size.")
                total_uncompressed += int(m.size)
                if total_uncompressed > max_uncompressed_bytes:
                    raise BackendError(
                        "ARCHIVE_TOO_LARGE",
                        f"OVA uncompressed size ({_format_bytes_human(total_uncompressed)}) exceeds safety cap ({_format_bytes_human(max_uncompressed_bytes)}).",
                    )
                if m.isfile():
                    low = norm.lower()
                    if low.endswith(".vmdk"):
                        vmdk_members.append(m)
                    elif low.endswith(".ovf"):
                        ovf_present = True
                if cancel_check is not None and cancel_check():
                    raise BackendError("IMPORT_CANCELLED", "Import cancelled while inspecting OVA archive.")
    except BackendError:
        raise
    except (tarfile.TarError, OSError) as exc:
        raise BackendError("INVALID_ARCHIVE", f"Failed to read OVA tar archive '{canonical}': {exc}") from exc

    if member_count == 0:
        raise BackendError("INVALID_ARCHIVE", f"OVA archive '{canonical}' is empty.")

    if len(vmdk_members) == 0:
        raise BackendError("NO_VMDK_FOUND", f"OVA archive '{canonical}' does not contain any .vmdk disk image.")
    if len(vmdk_members) > 1:
        names = ", ".join(m.name for m in vmdk_members)
        raise BackendError(
            "MULTI_VMDK_UNSUPPORTED",
            f"OVA archive contains {len(vmdk_members)} VMDK disks ({names}). Multi-disk OVA appliances are not supported in v1; extract and convert individual VMDKs manually.",
            details={"vmdkMembers": [m.name for m in vmdk_members]},
        )

    chosen = vmdk_members[0]
    if chosen.size <= 0:
        raise BackendError("INVALID_VMDK", f"Embedded VMDK '{chosen.name}' inside OVA is empty (0 bytes).")

    base_meta["vmdkMember"] = chosen.name
    base_meta["vmdkMemberSizeBytes"] = int(chosen.size)
    base_meta["ovfPresent"] = ovf_present
    base_meta["memberCount"] = member_count
    base_meta["totalUncompressedBytes"] = total_uncompressed
    return base_meta


def _build_virt_install_import_argv(
    *,
    virt_install_bin: str,
    uri: str,
    name: str,
    os_variant: str,
    vcpus: int,
    memory_mib: int,
    firmware: str,
    tpm: bool,
    disk_bus: str,
    dest_disk_path: str,
    net_type: str,
    net_source: str,
    nic_model: str,
) -> list[str]:
    """Build an argv array for ``virt-install --import`` using safe ``--opt=value`` syntax."""
    disk_arg = f"path={dest_disk_path},format=qcow2,bus={disk_bus}"
    net_arg = f"{net_type}={net_source},model={nic_model}"
    argv = [
        virt_install_bin,
        "--connect",
        uri,
        f"--name={name}",
        f"--memory={memory_mib}",
        f"--vcpus={vcpus}",
        f"--osinfo={os_variant}",
        f"--disk={disk_arg}",
        "--import",
        f"--network={net_arg}",
        "--graphics=spice",
        "--noautoconsole",
        "--wait=0",
    ]
    if firmware == "uefi":
        argv.append("--boot=uefi")
    if tpm:
        argv.append("--tpm=backend.type=emulator,backend.version=2.0,model=tpm-crb")
    else:
        argv.append("--tpm=none")
    return argv


def _compute_import_plan_fingerprint(
    *,
    convert_only: bool,
    name: str,
    source_meta: dict[str, Any],
    dest_disk_path: str,
    dest_dir_canon: str,
    dest_dir_dev: int,
    dest_dir_ino: int,
    pool_uuid: str | None,
    os_variant: str,
    vcpus: int,
    memory_mib: int,
    firmware: str,
    tpm: bool,
    disk_bus: str,
    net_type: str,
    net_source: str,
    net_uuid: str | None,
    net_active: bool,
    nic_model: str,
) -> str:
    h = hashlib.sha256()

    def _feed(val: Any) -> None:
        h.update(str(val).encode("utf-8"))
        h.update(b"\x00")

    _feed("vm_import_v1")
    _feed(bool(convert_only))
    _feed(name)
    _feed(source_meta["canonicalPath"])
    _feed(source_meta["dev"])
    _feed(source_meta["ino"])
    _feed(source_meta["sizeBytes"])
    _feed(source_meta["mtimeNs"])
    _feed(source_meta["kind"])
    _feed(source_meta.get("vmdkMember") or "")
    _feed(dest_disk_path)
    _feed(dest_dir_canon)
    _feed(dest_dir_dev)
    _feed(dest_dir_ino)
    _feed((pool_uuid or "").lower())
    if not convert_only:
        _feed(os_variant)
        _feed(vcpus)
        _feed(memory_mib)
        _feed(firmware)
        _feed(bool(tpm))
        _feed(disk_bus)
        _feed(net_type)
        _feed(net_source)
        _feed((net_uuid or "").lower())
        _feed(bool(net_active))
        _feed(nic_model)
    return h.hexdigest()


def inspect_import_plan(
    uri: str | None,
    spec: dict[str, Any],
    *,
    qemu_conf_path: str | None = None,
    max_ova_members: int = DEFAULT_MAX_OVA_MEMBERS,
    max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
    max_virtual_bytes: int = DEFAULT_MAX_VIRTUAL_DISK_BYTES,
    cancel_check: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Read-only preflight validation building a fingerprint-bound OVA/VMDK import plan."""
    if cancel_check is not None and cancel_check():
        raise BackendError("IMPORT_CANCELLED", "Import cancelled during preflight validation.")
    if not isinstance(spec, dict):
        raise BackendError("INVALID_PARAM", "Import spec must be an object.")

    convert_only = spec.get("convertOnly", False)
    if not isinstance(convert_only, bool):
        raise BackendError("INVALID_PARAM", "Parameter 'convertOnly' must be a boolean.")

    clean_name = validate_resource_name(spec.get("name"))
    raw_source = spec.get("sourcePath")
    clean_source = validate_path(raw_source, must_be_absolute=True)

    # Destination can be specified via poolUuid (panel / libvirt) OR destDir (standalone --no-create CLI)
    raw_pool_uuid = spec.get("poolUuid")
    raw_dest_dir = spec.get("destDir")
    pool_uuid: str | None = None
    dest_dir_input: str | None = None
    if raw_pool_uuid is not None and raw_pool_uuid != "":
        pool_uuid = validate_uuid(raw_pool_uuid)
    elif convert_only and raw_dest_dir is not None and raw_dest_dir != "":
        dest_dir_input = validate_path(raw_dest_dir, must_be_absolute=True)
    else:
        raise BackendError(
            "INVALID_PARAM",
            "Parameter 'poolUuid' is required (or 'destDir' in convert-only mode).",
        )

    # VM settings (validated strictly whenever convertOnly is False)
    clean_os = "generic" if convert_only else _validate_os_variant(spec.get("osVariant") or "generic")
    uefi_avail, _uefi_path = detect_uefi_firmware()
    swtpm_avail = detect_swtpm()
    os_defaults = recommended_defaults_for_os(
        clean_os,
        uefi_available=uefi_avail,
        swtpm_available=swtpm_avail,
    )

    if not convert_only:
        raw_vcpus = spec.get("vcpus")
        if isinstance(raw_vcpus, bool) or not isinstance(raw_vcpus, int) or raw_vcpus < 1:
            raise BackendError("INVALID_PARAM", "Parameter 'vcpus' must be a positive integer.")
        raw_mem = spec.get("memoryMiB")
        if isinstance(raw_mem, bool) or not isinstance(raw_mem, int) or raw_mem < 256:
            raise BackendError("INVALID_PARAM", "Parameter 'memoryMiB' must be an integer >= 256 MiB.")
        raw_fw = str(spec.get("firmware") or "bios").strip().lower()
        if raw_fw not in _ALLOWED_FIRMWARE:
            raise BackendError("INVALID_PARAM", "Parameter 'firmware' must be 'bios' or 'uefi'.")
        raw_tpm = spec.get("tpm", False)
        if not isinstance(raw_tpm, bool):
            raise BackendError("INVALID_PARAM", "Parameter 'tpm' must be a boolean.")
        disk_bus = str(spec.get("diskBus") or os_defaults["diskBus"]).strip().lower()
        if disk_bus not in _ALLOWED_DISK_BUSES:
            raise BackendError("INVALID_PARAM", "Parameter 'diskBus' must be 'virtio', 'sata', or 'scsi'.")
        net_type = str(spec.get("networkType") or "network").strip().lower()
        if net_type not in _ALLOWED_NET_TYPES:
            raise BackendError("INVALID_PARAM", "Parameter 'networkType' must be 'network' or 'bridge'.")
        net_source = spec.get("networkSource")
        if not isinstance(net_source, str) or net_source == "" or "\x00" in net_source or "\n" in net_source or "\r" in net_source:
            raise BackendError(
                "INVALID_PARAM",
                "Parameter 'networkSource' must be a non-empty network or bridge name without control characters.",
            )
        nic_model = str(spec.get("nicModel") or os_defaults["nicModel"]).strip().lower()
        if nic_model not in _ALLOWED_NIC_MODELS:
            raise BackendError("INVALID_PARAM", "Parameter 'nicModel' must be 'virtio', 'e1000e', or 'rtl8139'.")
    else:
        raw_vcpus = 2
        raw_mem = 2048
        raw_fw = "bios"
        raw_tpm = False
        disk_bus = "virtio"
        net_type = "network"
        net_source = ""
        nic_model = "virtio"

    blockers: list[str] = []
    warnings: list[str] = []

    qemu_img_bin = shutil.which("qemu-img")
    if qemu_img_bin is None:
        blockers.append("qemu-img is not installed on this host.")

    virt_install_bin: str | None = None
    if not convert_only:
        warnings.extend(os_defaults["warnings"])
        if os_defaults["isWindows"] and (disk_bus == "virtio" or nic_model == "virtio"):
            warnings.append(
                "VirtIO selected for a Windows guest: ensure VirtIO drivers are installed inside the imported image."
            )
        if _is_win11_or_newer(clean_os):
            if raw_fw != "uefi" and not any("UEFI" in w for w in warnings):
                warnings.append("Windows 11 / Server 2022+ requires UEFI firmware; BIOS is currently selected.")
            if not raw_tpm and not any("TPM" in w for w in warnings):
                warnings.append("Windows 11 / Server 2022+ requires TPM 2.0; TPM is currently disabled.")
        unsafe_net = _find_unsafe_virt_install_chars(net_source)
        if unsafe_net:
            bad = " ".join(repr(c) for c in unsafe_net)
            blockers.append(
                f"Network/bridge name '{net_source}' contains character(s) ({bad}) that virt-install --network cannot preserve losslessly."
            )
        virt_install_bin = shutil.which("virt-install")
        if virt_install_bin is None:
            blockers.append("virt-install is not installed on this host.")
        if raw_fw == "uefi" and not uefi_avail:
            blockers.append("UEFI firmware selected, but edk2-ovmf was not found on this host.")
        if raw_tpm and not swtpm_avail:
            blockers.append("TPM 2.0 enabled, but swtpm is not installed on this host.")

    # Inspect source image / archive
    source_meta: dict[str, Any] | None = None
    try:
        source_meta = inspect_import_source(
            clean_source,
            max_ova_members=max_ova_members,
            max_uncompressed_bytes=max_uncompressed_bytes,
            max_virtual_bytes=max_virtual_bytes,
            cancel_check=cancel_check,
        )
        if source_meta["kind"] == "ova" and source_meta["ovfPresent"]:
            warnings.append(
                "OVF descriptor detected inside OVA: only the embedded VMDK disk is converted; VM hardware/network settings come from this form."
            )
    except BackendError as exc:
        if exc.code == "IMPORT_CANCELLED":
            raise
        blockers.append(exc.message)

    if cancel_check is not None and cancel_check():
        raise BackendError("IMPORT_CANCELLED", "Import cancelled during preflight validation.")

    qemu_id = detect_qemu_identity(qemu_conf_path=qemu_conf_path)
    pool_name = ""
    dest_disk_path = ""
    dest_dir_canon = ""
    dest_dir_dev = -1
    dest_dir_ino = -1
    avail_bytes: int | None = None
    pool_diag: dict[str, Any] | None = None
    host_vcpus: int | None = None
    host_mem_mib: int | None = None
    net_uuid: str | None = None
    net_active = False

    need_libvirt = (not convert_only) or (pool_uuid is not None)
    conn: Any = None
    libvirt: Any = None
    if need_libvirt:
        if not uri:
            raise BackendError("INVALID_URI", "A libvirt URI is required for pool or VM import operations.")
        libvirt = _import_libvirt()
        conn, conn_state, last_error = open_connection(uri, require_write=False)
        if conn is None:
            raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")
        if (not convert_only) and conn_state != "rw":
            blockers.append("Libvirt connection is read-only; write permissions are required to import a VM.")

    try:
        # Resolve destination directory from poolUuid or destDir
        target_dir_raw: str | None = None
        if pool_uuid is not None and conn is not None:
            try:
                pool = _lookup_pool_by_uuid(conn, pool_uuid, libvirt)
                pool_name = str(pool.name())
                pool_active = bool(pool.isActive())
                ptype, tpath = _parse_pool_xml_meta(pool.XMLDesc(0))
                if not pool_active:
                    blockers.append(f"Storage pool '{pool_name}' is inactive. Start it or choose an active pool.")
                if ptype != "dir" or not tpath:
                    blockers.append(
                        f"Storage pool '{pool_name}' (type '{ptype}') is not a directory pool supported by the importer."
                    )
                else:
                    target_dir_raw = tpath
            except BackendError as exc:
                blockers.append(exc.message)
        elif dest_dir_input is not None:
            target_dir_raw = dest_dir_input
            pool_name = os.path.basename(dest_dir_input.rstrip("/")) or dest_dir_input

        if target_dir_raw is not None:
            try:
                dest_dir_canon, dest_dir_dev, dest_dir_ino = _dir_identity_strict(target_dir_raw)
            except OSError as exc:
                blockers.append(f"Destination directory '{target_dir_raw}' is unavailable: {exc}")
            else:
                dest_disk_path = os.path.join(dest_dir_canon, f"{clean_name}.qcow2")
                if not convert_only:
                    unsafe_disk = _find_unsafe_virt_install_chars(dest_disk_path)
                    if unsafe_disk:
                        bad = " ".join(repr(c) for c in unsafe_disk)
                        blockers.append(
                            f"Destination path '{dest_disk_path}' contains character(s) ({bad}) that virt-install --disk cannot preserve losslessly."
                        )
                if os.path.lexists(dest_disk_path):
                    blockers.append(
                        f"Destination image already exists: '{dest_disk_path}'. Pre-existing files will not be overwritten."
                    )
                if not os.access(dest_dir_canon, os.W_OK | os.X_OK):
                    blockers.append(
                        f"Destination directory '{dest_dir_canon}' is not writable by the current user."
                    )
                if conn is not None:
                    try:
                        existing_paths, _existing_devinos = _collect_all_existing_storage_identities(conn, libvirt)
                        if dest_disk_path in existing_paths:
                            blockers.append(
                                f"Destination path '{dest_disk_path}' is already referenced by another VM."
                            )
                    except BackendError as exc:
                        blockers.append(exc.message)

                # Free space estimate: if VMDK virtual size is known, check it; otherwise check compressed/member size + headroom
                try:
                    vfs = os.statvfs(dest_dir_canon)
                    avail_bytes = int(vfs.f_bavail) * int(vfs.f_frsize)
                    est_needed = _MIN_SPACE_HEADROOM_BYTES
                    if source_meta is not None:
                        if source_meta.get("virtualSizeBytes"):
                            est_needed += int(source_meta["virtualSizeBytes"])
                        elif source_meta.get("vmdkMemberSizeBytes"):
                            est_needed += int(source_meta["vmdkMemberSizeBytes"])
                        else:
                            est_needed += int(source_meta["sizeBytes"])
                    if est_needed > avail_bytes:
                        blockers.append(
                            f"Insufficient free space in '{dest_dir_canon}': "
                            f"need at least {_format_bytes_human(est_needed)}, available {_format_bytes_human(avail_bytes)}."
                        )
                except OSError as exc:
                    blockers.append(f"Unable to check free space in '{dest_dir_canon}': {exc}")

                if not convert_only:
                    pool_diag = diagnose_storage_path(dest_dir_canon, qemu_identity=qemu_id, require_write=True)
                    if not pool_diag["accessibleByQemu"]:
                        if pool_diag["accessCertainty"] == "confirmed":
                            blockers.extend(pool_diag["issues"])
                        else:
                            warnings.extend(pool_diag["issues"])

        if not convert_only and conn is not None:
            # Host resource bounds (fail-closed)
            try:
                hinfo = conn.getInfo()
                if isinstance(hinfo, (list, tuple)) and len(hinfo) >= 3:
                    host_mem_mib = int(hinfo[1])
                    host_vcpus = int(hinfo[2])
            except Exception:
                host_vcpus = None
                host_mem_mib = None

            if host_vcpus is None or host_mem_mib is None:
                blockers.append("Host CPU/RAM limits could not be established; refusing to allocate unverified resources.")
            else:
                if raw_vcpus > host_vcpus:
                    blockers.append(f"Requested {raw_vcpus} vCPU(s) exceeds host capacity ({host_vcpus} vCPUs).")
                if raw_mem > host_mem_mib:
                    blockers.append(f"Requested {raw_mem} MiB RAM exceeds host capacity ({host_mem_mib} MiB).")
                elif raw_mem > int(host_mem_mib * 0.85):
                    warnings.append(
                        f"Requested {raw_mem} MiB RAM is more than 85% of total host RAM ({host_mem_mib} MiB)."
                    )

            # Duplicate VM name check
            try:
                all_names = {str(d.name()) for d in conn.listAllDomains(0)}
            except Exception as exc:
                all_names = set()
                blockers.append(f"Unable to verify VM name uniqueness: {exc}")
            if clean_name in all_names:
                blockers.append(f"A VM named '{clean_name}' already exists.")

            # Network UUID & active state / host bridge validation
            try:
                net_opts = discover_network_options(conn, libvirt)
                if net_type == "network":
                    matched = next((n for n in net_opts["networks"] if n["name"] == net_source), None)
                    if matched is None:
                        blockers.append(f"Virtual network '{net_source}' was not found on this host.")
                    else:
                        net_uuid = str(matched.get("uuid") or "").lower() or None
                        net_active = bool(matched.get("active"))
                        if not net_uuid:
                            blockers.append(f"Unable to establish UUID for virtual network '{net_source}'.")
                        if not net_active:
                            blockers.append(
                                f"Virtual network '{net_source}' is currently inactive. Start it before importing a VM."
                            )
                else:
                    matched_br = next((b for b in net_opts["bridges"] if b["name"] == net_source), None)
                    if matched_br is None:
                        blockers.append(f"Host bridge '{net_source}' was not found on this host.")
                    else:
                        net_active = bool(matched_br.get("up"))
                        if not net_active:
                            warnings.append(
                                f"Host bridge '{net_source}' link state is '{matched_br['operstate']}'."
                            )
            except BackendError as exc:
                blockers.append(exc.message)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    can_proceed = (
        len(blockers) == 0
        and source_meta is not None
        and dest_disk_path != ""
        and qemu_img_bin is not None
        and (convert_only or virt_install_bin is not None)
    )
    plan_fp = (
        _compute_import_plan_fingerprint(
            convert_only=convert_only,
            name=clean_name,
            source_meta=source_meta,
            dest_disk_path=dest_disk_path,
            dest_dir_canon=dest_dir_canon,
            dest_dir_dev=dest_dir_dev,
            dest_dir_ino=dest_dir_ino,
            pool_uuid=pool_uuid,
            os_variant=clean_os,
            vcpus=raw_vcpus,
            memory_mib=raw_mem,
            firmware=raw_fw,
            tpm=raw_tpm,
            disk_bus=disk_bus,
            net_type=net_type,
            net_source=net_source,
            net_uuid=net_uuid,
            net_active=net_active,
            nic_model=nic_model,
        )
        if can_proceed and source_meta is not None
        else None
    )

    virt_install_argv: list[str] = []
    if (not convert_only) and virt_install_bin is not None and dest_disk_path != "" and uri:
        virt_install_argv = _build_virt_install_import_argv(
            virt_install_bin=virt_install_bin,
            uri=uri,
            name=clean_name,
            os_variant=clean_os,
            vcpus=raw_vcpus,
            memory_mib=raw_mem,
            firmware=raw_fw,
            tpm=raw_tpm,
            disk_bus=disk_bus,
            dest_disk_path=dest_disk_path,
            net_type=net_type,
            net_source=net_source,
            nic_model=nic_model,
        )

    est_req_bytes: int | None = None
    if source_meta is not None:
        est_req_bytes = source_meta.get("virtualSizeBytes") or source_meta.get("vmdkMemberSizeBytes") or source_meta.get("sizeBytes")

    return {
        "convertOnly": convert_only,
        "name": clean_name,
        "sourcePath": clean_source,
        "sourceInfo": source_meta,
        "poolUuid": pool_uuid,
        "poolName": pool_name,
        "destDir": dest_dir_input,
        "destDiskPath": dest_disk_path,
        "destDirCanonical": dest_dir_canon,
        "destDirDev": dest_dir_dev,
        "destDirIno": dest_dir_ino,
        "osVariant": clean_os,
        "vcpus": raw_vcpus,
        "memoryMiB": raw_mem,
        "firmware": raw_fw,
        "tpm": raw_tpm,
        "diskBus": disk_bus,
        "networkType": net_type,
        "networkSource": net_source,
        "networkUuid": net_uuid,
        "networkActive": net_active,
        "nicModel": nic_model,
        "spaceSummary": {
            "requiredBytes": est_req_bytes,
            "availableBytes": avail_bytes,
        },
        "poolDiagnostics": pool_diag,
        "host": {
            "vcpus": host_vcpus,
            "memoryMiB": host_mem_mib,
        },
        "warnings": warnings,
        "blockers": blockers,
        "canProceed": can_proceed,
        "planFingerprint": plan_fp,
        "argvPreview": virt_install_argv,
    }


def _revalidate_source_identity(plan: dict[str, Any]) -> None:
    """Verify the source archive/VMDK identity has not drifted since preflight."""
    src_info = plan.get("sourceInfo") or {}
    raw_src = str(plan.get("sourcePath") or "")
    expected_canon = str(src_info.get("canonicalPath") or "")
    try:
        actual_canon = os.path.realpath(raw_src, strict=True)
        st = os.stat(actual_canon)
    except OSError as exc:
        raise BackendError("PLAN_CHANGED", f"Source image disappeared before import: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise BackendError("PLAN_CHANGED", f"Source '{actual_canon}' is no longer a regular file.")
    expected_t = (
        expected_canon,
        int(src_info.get("dev", -1)),
        int(src_info.get("ino", -1)),
        int(src_info.get("sizeBytes", -1)),
        int(src_info.get("mtimeNs", -1)),
    )
    actual_t = (actual_canon, int(st.st_dev), int(st.st_ino), int(st.st_size), int(st.st_mtime_ns))
    if actual_t != expected_t:
        raise BackendError("PLAN_CHANGED", "Source image changed before import. Re-inspect and retry.")


def _revalidate_import_network(
    uri: str,
    plan: dict[str, Any],
    *,
    sys_class_net: str = "/sys/class/net",
) -> None:
    """Verify selected network UUID+active or host bridge before launching virt-install."""
    net_type = str(plan.get("networkType") or "")
    net_source = str(plan.get("networkSource") or "")
    if net_type == "network":
        expected_net_uuid = str(plan.get("networkUuid") or "").lower()
        conn_pre, _st, err = open_connection(uri, require_write=False)
        if conn_pre is None:
            raise BackendError("LIBVIRT_UNAVAILABLE", err or "Unable to connect to libvirt.")
        try:
            try:
                net_obj = conn_pre.networkLookupByUUIDString(expected_net_uuid)
            except Exception as exc:
                raise BackendError(
                    "PLAN_CHANGED",
                    f"Virtual network '{net_source}' ({expected_net_uuid}) changed or disappeared: {exc}",
                ) from exc
            if str(net_obj.name()) != net_source:
                raise BackendError("PLAN_CHANGED", f"Virtual network '{expected_net_uuid}' name changed.")
            if not bool(net_obj.isActive()):
                raise BackendError("PLAN_CHANGED", f"Virtual network '{net_source}' became inactive.")
        finally:
            try:
                conn_pre.close()
            except Exception:
                pass
    elif net_type == "bridge":
        if not os.path.isdir(os.path.join(sys_class_net, net_source, "bridge")):
            raise BackendError("PLAN_CHANGED", f"Host bridge '{net_source}' is no longer available.")


def _revalidate_dest_dir_and_absent(dest_disk: str, expected_dir_identity: tuple[str, int, int]) -> None:
    try:
        dc, dd, di = _dir_identity_strict(os.path.dirname(dest_disk))
    except OSError as exc:
        raise BackendError("PLAN_CHANGED", f"Destination directory disappeared: {exc}") from exc
    if (dc, dd, di) != expected_dir_identity:
        raise BackendError("PLAN_CHANGED", "Destination directory identity changed.")
    if os.path.lexists(dest_disk):
        raise BackendError("DESTINATION_EXISTS", f"Destination image '{dest_disk}' already exists.")


def _open_exclusive_staging_file(filename: str, *, dir_fd: int) -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return os.open(filename, flags, 0o600, dir_fd=dir_fd)


def _verify_open_fd_identity(fd: int, source_info: dict[str, Any]) -> None:
    """Confirm the open file descriptor matches the reviewed source identity (closes open() TOCTOU)."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise BackendError("PLAN_CHANGED", "Opened source is no longer a regular file.")
    expected = (
        int(source_info.get("dev", -1)),
        int(source_info.get("ino", -1)),
        int(source_info.get("sizeBytes", -1)),
        int(source_info.get("mtimeNs", -1)),
    )
    actual = (int(st.st_dev), int(st.st_ino), int(st.st_size), int(st.st_mtime_ns))
    if actual != expected:
        raise BackendError("PLAN_CHANGED", "Source image changed while opening for extraction. Re-inspect and retry.")


def _extract_ova_vmdk_safely(
    ova_canon: str,
    member_name: str,
    staging_rec: dict[str, Any],
    *,
    source_info: dict[str, Any],
    max_ova_members: int,
    max_uncompressed_bytes: int,
    is_cancelled: Callable[[], bool],
    emit: Callable[[dict[str, Any]], None],
) -> str:
    """Incrementally locate and stream-extract the single validated VMDK member from an OVA."""
    staging_dir = str(staging_rec["path"])
    out_name = "disk.vmdk"
    out_path = os.path.join(staging_dir, out_name)
    try:
        with open(ova_canon, "rb") as raw_fh:
            _verify_open_fd_identity(raw_fh.fileno(), source_info)
            with tarfile.open(fileobj=raw_fh, mode="r:*") as tf:
                target_member = None
                member_count = 0
                cumulative_bytes = 0
                for m in tf:
                    if is_cancelled():
                        raise BackendError("IMPORT_CANCELLED", "Import cancelled while reading OVA archive.")
                    member_count += 1
                    if member_count > max_ova_members:
                        raise BackendError(
                            "ARCHIVE_TOO_MANY_MEMBERS",
                            f"OVA archive exceeds safety limit of {max_ova_members} member(s).",
                        )
                    if m.size < 0:
                        raise BackendError("INVALID_ARCHIVE", f"OVA member '{m.name}' has invalid negative size.")
                    cumulative_bytes += int(m.size)
                    if cumulative_bytes > max_uncompressed_bytes:
                        raise BackendError(
                            "ARCHIVE_TOO_LARGE",
                            f"OVA uncompressed size exceeds safety cap ({_format_bytes_human(max_uncompressed_bytes)}).",
                        )
                    if m.name == member_name:
                        target_member = m
                        break

                if target_member is None or not target_member.isfile() or target_member.issym() or target_member.islnk():
                    raise BackendError("INVALID_ARCHIVE", f"Expected VMDK member '{member_name}' missing or unsafe in OVA.")
                if target_member.size <= 0 or target_member.size > max_uncompressed_bytes:
                    raise BackendError("ARCHIVE_TOO_LARGE", f"OVA VMDK member size ({target_member.size}) exceeds safety cap.")

                _verify_staging_dir_unchanged(staging_rec, context_label="before OVA extraction")
                dir_fd = int(staging_rec["dirFd"])
                vfs = os.fstatvfs(dir_fd)
                avail = int(vfs.f_bavail) * int(vfs.f_frsize)
                needed = int(target_member.size) + _MIN_SPACE_HEADROOM_BYTES
                if needed > avail:
                    raise BackendError(
                        "INSUFFICIENT_SPACE",
                        f"Insufficient staging space in '{staging_dir}': need {_format_bytes_human(needed)}, available {_format_bytes_human(avail)}.",
                    )

                src_fh = tf.extractfile(target_member)
                if src_fh is None:
                    raise BackendError("INVALID_ARCHIVE", f"Unable to read VMDK member '{member_name}' from OVA.")

                written = 0
                fd = _open_exclusive_staging_file(out_name, dir_fd=dir_fd)
                _record_tracked_staging_file(staging_rec, out_name, os.fstat(fd), lock_size_mtime=False)
                with os.fdopen(fd, "wb") as dst_fh:
                    while True:
                        if is_cancelled():
                            raise BackendError("IMPORT_CANCELLED", "Import cancelled while extracting OVA.")
                        chunk = src_fh.read(_STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > int(target_member.size) or written > max_uncompressed_bytes:
                            raise BackendError(
                                "ARCHIVE_TOO_LARGE",
                                "Extracted OVA VMDK exceeded declared or maximum allowed size.",
                            )
                        dst_fh.write(chunk)
                    dst_fh.flush()
                    _record_tracked_staging_file(
                        staging_rec, out_name, os.fstat(dst_fh.fileno()), lock_size_mtime=True
                    )
    except BackendError:
        raise
    except (tarfile.TarError, OSError) as exc:
        raise BackendError("INVALID_ARCHIVE", f"Failed extracting VMDK from OVA: {exc}") from exc

    emit({"event": "log", "line": f"Extracted '{member_name}' ({_format_bytes_human(written)}) to job staging directory."})
    return out_path


def _decompress_vmdk_gz_safely(
    gz_canon: str,
    staging_rec: dict[str, Any],
    *,
    source_info: dict[str, Any],
    max_uncompressed_bytes: int,
    is_cancelled: Callable[[], bool],
    emit: Callable[[dict[str, Any]], None],
) -> str:
    """Stream-decompress a ``.vmdk.gz`` into ``staging_rec`` with hard byte & free-space caps."""
    staging_dir = str(staging_rec["path"])
    out_name = "disk.vmdk"
    out_path = os.path.join(staging_dir, out_name)
    written = 0
    try:
        _verify_staging_dir_unchanged(staging_rec, context_label="before gzip decompression")
        dir_fd = int(staging_rec["dirFd"])
        vfs = os.fstatvfs(dir_fd)
        avail = int(vfs.f_bavail) * int(vfs.f_frsize)
        hard_limit = min(max_uncompressed_bytes, max(0, avail - _MIN_SPACE_HEADROOM_BYTES))
        if hard_limit <= 0:
            raise BackendError(
                "INSUFFICIENT_SPACE",
                f"Insufficient staging free space in '{staging_dir}' to decompress '{gz_canon}'.",
            )
        with open(gz_canon, "rb") as raw_fh:
            _verify_open_fd_identity(raw_fh.fileno(), source_info)
            _verify_staging_dir_unchanged(staging_rec, context_label="before opening decompressed VMDK")
            fd = _open_exclusive_staging_file(out_name, dir_fd=dir_fd)
            _record_tracked_staging_file(staging_rec, out_name, os.fstat(fd), lock_size_mtime=False)
            with os.fdopen(fd, "wb") as dst_fh, gzip.GzipFile(fileobj=raw_fh, mode="rb") as gz_fh:
                while True:
                    if is_cancelled():
                        raise BackendError("IMPORT_CANCELLED", "Import cancelled while decompressing .vmdk.gz.")
                    chunk = gz_fh.read(_STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_uncompressed_bytes:
                        raise BackendError(
                            "ARCHIVE_TOO_LARGE",
                            f"Decompressed .vmdk.gz exceeded safety cap ({_format_bytes_human(max_uncompressed_bytes)}).",
                        )
                    if written > hard_limit:
                        raise BackendError(
                            "INSUFFICIENT_SPACE",
                            f"Decompressed .vmdk.gz exceeded available staging free space in '{staging_dir}'.",
                        )
                    dst_fh.write(chunk)
                dst_fh.flush()
                _record_tracked_staging_file(
                    staging_rec, out_name, os.fstat(dst_fh.fileno()), lock_size_mtime=True
                )
    except BackendError:
        raise
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise BackendError("INVALID_ARCHIVE", f"Failed to decompress '{gz_canon}': {exc}") from exc

    if written <= 0:
        raise BackendError("INVALID_VMDK", "Decompressed .vmdk.gz produced an empty file.")
    emit({"event": "log", "line": f"Decompressed '{os.path.basename(gz_canon)}' ({_format_bytes_human(written)}) to job staging directory."})
    return out_path


def _run_streaming_pgid_subprocess(
    argv: list[str],
    *,
    emit: Callable[[dict[str, Any]], None],
    cancel_event: threading.Event,
    cancel_check: Callable[[], bool] | None,
    proc_holder: list[Any],
    pgid_holder: list[int | None],
    signal_term_at: list[float | None],
    cancel_grace_seconds: float,
    kill_wait_seconds: float,
) -> tuple[int, bool, bool, int | None]:
    """Run ``argv`` in a new process group with non-blocking ``selectors`` streaming & cancellation.

    Returns ``(returncode, was_cancelled, termination_confirmed, child_pgid)``.
    """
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
    child_pgid: int | None = None
    proc_pid = getattr(proc, "pid", None)
    if isinstance(proc_pid, int) and proc_pid > 0:
        try:
            if os.getpgid(proc_pid) == proc_pid:
                child_pgid = proc_pid
        except OSError:
            child_pgid = None
    pgid_holder[0] = child_pgid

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

    try:
        if stdout_fd is not None:
            sel = selectors.DefaultSelector()
            sel.register(stdout_fd, selectors.EVENT_READ)
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            line_buf = ""

            def _emit_lines(chunk_text: str) -> None:
                nonlocal line_buf
                line_buf += chunk_text
                # Split on both \n and \r so qemu-img -p progress updates stream cleanly
                while True:
                    idx_n = line_buf.find("\n")
                    idx_r = line_buf.find("\r")
                    candidates = [i for i in (idx_n, idx_r) if i >= 0]
                    if not candidates:
                        break
                    cut = min(candidates)
                    line = line_buf[:cut].strip()
                    line_buf = line_buf[cut + 1 :]
                    if line:
                        emit({"event": "log", "line": line})

            try:
                while True:
                    is_cancel = cancel_event.is_set() or (cancel_check is not None and cancel_check())
                    if is_cancel:
                        if termination_started_at is None:
                            termination_started_at = signal_term_at[0] or time.monotonic()
                            _signal_clone_proc(proc, signal.SIGTERM, pgid=child_pgid)
                        elapsed = time.monotonic() - termination_started_at
                        if elapsed >= cancel_grace_seconds and not killed:
                            _signal_clone_proc(proc, signal.SIGKILL, pgid=child_pgid)
                            killed = True
                        if killed:
                            leader_done = proc.poll() is not None
                            group_alive = _pgid_alive(child_pgid) if child_pgid is not None else (not leader_done)
                            if leader_done and not group_alive:
                                break
                            if elapsed >= cancel_grace_seconds + kill_wait_seconds:
                                termination_confirmed = False
                                break
                    if not eof_seen:
                        events = sel.select(timeout=0.04)
                        if events:
                            try:
                                raw = os.read(stdout_fd, 4096)
                            except OSError as exc:
                                if exc.errno in (errno.EAGAIN, errno.EINTR):
                                    raw = b""
                                else:
                                    raw = b""
                                    eof_seen = True
                            if raw == b"":
                                eof_seen = True
                            else:
                                _emit_lines(decoder.decode(raw))
                    else:
                        if proc.poll() is not None and not is_cancel:
                            break
                        time.sleep(0.02)

                    if proc.poll() is not None and not is_cancel:
                        # Drain any remaining buffered output
                        if not eof_seen:
                            for _ in range(16):
                                evs = sel.select(timeout=0.01)
                                if not evs:
                                    break
                                try:
                                    raw = os.read(stdout_fd, 4096)
                                except OSError:
                                    break
                                if not raw:
                                    eof_seen = True
                                    break
                                _emit_lines(decoder.decode(raw))
                        break
            finally:
                try:
                    sel.unregister(stdout_fd)
                except Exception:
                    pass
                sel.close()
                tail = (line_buf + decoder.decode(b"", final=True)).strip()
                if tail:
                    emit({"event": "log", "line": tail})
        else:
            # Mocked Popen without real fileno
            if proc.stdout is not None:
                for raw_line in proc.stdout:
                    line = str(raw_line).strip()
                    if line:
                        emit({"event": "log", "line": line})
                    if cancel_event.is_set() or (cancel_check is not None and cancel_check()):
                        termination_started_at = signal_term_at[0] or time.monotonic()
                        _signal_clone_proc(proc, signal.SIGTERM, pgid=child_pgid)
                        break

        was_cancelled = cancel_event.is_set() or (cancel_check is not None and cancel_check())
        if was_cancelled:
            term_ok = _ensure_pgid_terminated(
                proc,
                child_pgid,
                termination_started_at=termination_started_at or signal_term_at[0],
                grace_seconds=cancel_grace_seconds,
                kill_wait_seconds=kill_wait_seconds,
            )
            termination_confirmed = termination_confirmed and term_ok
            return (proc.returncode if proc.returncode is not None else -15), True, termination_confirmed, child_pgid

        if proc.poll() is None:
            proc.wait()
        return int(proc.returncode or 0), False, True, child_pgid
    finally:
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except Exception:
                pass
        if proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=1.0)
            except Exception:
                pass
        proc_holder[0] = None
        pgid_holder[0] = None


_AT_FDCWD = -100
_RENAME_NOREPLACE = 1
_SYS_RENAMEAT2_BY_MACHINE = {
    "x86_64": 316,
    "aarch64": 276,
    "arm64": 276,
}


def _renameat2_noreplace(src_path: str, dst_path: str) -> None:
    """Invoke Linux ``renameat2(AT_FDCWD, src, AT_FDCWD, dst, RENAME_NOREPLACE)`` atomically."""
    libc = ctypes.CDLL(None, use_errno=True)
    src_b = os.fsencode(src_path)
    dst_b = os.fsencode(dst_path)
    if hasattr(libc, "renameat2"):
        res = libc.renameat2(
            ctypes.c_int(_AT_FDCWD),
            ctypes.c_char_p(src_b),
            ctypes.c_int(_AT_FDCWD),
            ctypes.c_char_p(dst_b),
            ctypes.c_uint(_RENAME_NOREPLACE),
        )
    else:
        sysno = _SYS_RENAMEAT2_BY_MACHINE.get(platform.machine())
        if sysno is None:
            raise OSError(errno.ENOSYS, "renameat2 syscall number unavailable on this architecture")
        res = libc.syscall(
            ctypes.c_long(sysno),
            ctypes.c_int(_AT_FDCWD),
            ctypes.c_char_p(src_b),
            ctypes.c_int(_AT_FDCWD),
            ctypes.c_char_p(dst_b),
            ctypes.c_uint(_RENAME_NOREPLACE),
        )
    if res != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), dst_path)


def _publish_file_no_replace(staged_path: str, dest_path: str) -> None:
    """Atomically publish ``staged_path`` to ``dest_path`` without ever overwriting an existing file."""
    try:
        os.link(staged_path, dest_path)
    except FileExistsError as exc:
        raise BackendError(
            "DESTINATION_EXISTS",
            f"Destination image '{dest_path}' was created concurrently; existing file preserved untouched.",
        ) from exc
    except OSError as exc:
        if exc.errno == errno.EEXIST:
            raise BackendError(
                "DESTINATION_EXISTS",
                f"Destination image '{dest_path}' was created concurrently; existing file preserved untouched.",
            ) from exc
        if exc.errno in (errno.EPERM, errno.EOPNOTSUPP, errno.EXDEV, errno.EMLINK, errno.ENOSYS):
            try:
                _renameat2_noreplace(staged_path, dest_path)
                return
            except FileExistsError as r_exc:
                raise BackendError(
                    "DESTINATION_EXISTS",
                    f"Destination image '{dest_path}' was created concurrently; existing file preserved untouched.",
                ) from r_exc
            except OSError as r_exc:
                if r_exc.errno == errno.EEXIST:
                    raise BackendError(
                        "DESTINATION_EXISTS",
                        f"Destination image '{dest_path}' was created concurrently; existing file preserved untouched.",
                    ) from r_exc
                raise BackendError(
                    "ATOMIC_PUBLISH_UNSUPPORTED",
                    f"Destination filesystem does not support atomic no-replace publish for '{dest_path}': {r_exc}",
                ) from r_exc
        raise BackendError(
            "IMPORT_PUBLISH_FAILED",
            f"Unable to publish converted image to '{dest_path}': {exc}",
        ) from exc

    # Remove only our job-owned staging link now that dest_path holds the inode.
    try:
        os.unlink(staged_path)
    except OSError:
        pass


def _record_tracked_staging_file(
    rec: dict[str, Any],
    filename: str,
    st: os.stat_result,
    *,
    lock_size_mtime: bool = False,
) -> None:
    """Record the exact inode/UID (and optional final size/mtime_ns) of a job-created staging file."""
    tracked = rec.setdefault("trackedFiles", {})
    tracked[filename] = {
        "dev": int(st.st_dev),
        "ino": int(st.st_ino),
        "uid": int(st.st_uid),
        "sizeBytes": int(st.st_size) if lock_size_mtime else None,
        "mtimeNs": int(st.st_mtime_ns) if lock_size_mtime else None,
    }


def _close_staging_fd(rec: dict[str, Any] | None) -> None:
    """Close any retained directory descriptor on a staging record."""
    if not rec:
        return
    fd = rec.get("dirFd")
    if isinstance(fd, int) and fd >= 0:
        rec["dirFd"] = None
        try:
            os.close(fd)
        except OSError:
            pass


def _create_owned_staging_dir(prefix: str, parent_dir: str | None = None) -> dict[str, Any]:
    """Create an exclusively job-owned ``0700`` staging directory, retaining a verified fd.

    If initialization fails after ``mkdtemp()``, performs ownership-verified cleanup where
    possible and reports any remaining directory explicitly in ``BackendError.details``.
    """
    raw_dir = tempfile.mkdtemp(prefix=prefix, dir=parent_dir)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dir_fd: int | None = None
    rec: dict[str, Any] | None = None
    try:
        dir_fd = os.open(raw_dir, flags)
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise BackendError("IMPORT_STAGING_FAILED", f"Staging path '{raw_dir}' is not a directory.")
        canon_path = os.path.realpath(raw_dir, strict=True)
        st_check = os.lstat(canon_path)
        if not stat.S_ISDIR(st_check.st_mode) or (int(st_check.st_dev), int(st_check.st_ino)) != (int(st.st_dev), int(st.st_ino)):
            raise BackendError("IMPORT_STAGING_FAILED", f"Staging directory '{raw_dir}' identity mismatch on creation.")
        parent_canon, parent_dev, parent_ino = _dir_identity_strict(os.path.dirname(canon_path))
        rec = {
            "path": canon_path,
            "dev": int(st.st_dev),
            "ino": int(st.st_ino),
            "uid": int(st.st_uid),
            "parentPath": parent_canon,
            "parentDev": int(parent_dev),
            "parentIno": int(parent_ino),
            "basename": os.path.basename(canon_path),
            "dirFd": dir_fd,
            "trackedFiles": {},
        }
        os.fchmod(dir_fd, 0o700)
        return rec
    except Exception as exc:
        if rec is not None:
            _close_staging_fd(rec)
            warn = _remove_owned_staging_dir(rec)
            details: dict[str, Any] = {}
            if warn is not None:
                cpath = str(rec["path"])
                details["cleanupWarnings"] = [warn]
                details["residualStagingDirs"] = [cpath]
                details["partialArtifacts"] = [
                    f"{cpath} (job staging directory failed initialization/cleanup; remove manually)"
                ]
            if isinstance(exc, BackendError):
                merged = dict(exc.details or {})
                merged.update(details)
                raise BackendError(exc.code, exc.message, details=merged) from exc
            raise BackendError(
                "IMPORT_STAGING_FAILED",
                f"Failed to initialize staging directory '{rec['path']}': {exc}",
                details=details,
            ) from exc
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass
        # Identity could not be established; never blindly delete, report explicitly instead.
        init_warn = (
            f"Staging directory '{raw_dir}' failed initialization before ownership could be established; "
            "preserved for manual inspection."
        )
        details_unverified = {
            "cleanupWarnings": [init_warn],
            "residualStagingDirs": [raw_dir],
            "partialArtifacts": [f"{raw_dir} (unverified staging directory failed initialization; remove manually)"],
        }
        if isinstance(exc, BackendError):
            merged = dict(exc.details or {})
            merged.update(details_unverified)
            raise BackendError(exc.code, exc.message, details=merged) from exc
        raise BackendError(
            "IMPORT_STAGING_FAILED",
            f"Failed to initialize staging directory '{raw_dir}': {exc}",
            details=details_unverified,
        ) from exc


def _verify_staging_dir_unchanged(rec: dict[str, Any], *, context_label: str) -> None:
    """Verify a retained staging directory still matches its recorded parent, inode, path, and UID."""
    path = str(rec["path"])
    exp_dev = int(rec["dev"])
    exp_ino = int(rec["ino"])
    exp_uid = int(rec["uid"])
    parent_path = str(rec["parentPath"])
    parent_dev = int(rec["parentDev"])
    parent_ino = int(rec["parentIno"])
    basename = str(rec["basename"])
    dir_fd = rec.get("dirFd")

    if not isinstance(dir_fd, int) or dir_fd < 0:
        raise BackendError("IMPORT_STAGING_CHANGED", f"Staging directory '{path}' descriptor is closed ({context_label}).")

    try:
        st_fd = os.fstat(dir_fd)
    except OSError as exc:
        raise BackendError("IMPORT_STAGING_CHANGED", f"Staging directory '{path}' fd unavailable ({context_label}): {exc}") from exc
    if (
        not stat.S_ISDIR(st_fd.st_mode)
        or (int(st_fd.st_dev), int(st_fd.st_ino)) != (exp_dev, exp_ino)
        or int(st_fd.st_uid) != exp_uid
    ):
        raise BackendError(
            "IMPORT_STAGING_CHANGED",
            f"Staging directory '{path}' descriptor identity or ownership changed ({context_label}).",
        )

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    parent_fd: int | None = None
    try:
        parent_fd = os.open(parent_path, dir_flags)
        pst = os.fstat(parent_fd)
        if not stat.S_ISDIR(pst.st_mode) or (int(pst.st_dev), int(pst.st_ino)) != (parent_dev, parent_ino):
            raise BackendError(
                "IMPORT_STAGING_CHANGED",
                f"Staging parent directory for '{path}' changed ({context_label}).",
            )
        est = os.stat(basename, dir_fd=parent_fd, follow_symlinks=False)
        if (
            not stat.S_ISDIR(est.st_mode)
            or (int(est.st_dev), int(est.st_ino)) != (exp_dev, exp_ino)
            or int(est.st_uid) != exp_uid
        ):
            raise BackendError(
                "IMPORT_STAGING_CHANGED",
                f"Staging directory '{path}' was replaced or ownership changed ({context_label}).",
            )
        canon_now = os.path.realpath(path, strict=True)
        if canon_now != path:
            raise BackendError(
                "IMPORT_STAGING_CHANGED",
                f"Staging directory '{path}' canonical path changed ({context_label}).",
            )
    except BackendError:
        raise
    except OSError as exc:
        raise BackendError(
            "IMPORT_STAGING_CHANGED",
            f"Staging directory '{path}' is unavailable ({context_label}): {exc}",
        ) from exc
    finally:
        if parent_fd is not None:
            try:
                os.close(parent_fd)
            except OSError:
                pass


def _remove_owned_staging_dir(rec: dict[str, Any]) -> str | None:
    """Verify staging directory identity & ownership via fds and remove ONLY explicitly recorded job files."""
    _close_staging_fd(rec)
    path = str(rec["path"])
    exp_dev = int(rec["dev"])
    exp_ino = int(rec["ino"])
    exp_uid = int(rec["uid"])
    parent_path = str(rec["parentPath"])
    parent_dev = int(rec["parentDev"])
    parent_ino = int(rec["parentIno"])
    basename = str(rec["basename"])
    tracked_files: dict[str, dict[str, Any]] = rec.get("trackedFiles") or {}

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    parent_fd: int | None = None
    try:
        try:
            parent_fd = os.open(parent_path, dir_flags)
        except FileNotFoundError:
            return None
        pst = os.fstat(parent_fd)
        if not stat.S_ISDIR(pst.st_mode) or (int(pst.st_dev), int(pst.st_ino)) != (parent_dev, parent_ino):
            return (
                f"Refused to remove staging directory '{path}': parent directory identity changed; "
                "preserved for manual inspection."
            )

        try:
            est = os.stat(basename, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None

        if (
            not stat.S_ISDIR(est.st_mode)
            or (int(est.st_dev), int(est.st_ino)) != (exp_dev, exp_ino)
            or int(est.st_uid) != exp_uid
        ):
            return (
                f"Refused to remove staging directory '{path}': directory identity or ownership changed; "
                "preserved for manual inspection."
            )

        unexpected_entries: list[str] = []
        dir_fd = os.open(basename, dir_flags, dir_fd=parent_fd)
        try:
            st = os.fstat(dir_fd)
            if (
                not stat.S_ISDIR(st.st_mode)
                or (int(st.st_dev), int(st.st_ino)) != (exp_dev, exp_ino)
                or int(st.st_uid) != exp_uid
            ):
                return (
                    f"Refused to remove staging directory '{path}': opened directory identity changed; "
                    "preserved for manual inspection."
                )
            for name in sorted(os.listdir(dir_fd)):
                expected_meta = tracked_files.get(name)
                if expected_meta is None:
                    unexpected_entries.append(name)
                    continue
                fst = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                if (
                    not stat.S_ISREG(fst.st_mode)
                    or int(fst.st_uid) != exp_uid
                    or int(fst.st_uid) != int(expected_meta["uid"])
                    or (int(fst.st_dev), int(fst.st_ino)) != (int(expected_meta["dev"]), int(expected_meta["ino"]))
                ):
                    unexpected_entries.append(f"{name} (identity changed)")
                    continue
                if expected_meta.get("sizeBytes") is not None and int(fst.st_size) != int(expected_meta["sizeBytes"]):
                    unexpected_entries.append(f"{name} (size changed)")
                    continue
                if expected_meta.get("mtimeNs") is not None and int(fst.st_mtime_ns) != int(expected_meta["mtimeNs"]):
                    unexpected_entries.append(f"{name} (mtime changed)")
                    continue
                os.unlink(name, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)

        if unexpected_entries:
            joined = ", ".join(unexpected_entries)
            return (
                f"Refused to remove staging directory '{path}': unexpected or unowned entries present ({joined}); "
                "preserved for manual inspection."
            )

        est2 = os.stat(basename, dir_fd=parent_fd, follow_symlinks=False)
        if (
            not stat.S_ISDIR(est2.st_mode)
            or (int(est2.st_dev), int(est2.st_ino)) != (exp_dev, exp_ino)
            or int(est2.st_uid) != exp_uid
        ):
            return (
                f"Refused to remove staging directory '{path}': directory identity changed before removal; "
                "preserved for manual inspection."
            )
        os.rmdir(basename, dir_fd=parent_fd)
        return None
    except OSError as exc:
        return f"Failed to remove job staging directory '{path}': {exc}. Remove manually."
    finally:
        if parent_fd is not None:
            try:
                os.close(parent_fd)
            except OSError:
                pass


def _cleanup_staging_dirs(
    dirs: list[dict[str, Any] | None],
    emit: Callable[[dict[str, Any]], None],
) -> tuple[list[str], list[str]]:
    """Verify ownership and remove exclusively job-owned staging directories, surfacing any refusals/failures."""
    warnings: list[str] = []
    residuals: list[str] = []
    for rec in dirs:
        if not rec:
            continue
        path = str(rec["path"])
        msg = _remove_owned_staging_dir(rec)
        if msg is not None:
            warnings.append(msg)
            residuals.append(path)
            try:
                emit({"event": "log", "line": f"Warning: {msg}"})
            except Exception:
                pass
    return warnings, residuals


def _verify_published_disk_identity(
    dest_disk: str,
    *,
    expected_dir_identity: tuple[str, int, int],
    expected_disk: dict[str, Any],
    error_code: str = "IMPORT_VERIFICATION_FAILED",
    context_label: str = "published image",
) -> str:
    """Verify published ``dest_disk`` directory, non-symlink regular file, canonical path, and (dev, ino, size, mtime_ns)."""
    try:
        dc, dd, di = _dir_identity_strict(os.path.dirname(dest_disk))
    except OSError as exc:
        raise BackendError(error_code, f"Destination directory disappeared while verifying {context_label}: {exc}") from exc
    if (dc, dd, di) != expected_dir_identity:
        raise BackendError(error_code, f"Destination directory identity changed while verifying {context_label}.")
    if os.path.islink(dest_disk):
        raise BackendError(error_code, f"Destination '{dest_disk}' is a symbolic link ({context_label}).")
    try:
        canon = os.path.realpath(dest_disk, strict=True)
        lst = os.lstat(canon)
    except OSError as exc:
        raise BackendError(error_code, f"Destination '{dest_disk}' is unavailable ({context_label}): {exc}") from exc
    actual_id = (int(lst.st_dev), int(lst.st_ino), int(lst.st_size), int(lst.st_mtime_ns))
    expected_id = (
        int(expected_disk["dev"]),
        int(expected_disk["ino"]),
        int(expected_disk["sizeBytes"]),
        int(expected_disk["mtimeNs"]),
    )
    if canon != dest_disk or stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode) or actual_id != expected_id:
        raise BackendError(error_code, f"Destination '{dest_disk}' identity drifted ({context_label}).")
    return canon


def verify_converted_qcow2(
    qcow2_path: str,
    *,
    expected_dir_identity: tuple[str, int, int],
    expected_virtual_size: int,
    conn: Any = None,
    libvirt_mod: Any = None,
    peer_check_paths: tuple[str, ...] = (),
    deadline: JobDeadline | None = None,
) -> dict[str, Any]:
    """Verify converted ``.qcow2`` integrity, capacity, peer exclusivity, and post-check identity."""
    try:
        dc, dd, di = _dir_identity_strict(os.path.dirname(qcow2_path))
    except OSError as exc:
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"Staging/destination directory disappeared: {exc}") from exc
    if (dc, dd, di) != expected_dir_identity:
        raise BackendError("IMPORT_VERIFICATION_FAILED", "Directory identity changed during conversion.")

    if os.path.islink(qcow2_path):
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"Converted image '{qcow2_path}' is a symbolic link; rejected.")
    try:
        canon = os.path.realpath(qcow2_path, strict=True)
        lst = os.lstat(canon)
    except OSError as exc:
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"Converted image '{qcow2_path}' does not exist: {exc}") from exc
    if canon != qcow2_path or stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"Converted image '{qcow2_path}' is not a regular file at expected path.")

    initial_identity = (int(lst.st_dev), int(lst.st_ino), int(lst.st_size), int(lst.st_mtime_ns))

    info = _run_qemu_img_single_json(canon)
    det_fmt = str(info.get("format") or "").strip().lower()
    if det_fmt != "qcow2":
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"Converted image '{canon}' format ('{det_fmt}') is not qcow2.")
    virt_size = info.get("virtual-size")
    if isinstance(virt_size, bool) or not isinstance(virt_size, int) or virt_size != expected_virtual_size:
        raise BackendError(
            "IMPORT_VERIFICATION_FAILED",
            f"Converted image '{canon}' virtual size ({virt_size!r}) does not match source VMDK ({expected_virtual_size}).",
        )
    if info.get("corrupt") is True:
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"Converted image '{canon}' header reports corruption.")
    if info.get("backing-filename"):
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"Converted image '{canon}' unexpectedly references a backing file.")
    fmt_spec = info.get("format-specific")
    if isinstance(fmt_spec, dict):
        fmt_data = fmt_spec.get("data")
        if isinstance(fmt_data, dict):
            if fmt_data.get("corrupt") is True:
                raise BackendError("IMPORT_VERIFICATION_FAILED", f"Converted image '{canon}' qcow2 metadata reports corruption.")
            if fmt_data.get("data-file"):
                raise BackendError("IMPORT_VERIFICATION_FAILED", f"Converted image '{canon}' unexpectedly references an external data file.")

    # Read-only integrity check (safe here because no guest is running on this image yet)
    binary = shutil.which("qemu-img")
    if binary is None:
        raise BackendError("TOOL_MISSING", "qemu-img is not installed on this host.")
    try:
        chk = subprocess.run(
            [binary, "check", "-f", "qcow2", "--output=json", canon],
            capture_output=True,
            text=True,
            timeout=min(60, deadline.remaining()) if deadline else 60,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise BackendError(
            "IMPORT_VERIFICATION_FAILED",
            f"qemu-img check timed out verifying '{canon}'.",
        ) from exc
    except OSError as exc:
        raise BackendError(
            "IMPORT_VERIFICATION_FAILED",
            f"Failed executing qemu-img check on '{canon}': {exc}",
        ) from exc

    if chk.returncode != 0:
        err = (chk.stderr or chk.stdout or "").strip() or f"exit status {chk.returncode}"
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"qemu-img check failed on '{canon}': {err}")
    try:
        chk_json = json.loads(chk.stdout)
    except json.JSONDecodeError as exc:
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"Invalid qemu-img check JSON for '{canon}': {exc}") from exc
    if int(chk_json.get("corruptions") or 0) > 0 or int(chk_json.get("check-errors") or 0) > 0:
        raise BackendError(
            "IMPORT_VERIFICATION_FAILED",
            f"qemu-img check detected errors on '{canon}': {chk_json}",
        )

    if conn is not None and libvirt_mod is not None:
        peer_paths, peer_devinos = _collect_all_existing_storage_identities(conn, libvirt_mod)
        paths_to_check = (canon,) + tuple(p for p in peer_check_paths if p)
        if any(p in peer_paths for p in paths_to_check) or (int(lst.st_dev), int(lst.st_ino)) in peer_devinos:
            raise BackendError(
                "IMPORT_VERIFICATION_FAILED",
                f"Converted image '{canon}' collides with storage referenced by another VM.",
            )

    # Lightweight final identity revalidation after integrity check & peer inspection
    try:
        dc2, dd2, di2 = _dir_identity_strict(os.path.dirname(qcow2_path))
    except OSError as exc:
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"Directory disappeared during final verification: {exc}") from exc
    if (dc2, dd2, di2) != expected_dir_identity:
        raise BackendError("IMPORT_VERIFICATION_FAILED", "Directory identity changed during verification.")
    if os.path.islink(qcow2_path):
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"Converted image '{qcow2_path}' was replaced by a symlink during verification.")
    try:
        canon2 = os.path.realpath(qcow2_path, strict=True)
        lst2 = os.lstat(canon2)
    except OSError as exc:
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"Converted image '{qcow2_path}' disappeared during verification: {exc}") from exc
    if canon2 != canon or stat.S_ISLNK(lst2.st_mode) or not stat.S_ISREG(lst2.st_mode):
        raise BackendError("IMPORT_VERIFICATION_FAILED", f"Converted image '{qcow2_path}' changed type or path during verification.")
    final_identity = (int(lst2.st_dev), int(lst2.st_ino), int(lst2.st_size), int(lst2.st_mtime_ns))
    if final_identity != initial_identity:
        raise BackendError(
            "IMPORT_VERIFICATION_FAILED",
            f"Converted image '{qcow2_path}' was modified or replaced during verification.",
        )

    return {
        "diskPath": canon2,
        "format": "qcow2",
        "virtualSizeBytes": virt_size,
        "dev": int(lst2.st_dev),
        "ino": int(lst2.st_ino),
        "sizeBytes": int(lst2.st_size),
        "mtimeNs": int(lst2.st_mtime_ns),
    }


def _report_import_partial_artifacts(
    uri: str | None,
    *,
    vm_name: str,
    dest_disk_path: str,
    convert_only: bool,
) -> list[str]:
    if convert_only or not uri:
        artifacts: list[str] = []
        if dest_disk_path and os.path.lexists(dest_disk_path):
            artifacts.append(f"{dest_disk_path} (preserved for manual review/removal)")
        return artifacts
    return _report_create_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk_path)


def run_import_job(
    uri: str | None,
    spec: dict[str, Any],
    *,
    expected_plan_fingerprint: Any,
    emit: Callable[[dict[str, Any]], None],
    timeout: float | None = None,
    cancel_check: Callable[[], bool] | None = None,
    cancel_grace_seconds: float = DEFAULT_CANCEL_GRACE_SECONDS,
    kill_wait_seconds: float = 1.0,
    qemu_conf_path: str | None = None,
    max_ova_members: int = DEFAULT_MAX_OVA_MEMBERS,
    max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
    max_virtual_bytes: int = DEFAULT_MAX_VIRTUAL_DISK_BYTES,
    staging_parent: str | None = None,
) -> dict[str, Any]:
    """Execute a validated asynchronous OVA/VMDK conversion and optional local KVM VM import."""
    deadline = JobDeadline(timeout, cancel_check)
    expected_fp = _validate_import_plan_fingerprint(expected_plan_fingerprint)

    cancel_event = threading.Event()
    proc_holder: list[Any] = [None]
    pgid_holder: list[int | None] = [None]
    signal_term_at: list[float | None] = [None]
    prev_sigterm = None
    prev_sigint = None
    staging_rec: dict[str, Any] | None = None
    dest_staging_rec: dict[str, Any] | None = None
    cleaned_up = False
    cleanup_warnings: list[str] = []
    residual_staging_dirs: list[str] = []
    ctx_vm_name = ""
    ctx_dest_disk = ""
    ctx_convert_only = True

    def _is_cancelled() -> bool:
        return cancel_event.is_set() or deadline()

    def _finalize_cleanup() -> tuple[list[str], list[str]]:
        nonlocal cleaned_up, cleanup_warnings, residual_staging_dirs
        if not cleaned_up:
            cleaned_up = True
            cleanup_warnings, residual_staging_dirs = _cleanup_staging_dirs(
                [staging_rec, dest_staging_rec],
                emit,
            )
        return list(cleanup_warnings), list(residual_staging_dirs)

    def _attach_cleanup_to_details(details: dict[str, Any] | None) -> dict[str, Any]:
        c_warns, residuals = _finalize_cleanup()
        out = dict(details or {})
        if c_warns:
            existing_warns = list(out.get("cleanupWarnings") or [])
            for w in c_warns:
                if w not in existing_warns:
                    existing_warns.append(w)
            out["cleanupWarnings"] = existing_warns
        if residuals:
            existing_res = list(out.get("residualStagingDirs") or [])
            for rdir in residuals:
                if rdir not in existing_res:
                    existing_res.append(rdir)
            out["residualStagingDirs"] = existing_res
            partials = list(out.get("partialArtifacts") or [])
            for rdir in residuals:
                note = f"{rdir} (job staging directory requires manual review/removal)"
                if not any(rdir in p for p in partials):
                    partials.append(note)
            out["partialArtifacts"] = partials
        return out

    def _handle_cancel_signal(_signum: int, _frame: Any) -> None:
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

        emit({"event": "stage", "stage": "validating", "message": "Re-validating import plan…"})
        plan = inspect_import_plan(
            uri,
            spec,
            qemu_conf_path=qemu_conf_path,
            max_ova_members=max_ova_members,
            max_uncompressed_bytes=max_uncompressed_bytes,
            max_virtual_bytes=max_virtual_bytes,
            cancel_check=_is_cancelled,
        )
        if not plan["canProceed"]:
            raise BackendError(
                "IMPORT_BLOCKED",
                "; ".join(plan["blockers"]) or "Import preflight checks failed.",
                details={"blockers": plan["blockers"]},
            )
        if plan["planFingerprint"] != expected_fp:
            raise BackendError(
                "PLAN_CHANGED",
                "Import plan changed before launch (source file, destination, or host state changed). Review and retry.",
            )

        convert_only = bool(plan["convertOnly"])
        vm_name = str(plan["name"])
        dest_disk = str(plan["destDiskPath"])
        ctx_vm_name = vm_name
        ctx_dest_disk = dest_disk
        ctx_convert_only = convert_only
        expected_dir_id = (
            str(plan["destDirCanonical"]),
            int(plan["destDirDev"]),
            int(plan["destDirIno"]),
        )
        source_info = plan["sourceInfo"]
        source_kind = str(source_info["kind"])
        source_canon = str(source_info["canonicalPath"])

        # Revalidate source & destination immediately before staging/conversion
        _revalidate_source_identity(plan)
        _revalidate_dest_dir_and_absent(dest_disk, expected_dir_id)
        if _is_cancelled():
            raise BackendError(
                "IMPORT_CANCELLED",
                f"Import of '{vm_name}' was cancelled before launch.",
                details={"partialArtifacts": [], "name": vm_name},
            )

        # Stage 1: Extract OVA or decompress .vmdk.gz into exclusively job-owned 0700 staging dir
        vmdk_to_convert = source_canon
        if source_kind in ("ova", "vmdk.gz"):
            staging_rec = _create_owned_staging_dir("kvm-widget-import-", parent_dir=staging_parent)
            emit({"event": "stage", "stage": "extracting", "message": f"Extracting {source_kind} into isolated staging directory…"})
            _verify_staging_dir_unchanged(staging_rec, context_label="before extraction")
            if source_kind == "ova":
                vmdk_to_convert = _extract_ova_vmdk_safely(
                    source_canon,
                    str(source_info["vmdkMember"]),
                    staging_rec,
                    source_info=source_info,
                    max_ova_members=max_ova_members,
                    max_uncompressed_bytes=max_uncompressed_bytes,
                    is_cancelled=_is_cancelled,
                    emit=emit,
                )
            else:
                vmdk_to_convert = _decompress_vmdk_gz_safely(
                    source_canon,
                    staging_rec,
                    source_info=source_info,
                    max_uncompressed_bytes=max_uncompressed_bytes,
                    is_cancelled=_is_cancelled,
                    emit=emit,
                )

            emit({"event": "stage", "stage": "inspecting_vmdk", "message": "Validating extracted VMDK header…"})
            _verify_staging_dir_unchanged(staging_rec, context_label="before extracted VMDK inspection")
            vmdk_meta = inspect_vmdk_file(vmdk_to_convert, max_virtual_bytes=max_virtual_bytes)
        else:
            vmdk_meta = inspect_vmdk_file(vmdk_to_convert, max_virtual_bytes=max_virtual_bytes)

        expected_virtual_bytes = int(vmdk_meta["virtualSizeBytes"])

        # Re-check destination free space against actual VMDK virtual capacity before converting
        vfs_dest = os.statvfs(expected_dir_id[0])
        dest_avail = int(vfs_dest.f_bavail) * int(vfs_dest.f_frsize)
        needed_dest = expected_virtual_bytes + _MIN_SPACE_HEADROOM_BYTES
        if needed_dest > dest_avail:
            raise BackendError(
                "INSUFFICIENT_SPACE",
                f"Insufficient free space in '{expected_dir_id[0]}': VMDK virtual capacity requires {_format_bytes_human(needed_dest)}, available {_format_bytes_human(dest_avail)}.",
            )

        # Stage 2: Convert VMDK -> exclusively owned staging qcow2 on destination filesystem
        # so qemu-img NEVER writes directly to dest_disk and cannot overwrite a concurrent file!
        qemu_img_bin = shutil.which("qemu-img")
        if qemu_img_bin is None:
            raise BackendError("TOOL_MISSING", "qemu-img is not installed on this host.")

        _revalidate_dest_dir_and_absent(dest_disk, expected_dir_id)
        dest_staging_rec = _create_owned_staging_dir(".kvm-widget-stage-", parent_dir=expected_dir_id[0])
        staged_dir_id = (dest_staging_rec["path"], dest_staging_rec["dev"], dest_staging_rec["ino"])
        staged_qcow2 = os.path.join(staged_dir_id[0], "converted.qcow2")

        conv_argv = [qemu_img_bin, "convert", "-p", "-f", "vmdk", "-O", "qcow2", vmdk_to_convert, staged_qcow2]
        emit({"event": "stage", "stage": "converting", "message": f"Converting VMDK to '{os.path.basename(dest_disk)}'…"})
        emit({"event": "log", "line": "$ " + shlex.join(conv_argv)})

        if source_kind == "vmdk":
            _revalidate_source_identity(plan)
        if staging_rec is not None:
            _verify_staging_dir_unchanged(staging_rec, context_label="before conversion launch")
        _revalidate_dest_dir_and_absent(dest_disk, expected_dir_id)
        _verify_staging_dir_unchanged(dest_staging_rec, context_label="before conversion launch")
        try:
            os.stat("converted.qcow2", dir_fd=int(dest_staging_rec["dirFd"]), follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise BackendError(
                "IMPORT_STAGING_CHANGED",
                f"Unexpected pre-existing file 'converted.qcow2' in staging directory '{dest_staging_rec['path']}'.",
            )
        if _is_cancelled():
            raise BackendError(
                "IMPORT_CANCELLED",
                f"Import of '{vm_name}' was cancelled before conversion.",
                details=_attach_cleanup_to_details({"partialArtifacts": [], "name": vm_name}),
            )

        # Pre-create converted.qcow2 exclusively inside our verified dir_fd so we bind its exact
        # inode before launching qemu-img convert (which writes into the same inode in place).
        try:
            pre_conv_fd = _open_exclusive_staging_file("converted.qcow2", dir_fd=int(dest_staging_rec["dirFd"]))
            try:
                _record_tracked_staging_file(
                    dest_staging_rec, "converted.qcow2", os.fstat(pre_conv_fd), lock_size_mtime=False
                )
            finally:
                os.close(pre_conv_fd)
        except OSError as exc:
            raise BackendError(
                "IMPORT_STAGING_CHANGED",
                f"Unable to exclusively pre-create staging file 'converted.qcow2' in '{dest_staging_rec['path']}': {exc}",
            ) from exc

        try:
            rc_conv, cancelled_conv, term_ok_conv, conv_pgid = _run_streaming_pgid_subprocess(
                conv_argv,
                emit=emit,
                cancel_event=cancel_event,
                cancel_check=deadline,
                proc_holder=proc_holder,
                pgid_holder=pgid_holder,
                signal_term_at=signal_term_at,
                cancel_grace_seconds=cancel_grace_seconds,
                kill_wait_seconds=kill_wait_seconds,
            )
        except Exception as exc:
            if _is_cancelled():
                term_ok = _ensure_pgid_terminated(
                    proc_holder[0],
                    pgid_holder[0],
                    termination_started_at=signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
                artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=convert_only)
                code = "IMPORT_CANCELLED" if term_ok else "IMPORT_TERMINATION_UNCONFIRMED"
                raise BackendError(
                    code,
                    f"Conversion for '{vm_name}' was cancelled.",
                    details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok}),
                ) from exc
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=convert_only)
            raise BackendError(
                "IMPORT_CONVERSION_FAILED",
                f"Failed to execute qemu-img convert for '{vm_name}': {exc}",
                details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name}),
            ) from exc
        if cancelled_conv:
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=convert_only)
            code = "IMPORT_CANCELLED" if term_ok_conv else "IMPORT_TERMINATION_UNCONFIRMED"
            msg = (
                f"Conversion for '{vm_name}' was cancelled. Job staging cleaned up; any destination artifacts preserved for manual review."
                if term_ok_conv
                else f"Conversion cancellation timed out with surviving processes for '{vm_name}'. Destination files may still change; inspect manually."
            )
            raise BackendError(
                code,
                msg,
                details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok_conv}),
            )
        if rc_conv != 0:
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=convert_only)
            raise BackendError(
                "IMPORT_CONVERSION_FAILED",
                f"qemu-img convert exited with status {rc_conv}.",
                details=_attach_cleanup_to_details({"exitCode": rc_conv, "partialArtifacts": artifacts, "name": vm_name}),
            )

        # Lock in final (sizeBytes, mtimeNs) for converted.qcow2 right after qemu-img convert exits,
        # confirming it is still the exact inode we pre-created before verification begins.
        try:
            _verify_staging_dir_unchanged(dest_staging_rec, context_label="after conversion")
            st_conv = os.stat("converted.qcow2", dir_fd=int(dest_staging_rec["dirFd"]), follow_symlinks=False)
            pre_meta = dest_staging_rec["trackedFiles"]["converted.qcow2"]
            if (
                not stat.S_ISREG(st_conv.st_mode)
                or int(st_conv.st_uid) != int(pre_meta["uid"])
                or (int(st_conv.st_dev), int(st_conv.st_ino)) != (int(pre_meta["dev"]), int(pre_meta["ino"]))
            ):
                raise BackendError(
                    "IMPORT_VERIFICATION_FAILED",
                    "Staged converted.qcow2 was replaced during conversion; preserved for manual review.",
                )
            _record_tracked_staging_file(dest_staging_rec, "converted.qcow2", st_conv, lock_size_mtime=True)
        except BackendError:
            raise
        except OSError as exc:
            raise BackendError(
                "IMPORT_VERIFICATION_FAILED",
                f"Unable to verify staged converted.qcow2 identity after conversion: {exc}",
            ) from exc

        # Stage 3: Verify staged qcow2 integrity & peer exclusivity, then atomically publish with NO-REPLACE!
        emit({"event": "stage", "stage": "verifying_disk", "message": "Verifying converted qcow2 integrity…"})
        conn_chk: Any = None
        libvirt_mod: Any = None
        require_peer_check = (not convert_only) or (plan.get("poolUuid") is not None)
        try:
            if require_peer_check:
                if not uri:
                    raise BackendError("IMPORT_VERIFICATION_FAILED", "Libvirt URI unavailable for pool-backed peer verification.")
                libvirt_mod = _import_libvirt()
                conn_chk, _st_c, err_c = open_connection(uri, require_write=False)
                if conn_chk is None:
                    raise BackendError(
                        "IMPORT_VERIFICATION_FAILED",
                        f"Unable to connect to libvirt to verify peer storage exclusivity: {err_c}",
                    )
            disk_verified = verify_converted_qcow2(
                staged_qcow2,
                expected_dir_identity=staged_dir_id,
                expected_virtual_size=expected_virtual_bytes,
                conn=conn_chk,
                libvirt_mod=libvirt_mod,
                peer_check_paths=(dest_disk,),
                deadline=deadline,
            )

            if not convert_only:
                _validate_os_variant(plan["osVariant"])

            # Check cancellation before publishing to final destination
            if _is_cancelled():
                term_ok = _ensure_pgid_terminated(
                    None,
                    conv_pgid,
                    termination_started_at=signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
                artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=convert_only)
                code = "IMPORT_CANCELLED" if term_ok else "IMPORT_TERMINATION_UNCONFIRMED"
                raise BackendError(
                    code,
                    f"Import of '{vm_name}' was cancelled before publishing destination image.",
                    details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok}),
                )

            # Verify destination & staging directory identities immediately before atomic no-replace publish
            _revalidate_dest_dir_and_absent(dest_disk, expected_dir_id)
            _verify_staging_dir_unchanged(dest_staging_rec, context_label="before atomic publish")
            if _is_cancelled():
                raise BackendError("IMPORT_CANCELLED", "Import cancelled before publishing the disk.")
            _publish_file_no_replace(staged_qcow2, dest_disk)

            # Post-publish identity verification on dest_disk (canonical, non-symlink, dev, ino, size, mtime_ns)
            canon_pub = _verify_published_disk_identity(
                dest_disk,
                expected_dir_identity=expected_dir_id,
                expected_disk=disk_verified,
                error_code="IMPORT_VERIFICATION_FAILED",
                context_label="after publish",
            )
            disk_verified = dict(disk_verified, diskPath=canon_pub)

            if conn_chk is not None and plan.get("poolUuid"):
                try:
                    p_obj = _lookup_pool_by_uuid(conn_chk, str(plan["poolUuid"]), libvirt_mod)
                    if bool(p_obj.isActive()):
                        p_obj.refresh(0)
                        emit({"event": "log", "line": f"Refreshed storage pool '{p_obj.name()}'."})
                except Exception as exc:
                    emit({"event": "log", "line": f"Note: pool refresh skipped ({exc})."})

            # Revalidate published destination identity AFTER storage pool refresh
            canon_after_refresh = _verify_published_disk_identity(
                dest_disk,
                expected_dir_identity=expected_dir_id,
                expected_disk=disk_verified,
                error_code="IMPORT_VERIFICATION_FAILED",
                context_label="after storage pool refresh",
            )
            disk_verified = dict(disk_verified, diskPath=canon_after_refresh)
        except BackendError as exc:
            if _is_cancelled() and exc.code not in ("IMPORT_CANCELLED", "IMPORT_TERMINATION_UNCONFIRMED"):
                term_ok = _ensure_pgid_terminated(
                    None,
                    conv_pgid,
                    termination_started_at=signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
                artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=convert_only)
                code = "IMPORT_CANCELLED" if term_ok else "IMPORT_TERMINATION_UNCONFIRMED"
                raise BackendError(
                    code,
                    f"Cancellation received while verifying converted disk for '{vm_name}'. Artifacts preserved for manual review.",
                    details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok}),
                ) from exc
            if exc.code in ("IMPORT_CANCELLED", "IMPORT_TERMINATION_UNCONFIRMED") and cleaned_up:
                raise
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=convert_only)
            raise BackendError(
                exc.code,
                exc.message,
                details=_attach_cleanup_to_details({**(exc.details or {}), "partialArtifacts": artifacts, "name": vm_name}),
            ) from exc
        except Exception as exc:
            if _is_cancelled():
                term_ok = _ensure_pgid_terminated(
                    None,
                    conv_pgid,
                    termination_started_at=signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
                artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=convert_only)
                code = "IMPORT_CANCELLED" if term_ok else "IMPORT_TERMINATION_UNCONFIRMED"
                raise BackendError(
                    code,
                    f"Cancellation received while verifying converted disk for '{vm_name}'. Artifacts preserved for manual review.",
                    details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok}),
                ) from exc
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=convert_only)
            raise BackendError(
                "IMPORT_VERIFICATION_FAILED",
                f"Unexpected error verifying converted disk for '{vm_name}': {exc}",
                details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name}),
            ) from exc
        finally:
            if conn_chk is not None:
                try:
                    conn_chk.close()
                except Exception:
                    pass

        if _is_cancelled():
            term_ok = _ensure_pgid_terminated(
                None,
                conv_pgid,
                termination_started_at=signal_term_at[0],
                grace_seconds=cancel_grace_seconds,
                kill_wait_seconds=kill_wait_seconds,
            )
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=convert_only)
            code = "IMPORT_CANCELLED" if term_ok else "IMPORT_TERMINATION_UNCONFIRMED"
            raise BackendError(
                code,
                f"Import of '{vm_name}' was cancelled after disk conversion. Converted disk preserved for manual review.",
                details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok}),
            )

        if convert_only:
            c_warns, residuals = _finalize_cleanup()
            canon_final = _verify_published_disk_identity(
                dest_disk,
                expected_dir_identity=expected_dir_id,
                expected_disk=disk_verified,
                error_code="IMPORT_VERIFICATION_FAILED",
                context_label="before returning convert-only success",
            )
            res_dict: dict[str, Any] = {
                "convertOnly": True,
                "name": vm_name,
                "diskPath": canon_final,
                "format": "qcow2",
                "virtualSizeBytes": disk_verified["virtualSizeBytes"],
                "poolName": plan["poolName"],
            }
            if c_warns:
                res_dict["cleanupWarnings"] = c_warns
                res_dict["residualStagingDirs"] = residuals
            if _is_cancelled():
                raise BackendError("IMPORT_CANCELLED", "Import cancelled during final disk verification.")
            return res_dict

        # Stage 4: Create local KVM VM via virt-install --import (reusing Phase 5.2 safeguards!)
        assert uri is not None
        vi_argv = list(plan["argvPreview"])
        emit({"event": "stage", "stage": "creating", "message": f"Importing VM '{vm_name}' via virt-install --import…"})
        emit({"event": "log", "line": "$ " + shlex.join(vi_argv)})

        # Pre-launch revalidation AFTER event emission (network FIRST, then shared published-disk check) + final cancel check
        try:
            _revalidate_import_network(uri, plan)
            _verify_published_disk_identity(
                dest_disk,
                expected_dir_identity=expected_dir_id,
                expected_disk=disk_verified,
                error_code="PLAN_CHANGED",
                context_label="before VM import",
            )
        except BackendError as exc:
            if _is_cancelled():
                artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
                raise BackendError(
                    "IMPORT_CANCELLED",
                    f"Import of '{vm_name}' was cancelled before VM creation. Converted disk preserved for manual review.",
                    details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name}),
                ) from exc
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
            raise BackendError(
                exc.code,
                exc.message,
                details=_attach_cleanup_to_details({**(exc.details or {}), "partialArtifacts": artifacts, "name": vm_name}),
            ) from exc
        except Exception as exc:
            if _is_cancelled():
                artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
                raise BackendError(
                    "IMPORT_CANCELLED",
                    f"Import of '{vm_name}' was cancelled before VM creation. Converted disk preserved for manual review.",
                    details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name}),
                ) from exc
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
            raise BackendError(
                "IMPORT_VERIFICATION_FAILED",
                f"Unexpected error validating disk before VM import for '{vm_name}': {exc}",
                details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name}),
            ) from exc

        if _is_cancelled():
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
            raise BackendError(
                "IMPORT_CANCELLED",
                f"Import of '{vm_name}' was cancelled before VM creation. Converted disk preserved for manual review.",
                details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name}),
            )

        try:
            rc_vi, cancelled_vi, term_ok_vi, vi_pgid = _run_streaming_pgid_subprocess(
                vi_argv,
                emit=emit,
                cancel_event=cancel_event,
                cancel_check=deadline,
                proc_holder=proc_holder,
                pgid_holder=pgid_holder,
                signal_term_at=signal_term_at,
                cancel_grace_seconds=cancel_grace_seconds,
                kill_wait_seconds=kill_wait_seconds,
            )
        except Exception as exc:
            if _is_cancelled():
                term_ok = _ensure_pgid_terminated(
                    proc_holder[0],
                    pgid_holder[0],
                    termination_started_at=signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
                artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
                code = "IMPORT_CANCELLED" if term_ok else "IMPORT_TERMINATION_UNCONFIRMED"
                raise BackendError(
                    code,
                    f"VM import for '{vm_name}' was cancelled. Partial artifacts preserved for manual review.",
                    details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok}),
                ) from exc
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
            raise BackendError(
                "IMPORT_VM_CREATE_FAILED",
                f"Failed to execute virt-install --import for '{vm_name}': {exc}",
                details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name}),
            ) from exc
        if cancelled_vi:
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
            code = "IMPORT_CANCELLED" if term_ok_vi else "IMPORT_TERMINATION_UNCONFIRMED"
            raise BackendError(
                code,
                f"VM import for '{vm_name}' was cancelled. Partial artifacts preserved for manual review.",
                details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok_vi}),
            )
        if rc_vi != 0:
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
            raise BackendError(
                "IMPORT_VM_CREATE_FAILED",
                f"virt-install --import exited with status {rc_vi}.",
                details=_attach_cleanup_to_details({"exitCode": rc_vi, "partialArtifacts": artifacts, "name": vm_name}),
            )

        # Stage 5: Verify created domain reusing Phase 5.2's strict verify_created_domain()!
        emit({"event": "stage", "stage": "verifying", "message": f"Verifying imported VM '{vm_name}'…"})
        verify_plan = dict(plan, expectedDiskBytes=expected_virtual_bytes)
        conn_post: Any = None
        try:
            libvirt_post = _import_libvirt()
            conn_post, _st_p, err_p = open_connection(uri, require_write=False)
            if conn_post is None:
                raise BackendError("IMPORT_VERIFICATION_FAILED", f"Unable to reconnect to libvirt to verify VM '{vm_name}': {err_p}")
            verified_dom = verify_created_domain(
                conn_post,
                libvirt_post,
                plan=verify_plan,
                expected_dir_identity=expected_dir_id,
            )
        except BackendError as exc:
            if _is_cancelled():
                term_ok = _ensure_pgid_terminated(
                    None,
                    vi_pgid,
                    termination_started_at=signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
                artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
                code = "IMPORT_CANCELLED" if term_ok else "IMPORT_TERMINATION_UNCONFIRMED"
                raise BackendError(
                    code,
                    f"Cancellation received while verifying imported VM '{vm_name}'. Artifacts preserved for manual review.",
                    details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok}),
                ) from exc
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
            raise BackendError(
                exc.code,
                exc.message,
                details=_attach_cleanup_to_details({**(exc.details or {}), "partialArtifacts": artifacts, "name": vm_name}),
            ) from exc
        except Exception as exc:
            if _is_cancelled():
                term_ok = _ensure_pgid_terminated(
                    None,
                    vi_pgid,
                    termination_started_at=signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
                artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
                code = "IMPORT_CANCELLED" if term_ok else "IMPORT_TERMINATION_UNCONFIRMED"
                raise BackendError(
                    code,
                    f"Cancellation received while verifying imported VM '{vm_name}'. Artifacts preserved for manual review.",
                    details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok}),
                ) from exc
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
            raise BackendError(
                "IMPORT_VERIFICATION_FAILED",
                f"Unexpected error verifying imported VM '{vm_name}': {exc}",
                details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name}),
            ) from exc
        finally:
            if conn_post is not None:
                try:
                    conn_post.close()
                except Exception:
                    pass

        if _is_cancelled():
            term_ok = _ensure_pgid_terminated(
                None,
                vi_pgid,
                termination_started_at=signal_term_at[0],
                grace_seconds=cancel_grace_seconds,
                kill_wait_seconds=kill_wait_seconds,
            )
            artifacts = _report_import_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk, convert_only=False)
            code = "IMPORT_CANCELLED" if term_ok else "IMPORT_TERMINATION_UNCONFIRMED"
            raise BackendError(
                code,
                f"Cancellation received while verifying imported VM '{vm_name}'. Artifacts preserved for manual review.",
                details=_attach_cleanup_to_details({"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok}),
            )

        c_warns, residuals = _finalize_cleanup()
        res_full: dict[str, Any] = {
            "convertOnly": False,
            "uuid": verified_dom["uuid"],
            "name": verified_dom["name"],
            "diskPath": verified_dom["diskPath"],
            "format": "qcow2",
            "virtualSizeBytes": expected_virtual_bytes,
            "poolName": plan["poolName"],
        }
        if c_warns:
            res_full["cleanupWarnings"] = c_warns
            res_full["residualStagingDirs"] = residuals
        return res_full
    except BackendError as exc:
        # Centralized cleanup finalizer: ensure EVERY failure path (early or late) cleans up job-owned
        # staging dirs and attaches any cleanupWarnings / residualStagingDirs / partialArtifacts while
        # preserving the original error code and message.
        enriched = _attach_cleanup_to_details(exc.details)
        if ctx_dest_disk and os.path.lexists(ctx_dest_disk):
            dest_artifacts = _report_import_partial_artifacts(
                uri,
                vm_name=ctx_vm_name,
                dest_disk_path=ctx_dest_disk,
                convert_only=ctx_convert_only,
            )
            if dest_artifacts:
                partials = list(enriched.get("partialArtifacts") or [])
                for art in dest_artifacts:
                    if art not in partials:
                        partials.append(art)
                enriched["partialArtifacts"] = partials
        deadline.raise_if_expired(exc, recovery=enriched)
        if enriched != (exc.details or {}):
            raise BackendError(exc.code, exc.message, details=enriched) from exc
        raise
    except Exception as exc:
        artifacts = (
            _report_import_partial_artifacts(
                uri,
                vm_name=ctx_vm_name,
                dest_disk_path=ctx_dest_disk,
                convert_only=ctx_convert_only,
            )
            if ctx_dest_disk
            else []
        )
        base_details: dict[str, Any] = {"partialArtifacts": artifacts}
        if ctx_vm_name:
            base_details["name"] = ctx_vm_name
        raise BackendError(
            "IMPORT_FAILED",
            f"Unexpected import error: {exc}",
            details=_attach_cleanup_to_details(base_details),
        ) from exc
    finally:
        # Defensive safety net (also catches BaseException such as KeyboardInterrupt).
        if not cleaned_up:
            _finalize_cleanup()
        _close_staging_fd(staging_rec)
        _close_staging_fd(dest_staging_rec)
        if prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)
        if prev_sigint is not None:
            signal.signal(signal.SIGINT, prev_sigint)


def main_stream_import(
    request: dict[str, Any],
    *,
    default_uri: str,
    allow_test_uri: bool,
) -> int:
    """Streaming stdin/stdout NDJSON entrypoint for asynchronous OVA/VMDK import."""
    from backend.validation import validate_uri

    def _emit(obj: dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
        sys.stdout.flush()

    req_id = request.get("id")
    params = request.get("params") if isinstance(request.get("params"), dict) else {}
    try:
        requested_uri = params["uri"] if "uri" in params else default_uri
        uri = validate_uri(requested_uri, allow_test=allow_test_uri)
        spec = params.get("spec") if isinstance(params.get("spec"), dict) else params
        result = run_import_job(
            uri,
            spec,
            expected_plan_fingerprint=params.get("planFingerprint"),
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
                "error": {"code": "INTERNAL_ERROR", "message": f"Unexpected import error: {exc}", "details": {}},
            }
        )
        return 0
