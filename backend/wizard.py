"""Phase 5 New VM Wizard capabilities, preflight validation, and streaming ``virt-install`` runner.

Invariants enforced:
- Strict validation of VM name (``validate_resource_name``), OS variant, host CPU/RAM limits
  (fail-closed when host info unavailable), UEFI/TPM host capabilities, active directory pool
  capacity & destination collision checks, ISO regular-file & QEMU read-accessibility checks
  (reusing Phase 4.1 POSIX.1e ACL precedence without modifying host permissions), and dynamic
  network/bridge validation preserving verbatim names.
- OS-appropriate defaults: recommends ``virtio`` disk & NIC for Linux/BSD guests and warns/defaults
  to ``sata`` + ``e1000e`` (plus UEFI/TPM for Windows 11) for Windows installation media.
- Fingerprint-bound confirmation (``planFingerprint`` covering VM spec, destination directory
  ``(realpath, st_dev, st_ino)``, and ISO file identity) revalidated immediately before spawning
  ``virt-install`` via argv array (``shell=False``, ``--opt=value``, zero ``sudo``).
- Reuses Phase 3.5.3 / 4.0 process-group cancellation (``start_new_session=True``, non-blocking
  ``selectors``, zombie-aware ``_pgid_alive``, ``CREATE_TERMINATION_UNCONFIRMED`` on expired
  kill deadlines) and preserve-and-report ``partialArtifacts`` recovery (never auto-deleting
  uncertain files or domains).
"""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import queue
import re
import selectors
import shlex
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
from backend.networks import list_host_networks
from backend.storage import (
    _evaluate_identity_access,
    _lookup_pool_by_uuid,
    _parse_pool_xml_meta,
    detect_qemu_identity,
    diagnose_storage_path,
    list_storage_pools,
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
    extract_hardware_config,
    extract_interfaces_config,
    read_inactive_domain_xml,
)

_PLAN_FP_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_OS_VARIANT_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9._+-]{0,79}\Z")
_ALLOWED_FIRMWARE = frozenset({"bios", "uefi"})
_ALLOWED_DISK_BUSES = frozenset({"virtio", "sata", "scsi"})
_ALLOWED_NIC_MODELS = frozenset({"virtio", "e1000e", "rtl8139"})
_ALLOWED_NET_TYPES = frozenset({"network", "bridge"})
_MIN_SPACE_HEADROOM_BYTES = 64 * 1024 * 1024  # 64 MiB safety headroom
# Characters that virt-install's compound option parser (--disk, --network, --cdrom)
# splits on, strips, or fails to quote losslessly.
_UNSAFE_VIRT_INSTALL_CHARS = (",", "'", '"', "\\")


def _find_unsafe_virt_install_chars(value: str) -> list[str]:
    """Return any characters in ``value`` that virt-install compound option parsing cannot preserve losslessly."""
    return [ch for ch in _UNSAFE_VIRT_INSTALL_CHARS if ch in value]

_OVMF_CANDIDATE_PATHS = (
    "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
    "/usr/share/edk2/x64/OVMF_CODE.fd",
    "/usr/share/OVMF/OVMF_CODE_4M.fd",
    "/usr/share/OVMF/OVMF_CODE.fd",
    "/usr/share/edk2-ovmf/x64/OVMF_CODE.fd",
    "/usr/share/qemu/firmware/60-edk2-ovmf-x86_64-4m.json",
    "/usr/share/qemu/firmware/50-edk2-ovmf-x86_64-secure-4m.json",
)

_OS_VARIANTS_CACHE: list[dict[str, Any]] | None = None


def detect_uefi_firmware() -> tuple[bool, str | None]:
    """Detect whether host OVMF UEFI firmware images/descriptors are installed."""
    for candidate in _OVMF_CANDIDATE_PATHS:
        if os.path.isfile(candidate):
            return True, candidate
    fw_dir = "/usr/share/qemu/firmware"
    if os.path.isdir(fw_dir):
        try:
            for entry in sorted(os.listdir(fw_dir)):
                low = entry.lower()
                if "ovmf" in low and "x86_64" in low and low.endswith(".json"):
                    full = os.path.join(fw_dir, entry)
                    if os.path.isfile(full):
                        return True, full
        except OSError:
            pass
    return False, None


def detect_swtpm() -> bool:
    """Return True when swtpm emulator binary is installed on the host."""
    return shutil.which("swtpm") is not None


def _is_windows_os(short_id: str, family: str | None = None) -> bool:
    fam = (family or "").strip().lower()
    sid = (short_id or "").strip().lower()
    return fam in ("winnt", "win9x", "windows") or sid.startswith("win")


def _is_win11_or_newer(short_id: str, family: str | None = None) -> bool:
    sid = (short_id or "").strip().lower()
    return _is_windows_os(sid, family) and ("win11" in sid or "win2k22" in sid or "win2k25" in sid)


def recommended_defaults_for_os(
    os_variant: str,
    *,
    family: str | None = None,
    uefi_available: bool = True,
    swtpm_available: bool = True,
) -> dict[str, Any]:
    """Return OS-appropriate device & firmware defaults and driver guidance."""
    sid = (os_variant or "generic").strip().lower()
    is_win = _is_windows_os(sid, family)
    is_win11 = _is_win11_or_newer(sid, family)

    if is_win:
        warnings = [
            "Windows installation media does not include VirtIO storage/network drivers by default. "
            "SATA disk + e1000e NIC are selected for reliable installation; switch to VirtIO only if attaching a VirtIO driver ISO."
        ]
        if is_win11 and (not uefi_available or not swtpm_available):
            warnings.append(
                "Windows 11 typically requires UEFI firmware and TPM 2.0 (edk2-ovmf + swtpm)."
            )
        return {
            "isWindows": True,
            "diskBus": "sata",
            "nicModel": "e1000e",
            "firmware": "uefi" if uefi_available else "bios",
            "tpm": bool(is_win11 and swtpm_available),
            "vcpus": 4 if is_win11 else 2,
            "memoryMiB": 4096 if is_win11 else 2048,
            "diskSizeGiB": 64 if is_win11 else 40,
            "warnings": warnings,
        }

    is_generic = sid in ("", "generic", "detect")
    return {
        "isWindows": False,
        "diskBus": "virtio",
        "nicModel": "virtio",
        "firmware": "uefi" if (uefi_available and not is_generic) else "bios",
        "tpm": False,
        "vcpus": 2,
        "memoryMiB": 2048,
        "diskSizeGiB": 20,
        "warnings": [],
    }


def _os_variant_catalog(*, use_cache: bool) -> list[dict[str, Any]]:
    """Read all installed short IDs before any search filtering or pagination."""
    global _OS_VARIANTS_CACHE
    all_rows: list[dict[str, Any]] | None = _OS_VARIANTS_CACHE if use_cache else None

    if all_rows is None:
        parsed_rows: list[dict[str, Any]] = []
        binary = shutil.which("osinfo-query")
        if binary is not None:
            try:
                proc = subprocess.run(
                    [binary, "os", "--fields=short-id,name,family"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    shell=False,
                )
                if proc.returncode == 0:
                    for raw_line in proc.stdout.splitlines():
                        if "|" not in raw_line:
                            continue
                        parts = [p.strip() for p in raw_line.split("|")]
                        if len(parts) < 2:
                            continue
                        sid = parts[0]
                        if not sid or sid.lower() == "short id" or set(sid) <= {"-", "+"}:
                            continue
                        if _OS_VARIANT_RE.fullmatch(sid) is None:
                            continue
                        name = parts[1] or sid
                        fam = parts[2] if len(parts) >= 3 else ""
                        parsed_rows.append(
                            {
                                "shortId": sid,
                                "name": name,
                                "family": fam,
                                "isWindows": _is_windows_os(sid, fam),
                            }
                        )
            except (OSError, subprocess.TimeoutExpired):
                parsed_rows = []

        if not any(r["shortId"] == "generic" for r in parsed_rows):
            parsed_rows.append(
                {
                    "shortId": "generic",
                    "name": "Generic Linux / Other OS",
                    "family": "other",
                    "isWindows": False,
                }
            )
        parsed_rows.sort(key=lambda r: (0 if r["shortId"] == "generic" else 1, r["shortId"].lower()))
        all_rows = parsed_rows
        if use_cache:
            _OS_VARIANTS_CACHE = all_rows
    return all_rows


def list_os_variants(*, query: str = "", limit: int = 80, use_cache: bool = True) -> list[dict[str, Any]]:
    """Filter the OS catalog for display in the wizard."""
    all_rows = _os_variant_catalog(use_cache=use_cache)
    q = (query or "").strip().lower()
    if q:
        filtered = [
            r for r in all_rows
            if q in r["shortId"].lower() or q in r["name"].lower() or q in r["family"].lower()
        ]
        if not filtered and len(all_rows) == 1 and all_rows[0]["shortId"] == "generic":
            raise BackendError("OSINFO_UNAVAILABLE", "The installed OS catalog could not be read.")
    else:
        # Prioritize common desktop/server OSes at the top of the default unfiltered list
        priority_prefixes = (
            "archlinux",
            "ubuntu24",
            "ubuntu22",
            "debian12",
            "fedora41",
            "fedora40",
            "win11",
            "win10",
            "alpinelinux",
            "nixos",
            "generic",
        )

        def _prio(item: dict[str, Any]) -> tuple[int, str]:
            s = item["shortId"].lower()
            for idx, pref in enumerate(priority_prefixes):
                if s.startswith(pref):
                    return idx, s
            return len(priority_prefixes), s

        filtered = sorted(all_rows, key=_prio)

    cap = max(1, min(int(limit), 500))
    return filtered[:cap]


def diagnose_iso_path(
    iso_path: Any,
    *,
    qemu_identity: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read-only inspection verifying an ISO file exists, is a regular file, and is readable by QEMU."""
    clean_path = validate_path(iso_path, must_be_absolute=True)
    qemu_id = qemu_identity if qemu_identity is not None else detect_qemu_identity()
    qemu_user = str(qemu_id.get("user") or "qemu")
    qemu_group = str(qemu_id.get("group") or "kvm")
    identity_confirmed = bool(qemu_id.get("confirmed", False))

    canonical = os.path.realpath(clean_path)
    exists = os.path.exists(canonical)
    is_reg = os.path.isfile(canonical) if exists else False
    size_bytes = 0
    dev = 0
    ino = 0
    mtime_ns = 0

    issues: list[str] = []
    recommendations: list[str] = []
    traversal_blocked: list[str] = []
    accessible_by_qemu = True
    access_uncertain = False

    if not exists:
        accessible_by_qemu = False
        issues.append(f"ISO image does not exist: '{canonical}'.")
    elif not is_reg:
        accessible_by_qemu = False
        issues.append(f"ISO path is not a regular file: '{canonical}'.")

    # Walk ancestor directories from / down to parent directory checking +x traversal for QEMU
    parts = Path(canonical).parts
    cur = Path(parts[0]) if parts else Path("/")
    ancestors: list[Path] = []
    for part in parts[1:-1]:
        cur = cur / part
        ancestors.append(cur)

    for anc in ancestors:
        anc_str = str(anc)
        try:
            ast = os.stat(anc_str)
        except OSError as exc:
            accessible_by_qemu = False
            access_uncertain = True
            traversal_blocked.append(anc_str)
            issues.append(f"Cannot inspect ancestor directory '{anc_str}': {exc}")
            continue
        granted, certain = _evaluate_identity_access(anc_str, ast, qemu_id, 1)
        if not certain:
            accessible_by_qemu = False
            access_uncertain = True
            traversal_blocked.append(anc_str)
            issues.append(f"Cannot confirm traversal (+x) on '{anc_str}' for QEMU user '{qemu_user}'.")
        elif not granted:
            accessible_by_qemu = False
            traversal_blocked.append(anc_str)
            mode_oct = oct(stat.S_IMODE(ast.st_mode))[2:]
            issues.append(f"Parent directory '{anc_str}' (mode {mode_oct}) blocks traversal (+x) for QEMU user '{qemu_user}'.")

    if is_reg:
        try:
            fst = os.stat(canonical)
            size_bytes = int(fst.st_size)
            dev = int(fst.st_dev)
            ino = int(fst.st_ino)
            mtime_ns = int(fst.st_mtime_ns)
            if size_bytes <= 0:
                accessible_by_qemu = False
                issues.append(f"ISO image '{canonical}' is empty (0 bytes).")
            granted, certain = _evaluate_identity_access(canonical, fst, qemu_id, 4)
            if not certain:
                accessible_by_qemu = False
                access_uncertain = True
                issues.append(f"Cannot confirm read (+r) access on '{canonical}' for QEMU user '{qemu_user}'.")
            elif not granted:
                accessible_by_qemu = False
                mode_oct = oct(stat.S_IMODE(fst.st_mode))[2:]
                issues.append(
                    f"ISO file '{canonical}' (mode {mode_oct}) is not readable (+r) by QEMU user '{qemu_user}' (group '{qemu_group}')."
                )
        except OSError as exc:
            accessible_by_qemu = False
            access_uncertain = True
            issues.append(f"Cannot inspect ISO file '{canonical}': {exc}")

    if not accessible_by_qemu:
        if canonical == "/home" or canonical.startswith("/home/"):
            recommendations.append(
                "Copy installation ISOs to a dedicated shared directory (for example /var/lib/libvirt/images) rather than loosening /home permissions."
            )
        if traversal_blocked:
            acl_anc = " && ".join(shlex.join(["setfacl", "-m", f"u:{qemu_user}:x", p]) for p in traversal_blocked)
            recommendations.append(f"Or grant minimal targeted traversal ACLs manually: {acl_anc}")
        if is_reg:
            recommendations.append(
                f"Grant read access to the ISO manually: {shlex.join(['setfacl', '-m', f'u:{qemu_user}:r', canonical])}"
            )

    access_certainty = "confirmed"
    if access_uncertain or not exists or not is_reg:
        access_certainty = "uncertain"
    elif not identity_confirmed:
        access_certainty = "inferred"

    severity = "ok"
    if not exists or not is_reg or size_bytes <= 0:
        severity = "error"
    elif not accessible_by_qemu or access_uncertain:
        severity = "warning"

    return {
        "path": clean_path,
        "canonicalPath": canonical,
        "exists": exists,
        "isRegularFile": is_reg,
        "sizeBytes": size_bytes,
        "dev": dev,
        "ino": ino,
        "mtimeNs": mtime_ns,
        "accessibleByQemu": accessible_by_qemu,
        "accessCertainty": access_certainty,
        "identityConfirmed": identity_confirmed,
        "traversalBlockedAt": traversal_blocked,
        "qemuUser": qemu_user,
        "qemuGroup": qemu_group,
        "severity": severity,
        "issues": issues,
        "recommendations": recommendations,
    }


def inspect_wizard_capabilities(
    uri: str,
    *,
    settings_path: Path | None = None,
    qemu_conf_path: str | None = None,
) -> dict[str, Any]:
    """Gather host CPU/RAM capacity, UEFI/TPM support, usable pools, networks, and OS variants."""
    libvirt = _import_libvirt()
    conn, conn_state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    host_vcpus: int | None = None
    host_mem_mib: int | None = None
    existing_names: list[str] = []
    try:
        try:
            info = conn.getInfo()
            if isinstance(info, (list, tuple)) and len(info) >= 3:
                host_mem_mib = int(info[1])
                host_vcpus = int(info[2])
        except Exception:
            host_vcpus = None
            host_mem_mib = None

        try:
            existing_names = sorted(str(d.name()) for d in conn.listAllDomains(0))
        except Exception:
            existing_names = []
    finally:
        try:
            conn.close()
        except Exception:
            pass

    uefi_avail, uefi_path = detect_uefi_firmware()
    swtpm_avail = detect_swtpm()
    virt_install_avail = shutil.which("virt-install") is not None
    osinfo_avail = shutil.which("osinfo-query") is not None

    storage_data = list_storage_pools(uri, settings_path=settings_path, qemu_conf_path=qemu_conf_path)
    net_data = list_host_networks(uri)
    os_variants = list_os_variants(query="", limit=60)

    return {
        "connectionState": conn_state,
        "virtInstallAvailable": virt_install_avail,
        "osinfoAvailable": osinfo_avail,
        "uefiAvailable": uefi_avail,
        "uefiFirmwarePath": uefi_path,
        "swtpmAvailable": swtpm_avail,
        "hostMaxVcpus": host_vcpus,
        "hostTotalMemoryMiB": host_mem_mib,
        "existingDomainNames": existing_names,
        "qemuIdentity": storage_data["qemuIdentity"],
        "pools": storage_data["pools"],
        "preferredPool": storage_data["preferredPool"],
        "usableCreationPool": storage_data["usableCreationPool"],
        "networks": net_data["networks"],
        "bridges": net_data["bridges"],
        "primaryNetwork": net_data["primaryNetwork"],
        "osVariants": os_variants,
    }


def _validate_os_variant(value: Any) -> str:
    if not isinstance(value, str) or _OS_VARIANT_RE.fullmatch(value.strip()) is None:
        raise BackendError(
            "INVALID_PARAM",
            "OS variant must be a valid osinfo short-id (e.g. 'archlinux', 'ubuntu24.04', 'win11', 'generic').",
        )
    short_id = value.strip()
    if short_id != "generic":
        catalog = _os_variant_catalog(use_cache=False)
        if not any(row["shortId"] == short_id for row in catalog):
            raise BackendError(
                "INVALID_PARAM",
                f"Cannot verify OS variant '{short_id}' in the installed OS database. "
                "Choose an installed short ID or 'generic', or check osinfo-query.",
            )
    return short_id


def _validate_create_plan_fingerprint(value: Any) -> str:
    if not isinstance(value, str) or _PLAN_FP_RE.fullmatch(value) is None:
        raise BackendError(
            "INVALID_FINGERPRINT",
            "A valid VM creation planFingerprint is required.",
        )
    return value


def _compute_create_plan_fingerprint(
    *,
    name: str,
    os_variant: str,
    vcpus: int,
    memory_mib: int,
    firmware: str,
    tpm: bool,
    disk_size_gib: int,
    disk_bus: str,
    pool_uuid: str,
    dest_disk_path: str,
    dest_dir_canon: str,
    dest_dir_dev: int,
    dest_dir_ino: int,
    iso_diag: dict[str, Any],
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

    _feed("vm_create_v2")
    _feed(name)
    _feed(os_variant)
    _feed(vcpus)
    _feed(memory_mib)
    _feed(firmware)
    _feed(bool(tpm))
    _feed(disk_size_gib)
    _feed(disk_bus)
    _feed(pool_uuid.lower())
    _feed(dest_disk_path)
    _feed(dest_dir_canon)
    _feed(dest_dir_dev)
    _feed(dest_dir_ino)
    _feed(iso_diag["canonicalPath"])
    _feed(iso_diag["dev"])
    _feed(iso_diag["ino"])
    _feed(iso_diag["sizeBytes"])
    _feed(iso_diag["mtimeNs"])
    _feed(net_type)
    _feed(net_source)
    _feed((net_uuid or "").lower())
    _feed(bool(net_active))
    _feed(nic_model)
    return h.hexdigest()


def _build_virt_install_argv(
    *,
    virt_install_bin: str,
    uri: str,
    name: str,
    os_variant: str,
    vcpus: int,
    memory_mib: int,
    firmware: str,
    tpm: bool,
    disk_size_gib: int,
    disk_bus: str,
    dest_disk_path: str,
    iso_canon: str,
    net_type: str,
    net_source: str,
    nic_model: str,
) -> list[str]:
    """Build an argv array for ``virt-install`` using safe ``--opt=value`` syntax."""
    disk_arg = f"path={dest_disk_path},format=qcow2,size={disk_size_gib},bus={disk_bus}"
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
        f"--cdrom={iso_canon}",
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


def inspect_create_vm_plan(
    uri: str,
    spec: dict[str, Any],
    *,
    qemu_conf_path: str | None = None,
) -> dict[str, Any]:
    """Read-only preflight validation building a fingerprint-bound VM creation plan."""
    if not isinstance(spec, dict):
        raise BackendError("INVALID_PARAM", "VM creation spec must be an object.")

    libvirt = _import_libvirt()
    clean_name = validate_resource_name(spec.get("name"))
    clean_os = _validate_os_variant(spec.get("osVariant") or "generic")

    raw_vcpus = spec.get("vcpus")
    if isinstance(raw_vcpus, bool) or not isinstance(raw_vcpus, int) or raw_vcpus < 1:
        raise BackendError("INVALID_PARAM", "Parameter 'vcpus' must be a positive integer.")
    raw_mem = spec.get("memoryMiB")
    if isinstance(raw_mem, bool) or not isinstance(raw_mem, int) or raw_mem < 256:
        raise BackendError("INVALID_PARAM", "Parameter 'memoryMiB' must be an integer >= 256 MiB.")
    raw_disk = spec.get("diskSizeGiB")
    if isinstance(raw_disk, bool) or not isinstance(raw_disk, int) or raw_disk < 1 or raw_disk > 16384:
        raise BackendError("INVALID_PARAM", "Parameter 'diskSizeGiB' must be an integer between 1 and 16384 GiB.")

    raw_fw = str(spec.get("firmware") or "bios").strip().lower()
    if raw_fw not in _ALLOWED_FIRMWARE:
        raise BackendError("INVALID_PARAM", "Parameter 'firmware' must be 'bios' or 'uefi'.")
    raw_tpm = spec.get("tpm", False)
    if not isinstance(raw_tpm, bool):
        raise BackendError("INVALID_PARAM", "Parameter 'tpm' must be a boolean.")

    pool_uuid = validate_uuid(spec.get("poolUuid"))
    raw_iso = spec.get("isoPath")
    clean_iso = validate_path(raw_iso, must_be_absolute=True)

    net_type = str(spec.get("networkType") or "network").strip().lower()
    if net_type not in _ALLOWED_NET_TYPES:
        raise BackendError("INVALID_PARAM", "Parameter 'networkType' must be 'network' or 'bridge'.")
    net_source = spec.get("networkSource")
    if not isinstance(net_source, str) or net_source == "" or "\x00" in net_source or "\n" in net_source or "\r" in net_source:
        raise BackendError(
            "INVALID_PARAM",
            "Parameter 'networkSource' must be a non-empty network or bridge name without control characters.",
        )

    uefi_avail, _uefi_path = detect_uefi_firmware()
    swtpm_avail = detect_swtpm()
    os_defaults = recommended_defaults_for_os(
        clean_os,
        uefi_available=uefi_avail,
        swtpm_available=swtpm_avail,
    )

    disk_bus = str(spec.get("diskBus") or os_defaults["diskBus"]).strip().lower()
    if disk_bus not in _ALLOWED_DISK_BUSES:
        raise BackendError("INVALID_PARAM", "Parameter 'diskBus' must be 'virtio', 'sata', or 'scsi'.")
    nic_model = str(spec.get("nicModel") or os_defaults["nicModel"]).strip().lower()
    if nic_model not in _ALLOWED_NIC_MODELS:
        raise BackendError("INVALID_PARAM", "Parameter 'nicModel' must be 'virtio', 'e1000e', or 'rtl8139'.")

    blockers: list[str] = []
    warnings: list[str] = list(os_defaults["warnings"])

    if os_defaults["isWindows"] and (disk_bus == "virtio" or nic_model == "virtio"):
        warnings.append(
            "VirtIO selected for a Windows guest: ensure VirtIO drivers are available during installation."
        )
    if _is_win11_or_newer(clean_os):
        if raw_fw != "uefi" and not any("UEFI" in w for w in warnings):
            warnings.append(
                "Windows 11 / Server 2022+ requires UEFI firmware; BIOS is currently selected."
            )
        if not raw_tpm and not any("TPM" in w for w in warnings):
            warnings.append(
                "Windows 11 / Server 2022+ requires TPM 2.0; TPM is currently disabled."
            )

    unsafe_net_chars = _find_unsafe_virt_install_chars(net_source)
    if unsafe_net_chars:
        bad_list = " ".join(repr(c) for c in unsafe_net_chars)
        blockers.append(
            f"Network/bridge name '{net_source}' contains character(s) ({bad_list}) that virt-install --network option parsing cannot preserve losslessly."
        )

    virt_install_bin = shutil.which("virt-install")
    if virt_install_bin is None:
        blockers.append("virt-install is not installed on this host.")
    if raw_fw == "uefi" and not uefi_avail:
        blockers.append("UEFI firmware selected, but edk2-ovmf was not found on this host.")
    if raw_tpm and not swtpm_avail:
        blockers.append("TPM 2.0 enabled, but swtpm is not installed on this host.")

    qemu_id = detect_qemu_identity(qemu_conf_path=qemu_conf_path)
    iso_diag = diagnose_iso_path(clean_iso, qemu_identity=qemu_id)
    if not iso_diag["exists"] or not iso_diag["isRegularFile"] or iso_diag["sizeBytes"] <= 0:
        blockers.extend(iso_diag["issues"] or [f"ISO image is invalid: '{clean_iso}'."])
    elif not iso_diag["accessibleByQemu"] or iso_diag["accessCertainty"] == "uncertain":
        # Fail closed on unreadable or unverifiable ISO permissions regardless of confirmed vs inferred identity.
        ident_note = (
            "confirmed qemu.conf identity"
            if iso_diag.get("identityConfirmed")
            else f"inferred QEMU identity '{iso_diag.get('qemuUser')}'"
        )
        if iso_diag["issues"]:
            for iss in iso_diag["issues"]:
                blockers.append(f"{iss} ({ident_note}; certainty: {iso_diag['accessCertainty']}).")
        else:
            blockers.append(
                f"Cannot verify ISO read access on '{clean_iso}' for {ident_note}."
            )
    if iso_diag["canonicalPath"]:
        unsafe_iso_chars = _find_unsafe_virt_install_chars(iso_diag["canonicalPath"])
        if unsafe_iso_chars:
            bad_list = " ".join(repr(c) for c in unsafe_iso_chars)
            blockers.append(
                f"ISO file path '{iso_diag['canonicalPath']}' contains character(s) ({bad_list}) that virt-install option parsing cannot preserve losslessly."
            )

    conn, conn_state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")
    if conn_state != "rw":
        blockers.append("Libvirt connection is read-only; write permissions are required to create a VM.")

    host_vcpus: int | None = None
    host_mem_mib: int | None = None
    pool_name = ""
    dest_disk_path = ""
    dest_dir_canon = ""
    dest_dir_dev = -1
    dest_dir_ino = -1
    avail_bytes: int | None = None
    required_bytes = int(raw_disk) * 1024 * 1024 * 1024
    pool_diag: dict[str, Any] | None = None
    net_uuid: str | None = None
    net_active = False

    try:
        # 1. Host resource bounds (fail-closed if unavailable!)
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

        # 2. Duplicate VM name check
        try:
            all_names = {str(d.name()) for d in conn.listAllDomains(0)}
        except Exception as exc:
            all_names = set()
            blockers.append(f"Unable to verify VM name uniqueness: {exc}")
        if clean_name in all_names:
            blockers.append(f"A VM named '{clean_name}' already exists.")

        # 3. Storage pool usability, destination directory identity, collision & capacity
        try:
            pool = _lookup_pool_by_uuid(conn, pool_uuid, libvirt)
            pool_name = str(pool.name())
            pool_active = bool(pool.isActive())
            ptype, tpath = _parse_pool_xml_meta(pool.XMLDesc(0))
            if not pool_active:
                blockers.append(f"Storage pool '{pool_name}' is inactive. Start it or choose an active pool.")
            if ptype != "dir" or not tpath:
                blockers.append(
                    f"Storage pool '{pool_name}' (type '{ptype}') is not a directory pool supported by this wizard."
                )
            else:
                try:
                    dest_dir_canon, dest_dir_dev, dest_dir_ino = _dir_identity_strict(tpath)
                except OSError as exc:
                    blockers.append(f"Storage pool '{pool_name}' directory is unavailable: {exc}")
                else:
                    dest_disk_path = os.path.join(dest_dir_canon, f"{clean_name}.qcow2")
                    unsafe_disk_chars = _find_unsafe_virt_install_chars(dest_disk_path)
                    if unsafe_disk_chars:
                        bad_list = " ".join(repr(c) for c in unsafe_disk_chars)
                        blockers.append(
                            f"Destination path '{dest_disk_path}' contains character(s) ({bad_list}) that virt-install --disk option parsing cannot preserve losslessly."
                        )
                    if os.path.lexists(dest_disk_path):
                        blockers.append(
                            f"Destination disk already exists: '{dest_disk_path}'. Pre-existing files will not be overwritten."
                        )
                    try:
                        existing_paths, _existing_devinos = _collect_all_existing_storage_identities(conn, libvirt)
                        if dest_disk_path in existing_paths:
                            blockers.append(
                                f"Destination disk path '{dest_disk_path}' is already referenced by another VM."
                            )
                    except BackendError as exc:
                        blockers.append(exc.message)

                    try:
                        vfs = os.statvfs(dest_dir_canon)
                        avail_bytes = int(vfs.f_bavail) * int(vfs.f_frsize)
                        needed = required_bytes + _MIN_SPACE_HEADROOM_BYTES
                        if needed > avail_bytes:
                            blockers.append(
                                f"Insufficient free space in pool '{pool_name}' ('{dest_dir_canon}'): "
                                f"need {_format_bytes_human(needed)}, available {_format_bytes_human(avail_bytes)}."
                            )
                    except OSError as exc:
                        blockers.append(f"Unable to check free space in pool '{pool_name}': {exc}")

                    pool_diag = diagnose_storage_path(dest_dir_canon, qemu_identity=qemu_id, require_write=True)
                    if not pool_diag["accessibleByQemu"]:
                        if pool_diag["accessCertainty"] == "confirmed":
                            blockers.extend(pool_diag["issues"])
                        else:
                            warnings.extend(pool_diag["issues"])
        except BackendError as exc:
            blockers.append(exc.message)

        # 4. Network / host bridge validation (preserving verbatim names & binding network UUID + active state!)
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
                            f"Virtual network '{net_source}' is currently inactive. Start it before creating a VM."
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
        try:
            conn.close()
        except Exception:
            pass

    can_proceed = len(blockers) == 0 and virt_install_bin is not None and dest_disk_path != ""
    plan_fp = (
        _compute_create_plan_fingerprint(
            name=clean_name,
            os_variant=clean_os,
            vcpus=raw_vcpus,
            memory_mib=raw_mem,
            firmware=raw_fw,
            tpm=raw_tpm,
            disk_size_gib=raw_disk,
            disk_bus=disk_bus,
            pool_uuid=pool_uuid,
            dest_disk_path=dest_disk_path,
            dest_dir_canon=dest_dir_canon,
            dest_dir_dev=dest_dir_dev,
            dest_dir_ino=dest_dir_ino,
            iso_diag=iso_diag,
            net_type=net_type,
            net_source=net_source,
            net_uuid=net_uuid,
            net_active=net_active,
            nic_model=nic_model,
        )
        if can_proceed
        else None
    )
    argv_preview = (
        _build_virt_install_argv(
            virt_install_bin=virt_install_bin,
            uri=uri,
            name=clean_name,
            os_variant=clean_os,
            vcpus=raw_vcpus,
            memory_mib=raw_mem,
            firmware=raw_fw,
            tpm=raw_tpm,
            disk_size_gib=raw_disk,
            disk_bus=disk_bus,
            dest_disk_path=dest_disk_path,
            iso_canon=iso_diag["canonicalPath"],
            net_type=net_type,
            net_source=net_source,
            nic_model=nic_model,
        )
        if virt_install_bin is not None and dest_disk_path != "" and iso_diag["exists"]
        else []
    )

    return {
        "name": clean_name,
        "osVariant": clean_os,
        "vcpus": raw_vcpus,
        "memoryMiB": raw_mem,
        "firmware": raw_fw,
        "tpm": raw_tpm,
        "diskSizeGiB": raw_disk,
        "diskBus": disk_bus,
        "poolUuid": pool_uuid,
        "poolName": pool_name,
        "destDiskPath": dest_disk_path,
        "destDirCanonical": dest_dir_canon,
        "destDirDev": dest_dir_dev,
        "destDirIno": dest_dir_ino,
        "isoPath": clean_iso,
        "isoDiagnostics": iso_diag,
        "poolDiagnostics": pool_diag,
        "networkType": net_type,
        "networkSource": net_source,
        "networkUuid": net_uuid,
        "networkActive": net_active,
        "nicModel": nic_model,
        "spaceSummary": {
            "requiredBytes": required_bytes,
            "availableBytes": avail_bytes,
        },
        "host": {
            "vcpus": host_vcpus,
            "memoryMiB": host_mem_mib,
        },
        "warnings": warnings,
        "blockers": blockers,
        "canProceed": can_proceed,
        "planFingerprint": plan_fp,
        "argvPreview": argv_preview,
    }


def _report_create_partial_artifacts(
    uri: str,
    *,
    vm_name: str,
    dest_disk_path: str,
) -> list[str]:
    """Report any potentially created VM definition or disk WITHOUT deleting anything automatically."""
    libvirt = _import_libvirt()
    no_domain = int(getattr(libvirt, "VIR_ERR_NO_DOMAIN", 42))
    artifacts: list[str] = []

    conn, _st, _err = open_connection(uri, require_write=False)
    if conn is None:
        artifacts.append(f"Domain '{vm_name}' (status unknown: libvirt unavailable; inspect manually)")
    else:
        try:
            try:
                dom = conn.lookupByName(vm_name)
                artifacts.append(f"Domain '{vm_name}' (UUID {dom.UUIDString().lower()}; preserved for manual review)")
            except Exception as exc:
                err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
                if err_code != no_domain:
                    artifacts.append(f"Domain '{vm_name}' (status unknown: lookup failed ({exc}); inspect manually)")
        finally:
            try:
                conn.close()
            except Exception:
                pass

    if dest_disk_path and os.path.lexists(dest_disk_path):
        artifacts.append(f"{dest_disk_path} (preserved for manual review/removal)")
    return artifacts


def _has_tpm_20_emulator(root: ET.Element) -> bool:
    """Return True when domain XML defines a TPM 2.0 emulator device."""
    devices = root.find("devices")
    if devices is None:
        return False
    for tpm in devices.findall("tpm"):
        backend = tpm.find("backend")
        if backend is None:
            continue
        btype = (backend.attrib.get("type") or "").strip().lower()
        bver = (backend.attrib.get("version") or "").strip()
        if btype == "emulator" and bver.startswith("2"):
            return True
    return False


def _has_any_tpm(root: ET.Element) -> bool:
    devices = root.find("devices")
    return devices is not None and devices.find("tpm") is not None


def _revalidate_prelaunch_plan_identities(
    uri: str,
    plan: dict[str, Any],
    *,
    expected_dir_identity: tuple[str, int, int],
    sys_class_net: str = "/sys/class/net",
) -> None:
    """Pre-launch revalidation immediately before spawning ``virt-install``.

    Order matters: perform libvirt network / bridge lookups FIRST, then run the
    lightweight local filesystem checks (destination dir, destination non-existence,
    and ISO identity) last so storage/ISO drift during the network lookup is caught.
    """
    # 1. Revalidate selected network UUID + active state, or host bridge presence FIRST
    net_type = str(plan.get("networkType") or "")
    net_source = str(plan.get("networkSource") or "")
    if net_type == "network":
        expected_net_uuid = str(plan.get("networkUuid") or "").lower()
        conn_pre, _st_pre, err_pre = open_connection(uri, require_write=False)
        if conn_pre is None:
            raise BackendError("LIBVIRT_UNAVAILABLE", err_pre or "Unable to connect to libvirt before launch.")
        try:
            try:
                net_obj = conn_pre.networkLookupByUUIDString(expected_net_uuid)
            except Exception as exc:
                raise BackendError(
                    "PLAN_CHANGED",
                    f"Virtual network '{net_source}' ({expected_net_uuid}) changed or disappeared before launch: {exc}",
                ) from exc
            if str(net_obj.name()) != net_source:
                raise BackendError(
                    "PLAN_CHANGED",
                    f"Virtual network '{expected_net_uuid}' name changed before launch.",
                )
            if not bool(net_obj.isActive()):
                raise BackendError(
                    "PLAN_CHANGED",
                    f"Virtual network '{net_source}' became inactive before launch. Start it and retry.",
                )
        finally:
            try:
                conn_pre.close()
            except Exception:
                pass
    elif net_type == "bridge":
        bridge_dir = os.path.join(sys_class_net, net_source, "bridge")
        if not os.path.isdir(bridge_dir):
            raise BackendError(
                "PLAN_CHANGED",
                f"Host bridge '{net_source}' is no longer available before launch.",
            )

    # 2. Lightweight local destination directory + disk non-existence checks LAST
    dest_disk = str(plan["destDiskPath"])
    try:
        dc, dd, di = _dir_identity_strict(os.path.dirname(dest_disk))
    except OSError as exc:
        raise BackendError("PLAN_CHANGED", f"Destination pool directory disappeared: {exc}") from exc
    if (dc, dd, di) != expected_dir_identity:
        raise BackendError("PLAN_CHANGED", "Destination pool directory changed before launch.")
    if os.path.lexists(dest_disk):
        raise BackendError("DESTINATION_EXISTS", f"Destination disk '{dest_disk}' already exists.")

    # 3. Lightweight local ISO canonical path, regular-file status, dev, ino, size, and mtime_ns check LAST
    iso_diag = plan.get("isoDiagnostics") or {}
    expected_iso_path = str(plan.get("isoPath") or "")
    expected_iso_canon = str(iso_diag.get("canonicalPath") or "")
    try:
        actual_iso_canon = os.path.realpath(expected_iso_path, strict=True)
        iso_st = os.stat(actual_iso_canon)
    except OSError as exc:
        raise BackendError("PLAN_CHANGED", f"Installation ISO disappeared before launch: {exc}") from exc
    if not stat.S_ISREG(iso_st.st_mode):
        raise BackendError("PLAN_CHANGED", f"Installation ISO '{actual_iso_canon}' is no longer a regular file.")
    expected_iso_tuple = (
        expected_iso_canon,
        int(iso_diag.get("dev") if iso_diag.get("dev") is not None else -1),
        int(iso_diag.get("ino") if iso_diag.get("ino") is not None else -1),
        int(iso_diag.get("sizeBytes") if iso_diag.get("sizeBytes") is not None else -1),
        int(iso_diag.get("mtimeNs") if iso_diag.get("mtimeNs") is not None else -1),
    )
    actual_iso_tuple = (
        actual_iso_canon,
        int(iso_st.st_dev),
        int(iso_st.st_ino),
        int(iso_st.st_size),
        int(iso_st.st_mtime_ns),
    )
    if actual_iso_tuple != expected_iso_tuple:
        raise BackendError(
            "PLAN_CHANGED",
            "Installation ISO changed before launch (path, inode, size, or timestamp drifted). Review and retry.",
        )


def _verify_created_disk_via_libvirt(
    conn: Any,
    dom: Any,
    *,
    disk_canon: str,
    target_dev: str,
    expected_disk_bytes: int,
    pool_uuid: str | None = None,
    libvirt_mod: Any = None,
) -> None:
    """Verify a libvirtd-owned (e.g. 0600 root/qemu) created disk via libvirt's own storage/block APIs.

    Used only when the unprivileged desktop user cannot directly read the newly created volume
    with ``qemu-img``. Fails closed if format, virtual capacity, or absence of a backing store
    cannot be established through libvirt.
    """
    vol: Any = None
    try:
        vol = conn.storageVolLookupByPath(disk_canon)
    except Exception:
        if pool_uuid and libvirt_mod is not None:
            try:
                p_obj = _lookup_pool_by_uuid(conn, pool_uuid, libvirt_mod)
                if bool(p_obj.isActive()):
                    p_obj.refresh(0)
                vol = conn.storageVolLookupByPath(disk_canon)
            except Exception:
                vol = None

    if vol is None:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created disk '{disk_canon}' is not readable by the current user and could not be verified via libvirt storage volume lookup.",
        )

    try:
        vxml = str(vol.XMLDesc(0))
        vroot = ET.fromstring(vxml)
    except Exception as exc:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Unable to read libvirt volume XML for '{disk_canon}': {exc}",
        ) from exc

    fmt_el = vroot.find("./target/format")
    det_fmt = str(fmt_el.attrib.get("type") or "").strip().lower() if fmt_el is not None else ""
    if det_fmt != "qcow2":
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created disk '{disk_canon}' volume format ('{det_fmt}') is not qcow2.",
        )

    backing_path = vroot.find("./backingStore/path")
    if backing_path is not None and (backing_path.text or "").strip():
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created disk '{disk_canon}' unexpectedly references backing store '{backing_path.text}'.",
        )

    try:
        vinfo = vol.info()
        virt_size = int(vinfo[1])
    except Exception as exc:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Unable to read libvirt volume capacity for '{disk_canon}': {exc}",
        ) from exc

    if virt_size != expected_disk_bytes:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created disk '{disk_canon}' virtual capacity ({virt_size} bytes) does not match requested {expected_disk_bytes} bytes.",
        )

    try:
        binfo = dom.blockInfo(target_dev, 0)
        if isinstance(binfo, (list, tuple)) and len(binfo) >= 1 and int(binfo[0]) > 0:
            if int(binfo[0]) != expected_disk_bytes:
                raise BackendError(
                    "CREATE_VERIFICATION_FAILED",
                    f"Created disk '{disk_canon}' blockInfo capacity ({binfo[0]} bytes) does not match requested {expected_disk_bytes} bytes.",
                )
    except BackendError:
        raise
    except Exception:
        # vol.info() + XML already established qcow2 format, exact capacity, and no backingStore
        pass


def verify_created_domain(
    conn: Any,
    libvirt_mod: Any,
    *,
    plan: dict[str, Any],
    expected_dir_identity: tuple[str, int, int],
) -> dict[str, Any]:
    """Verify the newly created VM definition and destination qcow2 disk against the reviewed plan."""
    vm_name = str(plan["name"])
    expected_dest_disk = str(plan["destDiskPath"])
    expected_vcpus = int(plan["vcpus"])
    expected_mem_mib = int(plan["memoryMiB"])
    expected_mem_kib = expected_mem_mib * 1024
    expected_disk_bytes = (
        int(plan["expectedDiskBytes"])
        if plan.get("expectedDiskBytes") is not None
        else int(plan["diskSizeGiB"]) * 1024 * 1024 * 1024
    )
    expected_disk_bus = str(plan["diskBus"]).strip().lower()
    expected_net_type = str(plan["networkType"]).strip().lower()
    expected_net_source = str(plan["networkSource"])
    expected_nic_model = str(plan["nicModel"]).strip().lower()
    expected_firmware = str(plan["firmware"]).strip().lower()
    expected_tpm = bool(plan["tpm"])

    try:
        dom = conn.lookupByName(vm_name)
    except Exception as exc:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' was not found in libvirt after virt-install exited: {exc}",
        ) from exc

    vm_uuid = str(dom.UUIDString()).lower()
    if not bool(dom.isPersistent()):
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' is not persistent.",
        )

    inactive_xml = read_inactive_domain_xml(dom, libvirt_mod, require_secure=False)
    verified_fp = compute_config_fingerprint(vm_uuid, inactive_xml)
    root = ET.fromstring(inactive_xml)

    # 1. Persistent vCPU, RAM, firmware, and TPM verification
    hw = extract_hardware_config(root)
    if hw["vcpusCurrent"] != expected_vcpus or hw["vcpusMax"] != expected_vcpus:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' vCPU allocation ({hw['vcpusCurrent']}/{hw['vcpusMax']}) does not match requested {expected_vcpus}.",
        )
    if hw["memoryCurrentKiB"] != expected_mem_kib or hw["memoryMaxKiB"] != expected_mem_kib:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' RAM allocation ({hw['memoryCurrentMiB']}/{hw['memoryMaxMiB']} MiB) does not match requested {expected_mem_mib} MiB.",
        )
    if str(hw["firmware"]).strip().lower() != expected_firmware:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' firmware ('{hw['firmware']}') does not match requested '{expected_firmware}'.",
        )
    if expected_tpm:
        if not _has_tpm_20_emulator(root):
            raise BackendError(
                "CREATE_VERIFICATION_FAILED",
                f"Created VM '{vm_name}' is missing the requested TPM 2.0 emulator device.",
            )
    elif _has_any_tpm(root):
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' unexpectedly contains a TPM device.",
        )

    # 2. Exact reviewed network interface & network UUID verification
    ifaces = extract_interfaces_config(root)
    if len(ifaces) != 1:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' has {len(ifaces)} network interface(s); expected exactly 1 ({expected_net_type}:{expected_net_source}, model {expected_nic_model}).",
        )
    only_iface = ifaces[0]
    if (
        str(only_iface.get("type") or "").strip().lower() != expected_net_type
        or str(only_iface.get("source") or "") != expected_net_source
        or str(only_iface.get("model") or "").strip().lower() != expected_nic_model
    ):
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' network interface ({only_iface.get('type')}:{only_iface.get('source')}, model {only_iface.get('model')}) does not match reviewed configuration ({expected_net_type}:{expected_net_source}, model {expected_nic_model}).",
        )
    if expected_net_type == "network":
        expected_net_uuid = str(plan.get("networkUuid") or "").lower()
        try:
            net_obj = conn.networkLookupByUUIDString(expected_net_uuid)
        except Exception as exc:
            raise BackendError(
                "CREATE_VERIFICATION_FAILED",
                f"Reviewed virtual network '{expected_net_source}' ({expected_net_uuid}) no longer exists or changed UUID during creation: {exc}",
            ) from exc
        if str(net_obj.name()) != expected_net_source:
            raise BackendError(
                "CREATE_VERIFICATION_FAILED",
                f"Reviewed virtual network UUID '{expected_net_uuid}' now refers to '{net_obj.name()}' instead of '{expected_net_source}'.",
            )

    # 3. Exact writable storage set (regardless of device classification), bus, XML driver & directory verification
    disks = extract_disks_config(root)
    all_writable_storage = [d for d in disks if not d["readonly"]]
    if len(all_writable_storage) != 1:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' has {len(all_writable_storage)} writable storage device(s); expected exactly 1 disk ('{expected_dest_disk}').",
        )
    primary_disk = all_writable_storage[0]
    if str(primary_disk.get("device") or "").strip().lower() != "disk":
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' writable storage device has unexpected device type '{primary_disk.get('device')}'.",
        )
    if primary_disk.get("type") != "file" or not primary_disk.get("source"):
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' primary disk is not a file-backed disk.",
        )
    if str(primary_disk.get("driverType") or "").strip().lower() != "qcow2":
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' primary disk XML driver type ('{primary_disk.get('driverType')}') is not qcow2.",
        )
    if str(primary_disk.get("bus") or "").strip().lower() != expected_disk_bus:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' primary disk bus ('{primary_disk.get('bus')}') does not match requested '{expected_disk_bus}'.",
        )

    try:
        dc, dd, di = _dir_identity_strict(os.path.dirname(expected_dest_disk))
    except OSError as exc:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Destination pool directory disappeared during creation: {exc}",
        ) from exc
    if (dc, dd, di) != expected_dir_identity:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            "Destination pool directory identity changed during VM creation.",
        )

    src = str(primary_disk["source"])
    if os.path.islink(src) or os.path.islink(expected_dest_disk):
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created disk '{src}' is a symbolic link; rejected.",
        )
    try:
        disk_canon = os.path.realpath(src, strict=True)
        disk_lst = os.lstat(disk_canon)
    except OSError as exc:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created disk '{src}' does not exist on disk: {exc}",
        ) from exc
    if disk_canon != expected_dest_disk:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' disk path ('{disk_canon}') does not match planned disk '{expected_dest_disk}'.",
        )
    if stat.S_ISLNK(disk_lst.st_mode) or not stat.S_ISREG(disk_lst.st_mode):
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created disk '{disk_canon}' is not a regular file.",
        )

    # 4. Read-only disk format/capacity/integrity inspection.
    # Use qemu-img info -U when readable by the desktop user; fall back to libvirt's own
    # storageVolLookupByPath + blockInfo when libvirtd created a 0600 root/qemu-owned volume.
    if os.access(disk_canon, os.R_OK):
        info = _run_qemu_img_single_json(disk_canon)
        det_fmt = str(info.get("format") or "").strip().lower()
        if det_fmt != "qcow2":
            raise BackendError(
                "CREATE_VERIFICATION_FAILED",
                f"Created disk '{disk_canon}' format ('{det_fmt}') is not qcow2.",
            )
        virt_size = info.get("virtual-size")
        if isinstance(virt_size, bool) or not isinstance(virt_size, int) or virt_size != expected_disk_bytes:
            raise BackendError(
                "CREATE_VERIFICATION_FAILED",
                f"Created disk '{disk_canon}' virtual capacity ({virt_size!r} bytes) does not match requested {expected_disk_bytes} bytes.",
            )
        if info.get("corrupt") is True:
            raise BackendError(
                "CREATE_VERIFICATION_FAILED",
                f"Created disk '{disk_canon}' header reports image corruption.",
            )
        if info.get("backing-filename"):
            raise BackendError(
                "CREATE_VERIFICATION_FAILED",
                f"Created disk '{disk_canon}' unexpectedly references a backing image.",
            )
        fmt_spec = info.get("format-specific")
        if isinstance(fmt_spec, dict):
            fmt_data = fmt_spec.get("data")
            if isinstance(fmt_data, dict):
                if fmt_data.get("corrupt") is True:
                    raise BackendError(
                        "CREATE_VERIFICATION_FAILED",
                        f"Created disk '{disk_canon}' qcow2 metadata reports image corruption.",
                    )
                if fmt_data.get("data-file"):
                    raise BackendError(
                        "CREATE_VERIFICATION_FAILED",
                        f"Created disk '{disk_canon}' unexpectedly references an external data file.",
                    )
    else:
        _verify_created_disk_via_libvirt(
            conn,
            dom,
            disk_canon=disk_canon,
            target_dev=str(primary_disk.get("target") or "vda"),
            expected_disk_bytes=expected_disk_bytes,
            pool_uuid=str(plan.get("poolUuid") or "") or None,
            libvirt_mod=libvirt_mod,
        )

    # 5. Recheck destination disk exclusivity against all peer domains
    peer_paths, peer_devinos = _collect_all_existing_storage_identities(
        conn, libvirt_mod, exclude_uuids={vm_uuid}
    )
    disk_devino = (int(disk_lst.st_dev), int(disk_lst.st_ino))
    if disk_canon in peer_paths or disk_devino in peer_devinos:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created disk '{disk_canon}' is also referenced by another VM.",
        )

    # 6. Lightweight final revalidation via fresh UUID handle
    try:
        fresh = conn.lookupByUUIDString(vm_uuid)
    except Exception as exc:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' ({vm_uuid}) disappeared during final verification: {exc}",
        ) from exc
    if not bool(fresh.isPersistent()) or str(fresh.name()) != vm_name:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' changed state or name during final verification.",
        )
    fresh_xml = read_inactive_domain_xml(fresh, libvirt_mod, require_secure=False)
    if compute_config_fingerprint(vm_uuid, fresh_xml) != verified_fp:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created VM '{vm_name}' configuration changed during final verification.",
        )
    try:
        dc2, dd2, di2 = _dir_identity_strict(os.path.dirname(expected_dest_disk))
    except OSError as exc:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Destination pool directory disappeared during final verification: {exc}",
        ) from exc
    if (dc2, dd2, di2) != expected_dir_identity:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            "Destination pool directory identity changed during final verification.",
        )
    if os.path.islink(disk_canon):
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created disk '{disk_canon}' was replaced by a symlink during final verification.",
        )
    try:
        cur_lst = os.lstat(os.path.realpath(disk_canon, strict=True))
    except OSError as exc:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created disk '{disk_canon}' disappeared during final verification: {exc}",
        ) from exc
    if (int(cur_lst.st_dev), int(cur_lst.st_ino)) != disk_devino:
        raise BackendError(
            "CREATE_VERIFICATION_FAILED",
            f"Created disk '{disk_canon}' inode changed during final verification.",
        )

    return {
        "uuid": vm_uuid,
        "name": vm_name,
        "diskPath": disk_canon,
    }


def run_create_vm_job(
    uri: str,
    spec: dict[str, Any],
    *,
    expected_plan_fingerprint: Any,
    emit: Callable[[dict[str, Any]], None],
    timeout: float | None = None,
    cancel_check: Callable[[], bool] | None = None,
    cancel_grace_seconds: float = DEFAULT_CANCEL_GRACE_SECONDS,
    kill_wait_seconds: float = 1.0,
    qemu_conf_path: str | None = None,
) -> dict[str, Any]:
    """Execute a validated asynchronous ``virt-install`` job with bounded process-group cancellation."""
    deadline = JobDeadline(timeout, cancel_check)
    libvirt = _import_libvirt()
    expected_fp = _validate_create_plan_fingerprint(expected_plan_fingerprint)

    cancel_event = threading.Event()
    proc_holder: list[Any] = [None]
    pgid_holder: list[int | None] = [None]
    signal_term_at: list[float | None] = [None]
    prev_sigterm = None
    prev_sigint = None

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

        emit({"event": "stage", "stage": "validating", "message": "Re-validating VM creation plan…"})
        plan = inspect_create_vm_plan(uri, spec, qemu_conf_path=qemu_conf_path)
        if not plan["canProceed"]:
            raise BackendError(
                "CREATE_BLOCKED",
                "; ".join(plan["blockers"]) or "VM creation preflight checks failed.",
                details={"blockers": plan["blockers"]},
            )
        if plan["planFingerprint"] != expected_fp:
            raise BackendError(
                "PLAN_CHANGED",
                "VM creation plan changed before launch (host capacity, storage, or ISO changed). Review and retry.",
            )

        vm_name = plan["name"]
        dest_disk = plan["destDiskPath"]
        expected_dir_id = (
            str(plan["destDirCanonical"]),
            int(plan["destDirDev"]),
            int(plan["destDirIno"]),
        )

        if cancel_event.is_set() or deadline():
            raise BackendError(
                "CREATE_CANCELLED",
                f"Creation of VM '{vm_name}' was cancelled before launch.",
                details={"partialArtifacts": [], "name": vm_name},
            )

        argv = plan["argvPreview"]
        emit({"event": "stage", "stage": "creating", "message": f"Creating VM '{vm_name}' via virt-install…"})
        emit({"event": "log", "line": "$ " + shlex.join(argv)})

        # Tight pre-launch check immediately before Popen (after all event emissions):
        # network UUID+active or bridge FIRST, then lightweight local destination dir,
        # disk non-existence, and ISO identity checks LAST.
        _revalidate_prelaunch_plan_identities(uri, plan, expected_dir_identity=expected_dir_id)

        # Recheck cancellation immediately before Popen, after all libvirt lookups and checks.
        if cancel_event.is_set() or deadline():
            raise BackendError(
                "CREATE_CANCELLED",
                f"Creation of VM '{vm_name}' was cancelled before launch.",
                details={"partialArtifacts": [], "name": vm_name},
            )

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

        if stdout_fd is not None:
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
                        if proc.poll() is not None:
                            try:
                                proc.wait(timeout=0.1)
                            except Exception:
                                pass
                        group_alive = (child_pgid is not None and _pgid_alive(child_pgid)) or (proc.poll() is None)
                        if termination_started_at is None:
                            termination_started_at = signal_term_at[0] or time.monotonic()
                            if group_alive:
                                _signal_clone_proc(proc, signal.SIGTERM, pgid=child_pgid)
                        elif not group_alive:
                            break
                        elif not killed and (time.monotonic() - termination_started_at) >= max(0.05, float(cancel_grace_seconds)):
                            killed = True
                            _signal_clone_proc(proc, signal.SIGKILL, pgid=child_pgid)
                            kill_deadline = time.monotonic() + max(0.05, float(kill_wait_seconds))
                            while time.monotonic() < kill_deadline:
                                if proc.poll() is not None:
                                    try:
                                        proc.wait(timeout=0.05)
                                    except Exception:
                                        pass
                                if proc.poll() is not None and (child_pgid is None or not _pgid_alive(child_pgid)):
                                    break
                                time.sleep(0.02)
                            still_alive = (proc.poll() is None) or (child_pgid is not None and _pgid_alive(child_pgid))
                            termination_confirmed = not still_alive
                            break
                        continue

                    if proc.poll() is not None:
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
                        child_pgid,
                        termination_started_at=termination_started_at or signal_term_at[0],
                        grace_seconds=cancel_grace_seconds,
                        kill_wait_seconds=kill_wait_seconds,
                    )
                try:
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        else:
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

            rt = threading.Thread(target=_reader, daemon=True)
            rt.start()
            try:
                while True:
                    try:
                        item = line_queue.get(timeout=0.05)
                        if item is None:
                            eof_seen = True
                        elif item:
                            emit({"event": "log", "line": item})
                    except queue.Empty:
                        pass
                    if not cancel_event.is_set() and deadline():
                        cancel_event.set()
                    if cancel_event.is_set():
                        if termination_started_at is None:
                            termination_started_at = time.monotonic()
                            if proc.poll() is None:
                                _signal_clone_proc(proc, signal.SIGTERM, pgid=child_pgid)
                        elif proc.poll() is None and not killed:
                            if (time.monotonic() - termination_started_at) >= max(0.05, float(cancel_grace_seconds)):
                                killed = True
                                _signal_clone_proc(proc, signal.SIGKILL, pgid=child_pgid)
                                try:
                                    proc.wait(timeout=max(0.05, float(kill_wait_seconds)))
                                except subprocess.TimeoutExpired:
                                    pass
                                termination_confirmed = proc.poll() is not None
                                break
                    if proc.poll() is not None:
                        break
            finally:
                rt.join(timeout=0.2)
                if not rt.is_alive() and proc.stdout is not None and hasattr(proc.stdout, "close"):
                    try:
                        proc.stdout.close()
                    except Exception:
                        pass

        if cancel_event.is_set():
            if termination_confirmed and ((proc.poll() is None) or (child_pgid is not None and _pgid_alive(child_pgid))):
                termination_confirmed = _ensure_pgid_terminated(
                    proc,
                    child_pgid,
                    termination_started_at=termination_started_at or signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
            emit({"event": "stage", "stage": "reporting", "message": "VM creation cancelled; preserving partial artifacts for manual review…"})
            artifacts = _report_create_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk)
            if not termination_confirmed:
                raise BackendError(
                    "CREATE_TERMINATION_UNCONFIRMED",
                    (
                        f"Cancellation deadline expired while processes for VM '{vm_name}' may still be running. "
                        "Destination files may continue to change and require manual inspection."
                    ),
                    details={"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": False},
                )
            raise BackendError(
                "CREATE_CANCELLED",
                f"Creation of VM '{vm_name}' was cancelled. Partial artifacts were preserved for manual review.",
                details={"partialArtifacts": artifacts, "name": vm_name},
            )

        if proc.returncode != 0:
            emit({"event": "stage", "stage": "reporting", "message": "virt-install failed; preserving partial artifacts for manual review…"})
            artifacts = _report_create_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk)
            raise BackendError(
                "CREATE_FAILED",
                f"virt-install exited with status {proc.returncode}.",
                details={"exitCode": proc.returncode, "partialArtifacts": artifacts, "name": vm_name},
            )

        emit({"event": "stage", "stage": "verifying", "message": f"Verifying created VM '{vm_name}'…"})
        conn_post: Any = None
        try:
            conn_post, _st2, last_err2 = open_connection(uri, require_write=False)
            if conn_post is None:
                raise BackendError(
                    "CREATE_VERIFICATION_FAILED",
                    f"Unable to reconnect to libvirt to verify VM '{vm_name}': {last_err2}",
                )
            verified = verify_created_domain(
                conn_post,
                libvirt,
                plan=plan,
                expected_dir_identity=expected_dir_id,
            )
        except BackendError as exc:
            if cancel_event.is_set() or deadline():
                term_ok = _ensure_pgid_terminated(
                    proc,
                    child_pgid,
                    termination_started_at=signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
                artifacts = _report_create_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk)
                code = "CREATE_CANCELLED" if term_ok else "CREATE_TERMINATION_UNCONFIRMED"
                raise BackendError(
                    code,
                    f"Cancellation received while verifying VM '{vm_name}'. Artifacts preserved for manual review.",
                    details={"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok},
                ) from exc
            artifacts = _report_create_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk)
            raise BackendError(
                exc.code,
                exc.message,
                details={**(exc.details or {}), "partialArtifacts": artifacts, "name": vm_name},
            ) from exc
        except Exception as exc:
            if cancel_event.is_set() or deadline():
                term_ok = _ensure_pgid_terminated(
                    proc,
                    child_pgid,
                    termination_started_at=signal_term_at[0],
                    grace_seconds=cancel_grace_seconds,
                    kill_wait_seconds=kill_wait_seconds,
                )
                artifacts = _report_create_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk)
                code = "CREATE_CANCELLED" if term_ok else "CREATE_TERMINATION_UNCONFIRMED"
                raise BackendError(
                    code,
                    f"Cancellation received while verifying VM '{vm_name}'. Artifacts preserved for manual review.",
                    details={"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok},
                ) from exc
            artifacts = _report_create_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk)
            raise BackendError(
                "CREATE_VERIFICATION_FAILED",
                f"Unexpected error verifying VM '{vm_name}': {exc}",
                details={"partialArtifacts": artifacts, "name": vm_name},
            ) from exc
        finally:
            if conn_post is not None:
                try:
                    conn_post.close()
                except Exception:
                    pass

        if cancel_event.is_set() or deadline():
            term_ok = _ensure_pgid_terminated(
                proc,
                child_pgid,
                termination_started_at=signal_term_at[0],
                grace_seconds=cancel_grace_seconds,
                kill_wait_seconds=kill_wait_seconds,
            )
            artifacts = _report_create_partial_artifacts(uri, vm_name=vm_name, dest_disk_path=dest_disk)
            code = "CREATE_CANCELLED" if term_ok else "CREATE_TERMINATION_UNCONFIRMED"
            raise BackendError(
                code,
                f"Cancellation received while verifying VM '{vm_name}'. Artifacts preserved for manual review.",
                details={"partialArtifacts": artifacts, "name": vm_name, "terminationConfirmed": term_ok},
            )

        return verified
    except BackendError as exc:
        deadline.raise_if_expired(exc)
        raise
    finally:
        if prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)
        if prev_sigint is not None:
            signal.signal(signal.SIGINT, prev_sigint)


def main_stream_create(
    request: dict[str, Any],
    *,
    default_uri: str,
    allow_test_uri: bool,
) -> int:
    """Streaming stdin/stdout CLI entrypoint for asynchronous ``virt-install`` VM creation."""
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
        result = run_create_vm_job(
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
                "error": {"code": "INTERNAL_ERROR", "message": f"Unexpected VM creation error: {exc}", "details": {}},
            }
        )
        return 0
