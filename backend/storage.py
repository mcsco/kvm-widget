"""Phase 4.3 & 4.4 host storage pool discovery, creation, volume inspection, preferred pool, and QEMU permission diagnostics.

Invariants enforced:
- Storage pools are identified internally by lowercase RFC 4122 UUID (``storagePoolLookupByUUIDString``);
  newly created pool names match ``validate_resource_name`` (``^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$``).
- Separates creating a directory storage pool, selecting the preferred pool for future VM creation/imports,
  and automated existing-VM storage migration (explicitly deferred past v1).
- Zero automatic ``chmod`` on ``/home`` or existing host directories: detects the actual QEMU service
  identity from ``/etc/libvirt/qemu.conf`` (with safe system fallbacks), diagnoses ancestor traversal
  and target directory permissions read-only, and surfaces clear non-destructive recommendations.
- Preferred pool selection persists only pool UUID/name in ``settings.json`` written atomically with
  ``0600`` permissions.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from backend.disks import (
    _collect_peer_on_disk_chain,
    _collect_xml_backing_store_paths,
    _collect_xml_data_store_paths,
    _collect_xml_nvram_paths,
    _file_identity_for_existing_path,
)
from backend.domains import (
    _domain_state_name,
    _import_libvirt,
    open_connection,
)
from backend.validation import (
    BackendError,
    validate_path,
    validate_resource_name,
    validate_uuid,
)

_STOP_VERIFIABLE_POOL_TYPES = frozenset({"dir", "fs", "netfs"})

_POOL_STATE_MAP = {
    0: "inactive",
    1: "building",
    2: "running",
    3: "degraded",
    4: "inaccessible",
}

_VOL_TYPE_MAP = {
    0: "file",
    1: "block",
    2: "dir",
    3: "network",
    4: "netdir",
    5: "ploop",
}

_QEMU_CONF_PATH = "/etc/libvirt/qemu.conf"
_QEMU_KV_RE = re.compile(r'^\s*(user|group)\s*=\s*"([^"]+)"\s*(?:#.*)?$')
_ACL_LINE_RE = re.compile(r"^(user|group|mask|other):([^:]*):([r-][w-][x-])(?:\s*#effective:([r-][w-][x-]))?")


def default_settings_path() -> Path:
    """Return the XDG-compliant path for plugin settings (written 0600)."""
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".config")
    return base / "omarchy" / "plugins" / "net.cloudadrift.kvm-widget" / "settings.json"


def load_preferred_pool_setting(settings_path: Path | None = None) -> dict[str, str | None]:
    """Read the persisted preferred pool UUID/name if present."""
    path = settings_path or default_settings_path()
    try:
        raw = path.read_text(encoding="utf-8")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return {"preferredPoolUuid": None, "preferredPoolName": None}
        pu = parsed.get("preferredPoolUuid")
        pn = parsed.get("preferredPoolName")
        return {
            "preferredPoolUuid": pu if isinstance(pu, str) and pu else None,
            "preferredPoolName": pn if isinstance(pn, str) and pn else None,
        }
    except (OSError, json.JSONDecodeError):
        return {"preferredPoolUuid": None, "preferredPoolName": None}


def save_preferred_pool_setting(
    pool_uuid: str | None,
    pool_name: str | None,
    *,
    settings_path: Path | None = None,
) -> Path:
    """Atomically persist preferred pool metadata with strict ``0600`` file permissions."""
    path = settings_path or default_settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "preferredPoolUuid": pool_uuid,
        "preferredPoolName": pool_name,
    }
    encoded = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".settings-", suffix=".tmp", dir=str(path.parent))
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, str(path))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def _resolve_user_entry(spec: str) -> pwd.struct_passwd | None:
    raw = spec.strip()
    if not raw:
        return None
    if raw.startswith("+") and raw[1:].isdigit():
        try:
            return pwd.getpwuid(int(raw[1:]))
        except KeyError:
            return None
    if raw.isdigit():
        try:
            return pwd.getpwuid(int(raw))
        except KeyError:
            return None
    try:
        return pwd.getpwnam(raw)
    except KeyError:
        return None


def _resolve_group_entry(spec: str) -> grp.struct_group | None:
    raw = spec.strip()
    if not raw:
        return None
    if raw.startswith("+") and raw[1:].isdigit():
        try:
            return grp.getgrgid(int(raw[1:]))
        except KeyError:
            return None
    if raw.isdigit():
        try:
            return grp.getgrgid(int(raw))
        except KeyError:
            return None
    try:
        return grp.getgrnam(raw)
    except KeyError:
        return None


def detect_qemu_identity(*, qemu_conf_path: str | None = None) -> dict[str, Any]:
    """Detect the active QEMU service user/group from libvirt configuration without elevating."""
    conf_path = qemu_conf_path if qemu_conf_path is not None else _QEMU_CONF_PATH
    configured_user: str | None = None
    configured_group: str | None = None
    source = "system-default"

    if conf_path and os.path.isfile(conf_path):
        try:
            with open(conf_path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    m = _QEMU_KV_RE.match(line)
                    if not m:
                        continue
                    key, val = m.group(1), m.group(2).strip()
                    if key == "user":
                        configured_user = val
                    elif key == "group":
                        configured_group = val
            if configured_user or configured_group:
                source = "qemu.conf"
        except OSError:
            pass

    pw_entry = _resolve_user_entry(configured_user) if configured_user else None
    user_confirmed = bool(configured_user and pw_entry is not None)
    if pw_entry is None and not configured_user:
        for candidate in ("libvirt-qemu", "qemu", "nobody"):
            pw_entry = _resolve_user_entry(candidate)
            if pw_entry is not None:
                break

    if pw_entry is not None:
        user_name = pw_entry.pw_name
        uid: int | None = int(pw_entry.pw_uid)
        primary_gid: int | None = int(pw_entry.pw_gid)
    else:
        user_name = configured_user or "qemu"
        uid = int(configured_user[1:]) if (configured_user and configured_user.startswith("+") and configured_user[1:].isdigit()) else None
        if configured_user and uid is not None:
            user_confirmed = True
        primary_gid = None
        if source != "qemu.conf":
            source = "fallback"

    gr_entry = _resolve_group_entry(configured_group) if configured_group else None
    group_confirmed = bool(configured_group and gr_entry is not None)
    if gr_entry is None and not configured_group and primary_gid is not None:
        try:
            gr_entry = grp.getgrgid(primary_gid)
        except KeyError:
            gr_entry = None
    if gr_entry is None and not configured_group:
        for candidate_g in ("libvirt-qemu", "kvm", "qemu", "libvirt"):
            gr_entry = _resolve_group_entry(candidate_g)
            if gr_entry is not None:
                break

    if gr_entry is not None:
        group_name = gr_entry.gr_name
        gid: int | None = int(gr_entry.gr_gid)
    else:
        group_name = configured_group or "kvm"
        gid = int(configured_group[1:]) if (configured_group and configured_group.startswith("+") and configured_group[1:].isdigit()) else None
        if configured_group and gid is not None:
            group_confirmed = True

    supplementary_gids: set[int] = set()
    if primary_gid is not None:
        supplementary_gids.add(primary_gid)
    if gid is not None:
        supplementary_gids.add(gid)
    if user_name:
        try:
            for g in grp.getgrall():
                if user_name in g.gr_mem:
                    supplementary_gids.add(int(g.gr_gid))
        except OSError:
            pass

    both_confirmed = user_confirmed and (group_confirmed or (not configured_group and primary_gid is not None and gr_entry is not None))
    return {
        "user": user_name,
        "uid": uid,
        "group": group_name,
        "gid": gid,
        "gids": sorted(supplementary_gids),
        "source": source,
        "userConfirmed": user_confirmed,
        "groupConfirmed": group_confirmed,
        "confirmed": both_confirmed,
        "setfaclAvailable": shutil.which("setfacl") is not None,
    }


def _rwx_to_bits(rwx: str) -> int:
    val = 0
    if "r" in rwx:
        val |= 4
    if "w" in rwx:
        val |= 2
    if "x" in rwx:
        val |= 1
    return val


def _has_posix_acl_xattr(path_str: str) -> bool | None:
    """Return True if extended POSIX ACL xattr exists, False if absent, None if indeterminate."""
    if not hasattr(os, "listxattr"):
        return None
    try:
        attrs = os.listxattr(path_str)
        return "system.posix_acl_access" in attrs
    except OSError:
        return None


def _parse_numeric_posix_acl(path_str: str) -> dict[str, Any] | None:
    """Parse numeric POSIX.1e ACL entries via ``getfacl -p --omit-header --numeric``."""
    getfacl = shutil.which("getfacl")
    if getfacl is None:
        return None
    try:
        proc = subprocess.run(
            [getfacl, "-p", "--omit-header", "--numeric", path_str],
            capture_output=True,
            text=True,
            timeout=3,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None

    owner_bits: int | None = None
    named_users: dict[int, int] = {}
    owning_group_bits: int | None = None
    named_groups: dict[int, int] = {}
    mask_bits: int | None = None
    other_bits: int | None = None

    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("default:"):
            continue
        m = _ACL_LINE_RE.match(line)
        if not m:
            continue
        tag, qual, perms_raw, _eff = m.group(1), m.group(2), m.group(3), m.group(4)
        bits = _rwx_to_bits(perms_raw)
        if tag == "user":
            if qual == "":
                owner_bits = bits
            elif qual.isdigit():
                named_users[int(qual)] = bits
        elif tag == "group":
            if qual == "":
                owning_group_bits = bits
            elif qual.isdigit():
                named_groups[int(qual)] = bits
        elif tag == "mask" and qual == "":
            mask_bits = bits
        elif tag == "other" and qual == "":
            other_bits = bits

    if owner_bits is None or owning_group_bits is None or other_bits is None:
        return None
    return {
        "owner": owner_bits,
        "namedUsers": named_users,
        "owningGroup": owning_group_bits,
        "namedGroups": named_groups,
        "mask": mask_bits,
        "other": other_bits,
    }


def _posix_bits_for_identity(st: os.stat_result, qemu_id: dict[str, Any]) -> int | None:
    """Return minimal POSIX mode bits (0..7) when no extended ACL exists, or None if UID unknown."""
    uid = qemu_id.get("uid")
    if uid == 0:
        return 7
    if uid is None:
        return None
    gids = {int(g) for g in (qemu_id.get("gids") or [])}
    mode = stat.S_IMODE(st.st_mode)
    if int(st.st_uid) == int(uid):
        return (mode >> 6) & 7
    if int(st.st_gid) in gids:
        return (mode >> 3) & 7
    return mode & 7


def _evaluate_identity_access(
    path_str: str,
    st: os.stat_result,
    qemu_id: dict[str, Any],
    required_bits: int,
) -> tuple[bool, bool]:
    """Evaluate exact POSIX.1e ACL + mode precedence for ``qemu_id`` on ``path_str``.

    Returns ``(granted, certain)``. When an extended ACL is present, POSIX ACL precedence is
    authoritative (owner ``user::`` -> matching ``user:<uid>:`` & ``mask::`` -> union of
    matching ``group::`` / ``group:<gid>:`` & ``mask::`` -> ``other::``); mode bits are NEVER
    used to bypass restrictive ACLs or mistake ``mask::`` for owning-group permissions.
    """
    uid = qemu_id.get("uid")
    if uid == 0:
        return True, True
    if uid is None:
        return False, False
    uid_int = int(uid)
    gids = {int(g) for g in (qemu_id.get("gids") or [])}

    has_acl = _has_posix_acl_xattr(path_str)
    if has_acl is False:
        bits = _posix_bits_for_identity(st, qemu_id)
        if bits is None:
            return False, False
        return (bits & required_bits) == required_bits, True

    # Extended ACL present (or xattr check unavailable): parse full ACL via getfacl --numeric.
    acl = _parse_numeric_posix_acl(path_str)
    if acl is None:
        # Cannot establish ACL permissions reliably -> fail uncertain (never false-positive!)
        return False, False

    mask = acl["mask"]
    effective_mask = 7 if mask is None else int(mask)

    # 1. File owner matches user:: ONLY (unmasked)
    if int(st.st_uid) == uid_int:
        return (int(acl["owner"]) & required_bits) == required_bits, True

    # 2. Named user entry matches user:<uid>: & mask ONLY (authoritative even if more restrictive!)
    if uid_int in acl["namedUsers"]:
        eff_u = int(acl["namedUsers"][uid_int]) & effective_mask
        return (eff_u & required_bits) == required_bits, True

    # 3. Any matching group (owning group:: and/or named group:<gid>:) -> union of masked bits
    matched_group_bits: int | None = None
    if int(st.st_gid) in gids:
        eff_og = int(acl["owningGroup"]) & effective_mask
        matched_group_bits = eff_og
    for g in gids:
        if g in acl["namedGroups"]:
            eff_ng = int(acl["namedGroups"][g]) & effective_mask
            matched_group_bits = eff_ng if matched_group_bits is None else (matched_group_bits | eff_ng)
    if matched_group_bits is not None:
        return (matched_group_bits & required_bits) == required_bits, True

    # 4. Other class (unmasked)
    return (int(acl["other"]) & required_bits) == required_bits, True


def diagnose_storage_path(
    path_str: Any,
    *,
    qemu_identity: dict[str, Any] | None = None,
    require_write: bool = True,
) -> dict[str, Any]:
    """Diagnose local directory accessibility for the QEMU service user without modifying permissions."""
    if not isinstance(require_write, bool):
        raise BackendError("INVALID_PARAM", "Parameter 'requireWrite' must be a boolean.")
    required_bits = os.R_OK | os.X_OK
    if require_write:
        required_bits |= os.W_OK
    return _diagnose_directory(path_str, qemu_identity, required_bits=required_bits)


def diagnose_pool_path(path_str: Any, *, qemu_identity: dict[str, Any] | None = None) -> dict[str, Any]:
    """QEMU searches the path to a managed volume. The disk creator checks its own write access."""
    return _diagnose_directory(path_str, qemu_identity, required_bits=os.X_OK)


def _diagnose_directory(
    path_str: Any, qemu_identity: dict[str, Any] | None, *, required_bits: int
) -> dict[str, Any]:
    clean_path = validate_path(path_str, must_be_absolute=True)
    qemu_id = qemu_identity if qemu_identity is not None else detect_qemu_identity()
    qemu_user = str(qemu_id.get("user") or "qemu")
    qemu_group = str(qemu_id.get("group") or "kvm")
    identity_confirmed = bool(qemu_id.get("confirmed", qemu_id.get("source") == "qemu.conf" and qemu_id.get("uid") is not None))

    canonical = os.path.realpath(clean_path)
    exists = os.path.exists(canonical)
    is_dir = os.path.isdir(canonical) if exists else False
    writable_by_user = os.access(canonical, os.W_OK | os.X_OK) if is_dir else False
    is_home_path = canonical == "/home" or canonical.startswith("/home/")

    issues: list[str] = []
    recommendations: list[str] = []
    traversal_blocked: list[str] = []
    accessible_by_qemu = True
    access_uncertain = False

    if not exists:
        accessible_by_qemu = False
        issues.append(f"Directory does not exist: '{canonical}'.")
    elif not is_dir:
        accessible_by_qemu = False
        issues.append(f"Path is not a directory: '{canonical}'.")

    # Walk ancestor directories from / downward to check execute (+x) traversal for QEMU identity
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
            issues.append(
                f"Cannot confirm traversal (+x) on parent directory '{anc_str}' for QEMU user '{qemu_user}'."
            )
        elif not granted:
            accessible_by_qemu = False
            traversal_blocked.append(anc_str)
            mode_oct = oct(stat.S_IMODE(ast.st_mode))[2:]
            issues.append(
                f"Parent directory '{anc_str}' (mode {mode_oct}) blocks traversal (+x) for QEMU user '{qemu_user}'."
            )

    traversal_only = required_bits == os.X_OK
    target_denied = False
    if is_dir:
        try:
            tst = os.stat(canonical)
            granted, certain = _evaluate_identity_access(canonical, tst, qemu_id, required_bits)
            if not certain:
                accessible_by_qemu = False
                access_uncertain = True
                issues.append(
                    f"Cannot confirm permissions on '{canonical}' for QEMU user '{qemu_user}' (install getfacl or verify /etc/libvirt/qemu.conf)."
                )
            elif not granted:
                accessible_by_qemu = False
                target_denied = True
                if traversal_only:
                    traversal_blocked.append(canonical)
                    needed_desc = "traversal (+x)"
                else:
                    needed_desc = "read/write/traverse (rwx)" if required_bits & os.W_OK else "read/traverse (rx)"
                mode_oct = oct(stat.S_IMODE(tst.st_mode))[2:]
                issues.append(
                    f"Target directory '{canonical}' (mode {mode_oct}) does not grant {needed_desc} to QEMU user '{qemu_user}' (group '{qemu_group}')."
                )
        except OSError as exc:
            accessible_by_qemu = False
            access_uncertain = True
            issues.append(f"Cannot inspect target directory '{canonical}': {exc}")

    if not accessible_by_qemu:
        if is_home_path:
            recommendations.append(
                "Prefer a dedicated storage directory outside /home (for example /var/lib/libvirt/images or a dedicated mount) rather than loosening home directory permissions."
            )
        if traversal_blocked and identity_confirmed and not access_uncertain:
            acl_anc = " && ".join(
                shlex.join(["setfacl", "-m", f"u:{qemu_user}:x", p])
                for p in traversal_blocked
            )
            recommendations.append(
                f"If this location is intentional, grant minimal targeted traversal ACLs manually: {acl_anc}"
            )
        if target_denied and not traversal_only and identity_confirmed and not access_uncertain:
            perms_flag = "rwx" if required_bits & os.W_OK else "rx"
            target_cmd = shlex.join(["setfacl", "-m", f"u:{qemu_user}:{perms_flag}", canonical])
            recommendations.append(
                f"Grant QEMU directory access manually via ACL or group ownership: {target_cmd}"
            )

    if not identity_confirmed and not accessible_by_qemu:
        recommendations.append(
            f"QEMU service identity '{qemu_user}:{qemu_group}' was inferred from system defaults rather than /etc/libvirt/qemu.conf; verify your host libvirt QEMU configuration if access fails."
        )

    access_certainty = "confirmed"
    if access_uncertain or not exists or not is_dir:
        access_certainty = "uncertain"
    elif not identity_confirmed:
        access_certainty = "inferred"

    severity = "ok"
    if not exists or not is_dir:
        severity = "error"
    elif not accessible_by_qemu or access_uncertain:
        severity = "warning"

    return {
        "path": clean_path,
        "canonicalPath": canonical,
        "exists": exists,
        "isDirectory": is_dir,
        "writableByCurrentUser": writable_by_user,
        "accessibleByQemu": accessible_by_qemu,
        "accessCertainty": access_certainty,
        "identityConfirmed": identity_confirmed,
        "traversalBlockedAt": traversal_blocked,
        "isHomePath": is_home_path,
        "qemuUser": qemu_user,
        "qemuGroup": qemu_group,
        "severity": severity,
        "issues": issues,
        "recommendations": recommendations,
    }


def _lookup_pool_by_uuid(conn: Any, pool_uuid: str, libvirt_mod: Any) -> Any:
    no_pool = int(getattr(libvirt_mod, "VIR_ERR_NO_STORAGE_POOL", 49))
    try:
        return conn.storagePoolLookupByUUIDString(pool_uuid)
    except Exception as exc:
        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
        if err_code == no_pool:
            raise BackendError(
                "POOL_NOT_FOUND",
                f"Storage pool '{pool_uuid}' was not found.",
                details={"uuid": pool_uuid},
            ) from exc
        raise BackendError(
            "LIBVIRT_ERROR",
            f"Unable to look up storage pool '{pool_uuid}': {exc}",
            details={"uuid": pool_uuid},
        ) from exc


def _parse_pool_xml_meta(xml_text: str) -> tuple[str, str | None]:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return "unknown", None
    pool_type = (root.attrib.get("type") or "unknown").strip().lower()
    target_path: str | None = None
    target_el = root.find("target")
    if target_el is not None:
        path_el = target_el.find("path")
        # Preserve filesystem path verbatim (trailing spaces are valid POSIX path characters!)
        if path_el is not None and path_el.text is not None and path_el.text != "":
            if "\n" not in path_el.text and "\r" not in path_el.text:
                target_path = path_el.text
    return pool_type, target_path


def _serialize_pool(
    pool: Any,
    *,
    qemu_id: dict[str, Any],
    preferred_uuid: str | None = None,
    preferred_name: str | None = None,
) -> dict[str, Any]:
    pool_uuid = str(pool.UUIDString()).lower()
    pool_name = str(pool.name())
    active = False
    autostart = False
    persistent = True
    try:
        active = bool(pool.isActive())
    except Exception:
        active = False
    try:
        autostart = bool(pool.autostart())
    except Exception:
        autostart = False
    try:
        persistent = bool(pool.isPersistent())
    except Exception:
        persistent = True

    state_str = "running" if active else "inactive"
    cap_bytes = 0
    alloc_bytes = 0
    avail_bytes = 0
    try:
        info = pool.info()
        if isinstance(info, (list, tuple)) and len(info) >= 4:
            state_str = _POOL_STATE_MAP.get(int(info[0]), state_str)
            cap_bytes = int(info[1] or 0)
            alloc_bytes = int(info[2] or 0)
            avail_bytes = int(info[3] or 0)
    except Exception:
        pass

    pool_type = "unknown"
    target_path: str | None = None
    try:
        pool_type, target_path = _parse_pool_xml_meta(pool.XMLDesc(0))
    except Exception:
        pass

    vol_count = 0
    if active:
        try:
            vol_count = int(pool.numOfVolumes())
        except Exception:
            vol_count = 0

    diagnostics: dict[str, Any] | None = None
    if pool_type == "dir" and target_path:
        try:
            diagnostics = diagnose_pool_path(target_path, qemu_identity=qemu_id)
        except BackendError:
            diagnostics = None

    is_preferred = False
    if preferred_uuid and pool_uuid == preferred_uuid.lower():
        is_preferred = True
    elif not preferred_uuid and preferred_name and pool_name == preferred_name:
        is_preferred = True

    usable_for_creation = bool(
        active
        and pool_type == "dir"
        and target_path
        and (diagnostics is None or (diagnostics.get("exists") and diagnostics.get("isDirectory")))
    )

    return {
        "uuid": pool_uuid,
        "name": pool_name,
        "type": pool_type,
        "targetPath": target_path,
        "active": active,
        "state": state_str,
        "autostart": autostart,
        "persistent": persistent,
        "capacityBytes": cap_bytes,
        "allocationBytes": alloc_bytes,
        "availableBytes": avail_bytes,
        "volumeCount": vol_count,
        "isPreferred": is_preferred,
        "usableForCreation": usable_for_creation,
        "diagnostics": diagnostics,
        "canStart": not active,
        "canStop": active and persistent and (pool_type in _STOP_VERIFIABLE_POOL_TYPES),
        "canRefresh": active,
        "canToggleAutostart": persistent,
    }


def list_storage_pools(
    uri: str,
    *,
    settings_path: Path | None = None,
    qemu_conf_path: str | None = None,
) -> dict[str, Any]:
    """List all libvirt storage pools with capacity, preferred-pool state, and QEMU diagnostics."""
    libvirt = _import_libvirt()
    conn, conn_state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    qemu_id = detect_qemu_identity(qemu_conf_path=qemu_conf_path)
    pref = load_preferred_pool_setting(settings_path)
    pref_uuid = pref["preferredPoolUuid"]
    pref_name = pref["preferredPoolName"]

    try:
        no_support = int(getattr(libvirt, "VIR_ERR_NO_SUPPORT", -1))
        try:
            raw_pools = conn.listAllStoragePools(0)
        except Exception as exc:
            err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
            if err_code == no_support:
                raw_pools = []
            else:
                raise BackendError(
                    "STORAGE_DISCOVERY_FAILED",
                    f"Unable to enumerate libvirt storage pools: {exc}",
                ) from exc

        pools: list[dict[str, Any]] = []
        for pool in raw_pools:
            try:
                pools.append(
                    _serialize_pool(
                        pool,
                        qemu_id=qemu_id,
                        preferred_uuid=pref_uuid,
                        preferred_name=pref_name,
                    )
                )
            except Exception:
                continue

        # Distinguish explicitly saved preference from automatic fallback for usable creation destination:
        # saved preference -> active usable 'default' -> first active usable dir pool -> first active pool -> None
        saved_pref: dict[str, Any] | None = None
        for p in pools:
            if p["isPreferred"]:
                saved_pref = p
                break

        selected_pref: dict[str, Any] | None = saved_pref
        if selected_pref is None:
            for p in pools:
                if p["name"] == "default" and p["usableForCreation"]:
                    selected_pref = p
                    break
        if selected_pref is None:
            for p in pools:
                if p["usableForCreation"]:
                    selected_pref = p
                    break
        if selected_pref is None:
            for p in pools:
                if p["active"]:
                    selected_pref = p
                    break
        if selected_pref is None and pools:
            selected_pref = pools[0]

        usable_dest: dict[str, Any] | None = None
        if selected_pref is not None and selected_pref["usableForCreation"]:
            usable_dest = selected_pref
        else:
            for p in pools:
                if p["usableForCreation"]:
                    usable_dest = p
                    break

        if selected_pref is not None:
            for p in pools:
                p["isPreferred"] = p["uuid"] == selected_pref["uuid"]

        pools.sort(
            key=lambda p: (
                0 if p["isPreferred"] else 1,
                0 if p["usableForCreation"] else 1,
                0 if p["active"] else 1,
                0 if p["name"] == "default" else 1,
                p["name"].lower(),
            )
        )

        return {
            "connectionState": conn_state,
            "qemuIdentity": qemu_id,
            "pools": pools,
            "preferredPool": selected_pref,
            "usableCreationPool": usable_dest,
            "savedPreferredUuid": saved_pref["uuid"] if saved_pref is not None else None,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def list_pool_volumes(uri: str, pool_uuid: str) -> dict[str, Any]:
    """List storage volumes inside an active libvirt storage pool."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(pool_uuid)
    conn, _state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        pool = _lookup_pool_by_uuid(conn, normalized, libvirt)
        pool_name = str(pool.name())
        active = bool(pool.isActive())
        if not active:
            return {
                "uuid": normalized,
                "name": pool_name,
                "active": False,
                "volumes": [],
            }

        try:
            raw_vols = pool.listAllVolumes(0)
        except Exception as exc:
            raise BackendError(
                "STORAGE_VOLUME_LIST_FAILED",
                f"Unable to list volumes in storage pool '{pool_name}': {exc}",
                details={"uuid": normalized, "name": pool_name},
            ) from exc

        volumes: list[dict[str, Any]] = []
        for vol in raw_vols:
            try:
                vname = str(vol.name())
            except Exception:
                continue
            vpath: str | None = None
            vkey: str | None = None
            vtype = "file"
            vcap = 0
            valloc = 0
            vfmt: str | None = None
            try:
                vpath = str(vol.path())
            except Exception:
                pass
            try:
                vkey = str(vol.key())
            except Exception:
                pass
            try:
                vinfo = vol.info()
                if isinstance(vinfo, (list, tuple)) and len(vinfo) >= 3:
                    vtype = _VOL_TYPE_MAP.get(int(vinfo[0]), "file")
                    vcap = int(vinfo[1] or 0)
                    valloc = int(vinfo[2] or 0)
            except Exception:
                pass
            try:
                vroot = ET.fromstring(vol.XMLDesc(0))
                t_el = vroot.find("target")
                if t_el is not None:
                    f_el = t_el.find("format")
                    if f_el is not None and f_el.attrib.get("type"):
                        vfmt = f_el.attrib["type"].strip().lower()
            except Exception:
                pass

            volumes.append(
                {
                    "name": vname,
                    "path": vpath,
                    "key": vkey,
                    "type": vtype,
                    "format": vfmt,
                    "capacityBytes": vcap,
                    "allocationBytes": valloc,
                }
            )

        volumes.sort(key=lambda v: v["name"].lower())
        return {
            "uuid": normalized,
            "name": pool_name,
            "active": True,
            "volumes": volumes,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def create_directory_pool(
    uri: str,
    *,
    name: Any,
    path: Any,
    autostart: bool = True,
    start: bool = True,
    create_directory: bool = False,
    set_as_preferred: bool = False,
    settings_path: Path | None = None,
    qemu_conf_path: str | None = None,
) -> dict[str, Any]:
    """Create a new directory-based libvirt storage pool without mutating existing host permissions."""
    libvirt = _import_libvirt()
    clean_name = validate_resource_name(name)
    clean_path = validate_path(path, must_be_absolute=True)
    if (
        not isinstance(autostart, bool)
        or not isinstance(start, bool)
        or not isinstance(create_directory, bool)
        or not isinstance(set_as_preferred, bool)
    ):
        raise BackendError(
            "INVALID_PARAM",
            "Parameters 'autostart', 'start', 'createDirectory', and 'setAsPreferred' must be booleans.",
        )

    if os.path.exists(clean_path):
        if not os.path.isdir(clean_path):
            raise BackendError(
                "NOT_A_DIRECTORY",
                f"Pool target path exists and is not a directory: '{clean_path}'.",
                details={"path": clean_path},
            )
    else:
        if not create_directory:
            raise BackendError(
                "PATH_NOT_FOUND",
                f"Target directory does not exist: '{clean_path}'. Create it first or enable directory creation.",
                details={"path": clean_path},
            )
        parent = os.path.dirname(clean_path.rstrip("/")) or "/"
        if not os.path.isdir(parent):
            raise BackendError(
                "PATH_NOT_FOUND",
                f"Parent directory does not exist: '{parent}'.",
                details={"path": clean_path, "parent": parent},
            )
        try:
            # Create only the requested leaf directory; never chmod parent directories!
            os.mkdir(clean_path)
        except OSError as exc:
            raise BackendError(
                "DIRECTORY_CREATE_FAILED",
                f"Unable to create directory '{clean_path}': {exc}",
                details={"path": clean_path},
            ) from exc

    canon_path = os.path.realpath(clean_path)
    qemu_id = detect_qemu_identity(qemu_conf_path=qemu_conf_path)
    diagnostics = diagnose_pool_path(canon_path, qemu_identity=qemu_id)

    conn, _state, last_error = open_connection(uri, require_write=True)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        existing_pools = conn.listAllStoragePools(0)
        for p in existing_pools:
            if str(p.name()) == clean_name:
                raise BackendError(
                    "POOL_EXISTS",
                    f"A storage pool named '{clean_name}' already exists.",
                    details={"name": clean_name},
                )
            try:
                ptype, tpath = _parse_pool_xml_meta(p.XMLDesc(0))
                if ptype == "dir" and tpath and os.path.realpath(tpath) == canon_path:
                    raise BackendError(
                        "POOL_PATH_EXISTS",
                        f"Storage pool '{p.name()}' already uses directory '{canon_path}'.",
                        details={"existingPool": str(p.name()), "path": canon_path},
                    )
            except BackendError:
                raise
            except Exception:
                continue

        pool_el = ET.Element("pool", {"type": "dir"})
        ET.SubElement(pool_el, "name").text = clean_name
        target_el = ET.SubElement(pool_el, "target")
        ET.SubElement(target_el, "path").text = canon_path
        pool_xml = ET.tostring(pool_el, encoding="unicode")

        try:
            defined_pool = conn.storagePoolDefineXML(pool_xml, 0)
        except Exception as exc:
            raise BackendError(
                "POOL_CREATE_FAILED",
                f"Failed to define storage pool '{clean_name}': {exc}",
                details={"name": clean_name, "path": canon_path},
            ) from exc

        pool_uuid = str(defined_pool.UUIDString()).lower()
        warnings: list[str] = []
        try:
            defined_pool.setAutostart(1 if autostart else 0)
        except Exception as exc:
            warnings.append(f"Pool defined, but autostart could not be set: {exc}")

        if start:
            try:
                defined_pool.create(0)
            except Exception as exc:
                warnings.append(f"Pool defined, but starting it failed: {exc}")

        fresh = _lookup_pool_by_uuid(conn, pool_uuid, libvirt)
        is_active_now = bool(fresh.isActive())
        preferred_applied = False
        if set_as_preferred:
            if start and not is_active_now:
                warnings.append(
                    f"Pool '{clean_name}' was not set as preferred because it failed to start."
                )
            else:
                save_preferred_pool_setting(pool_uuid, clean_name, settings_path=settings_path)
                preferred_applied = True

        serialized = _serialize_pool(
            fresh,
            qemu_id=qemu_id,
            preferred_uuid=pool_uuid if preferred_applied else None,
        )
        serialized["diagnostics"] = diagnostics
        return {
            "pool": serialized,
            "warnings": warnings,
            "preferredApplied": preferred_applied,
            "diagnostics": diagnostics,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def refresh_storage_pool(uri: str, pool_uuid: str, *, qemu_conf_path: str | None = None) -> dict[str, Any]:
    """Refresh an active storage pool's volume list and capacity figures."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(pool_uuid)
    conn, _state, last_error = open_connection(uri, require_write=True)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        pool = _lookup_pool_by_uuid(conn, normalized, libvirt)
        pool_name = str(pool.name())
        if not bool(pool.isActive()):
            raise BackendError(
                "INVALID_STATE",
                f"Cannot refresh inactive storage pool '{pool_name}'. Start it first.",
                details={"uuid": normalized, "name": pool_name},
            )
        try:
            pool.refresh(0)
        except Exception as exc:
            raise BackendError(
                "POOL_REFRESH_FAILED",
                f"Failed to refresh storage pool '{pool_name}': {exc}",
                details={"uuid": normalized, "name": pool_name},
            ) from exc

        fresh = _lookup_pool_by_uuid(conn, normalized, libvirt)
        qemu_id = detect_qemu_identity(qemu_conf_path=qemu_conf_path)
        return {"pool": _serialize_pool(fresh, qemu_id=qemu_id)}
    finally:
        try:
            conn.close()
        except Exception:
            pass


def start_storage_pool(uri: str, pool_uuid: str, *, qemu_conf_path: str | None = None) -> dict[str, Any]:
    """Start an inactive libvirt storage pool and verify resulting active state."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(pool_uuid)
    conn, _state, last_error = open_connection(uri, require_write=True)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        pool = _lookup_pool_by_uuid(conn, normalized, libvirt)
        pool_name = str(pool.name())
        qemu_id = detect_qemu_identity(qemu_conf_path=qemu_conf_path)
        if bool(pool.isActive()):
            return {"pool": _serialize_pool(pool, qemu_id=qemu_id), "changed": False}
        try:
            pool.create(0)
        except Exception as exc:
            raise BackendError(
                "POOL_START_FAILED",
                f"Failed to start storage pool '{pool_name}': {exc}",
                details={"uuid": normalized, "name": pool_name},
            ) from exc
        fresh = _lookup_pool_by_uuid(conn, normalized, libvirt)
        if not bool(fresh.isActive()):
            raise BackendError(
                "POOL_VERIFICATION_FAILED",
                f"Storage pool '{pool_name}' did not become active after start.",
                details={"uuid": normalized, "name": pool_name},
            )
        return {"pool": _serialize_pool(fresh, qemu_id=qemu_id), "changed": True}
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _path_is_within_pool_target(candidate_canon: str, target_canon: str) -> bool:
    try:
        return os.path.commonpath([candidate_canon, target_canon]) == target_canon
    except ValueError:
        return False


def stop_storage_pool(uri: str, pool_uuid: str, *, qemu_conf_path: str | None = None) -> dict[str, Any]:
    """Stop an active persistent storage pool after full fail-closed dependency checks across running VMs."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(pool_uuid)
    conn, _state, last_error = open_connection(uri, require_write=True)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        pool = _lookup_pool_by_uuid(conn, normalized, libvirt)
        pool_name = str(pool.name())
        qemu_id = detect_qemu_identity(qemu_conf_path=qemu_conf_path)
        if not bool(pool.isActive()):
            return {"pool": _serialize_pool(pool, qemu_id=qemu_id), "changed": False}
        if not bool(pool.isPersistent()):
            raise BackendError(
                "INVALID_STATE",
                f"Stopping transient storage pool '{pool_name}' is blocked here; manage it in virt-manager.",
                details={"uuid": normalized, "name": pool_name},
            )

        try:
            ptype, tpath = _parse_pool_xml_meta(pool.XMLDesc(0))
        except Exception as exc:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Unable to read XML for storage pool '{pool_name}': {exc}",
            ) from exc

        if ptype not in _STOP_VERIFIABLE_POOL_TYPES:
            raise BackendError(
                "UNSUPPORTED_POOL_TYPE",
                (
                    f"Stopping '{ptype}' storage pool '{pool_name}' is disabled here until its active "
                    "guest dependencies can be fully verified; manage it in virt-manager."
                ),
                details={"uuid": normalized, "name": pool_name, "type": ptype},
            )
        if not tpath:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Storage pool '{pool_name}' does not declare a target path; refusing to stop.",
                details={"uuid": normalized, "name": pool_name},
            )
        canon_target = os.path.realpath(tpath)

        # Also collect (st_dev, st_ino) for every volume inside this pool to catch hard links.
        # Fail closed if any volume path or file identity cannot be established!
        pool_vol_devinos: set[tuple[int, int]] = set()
        try:
            raw_vols = pool.listAllVolumes(0)
        except Exception as exc:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Unable to enumerate volumes of storage pool '{pool_name}' before stopping: {exc}",
            ) from exc
        for vol in raw_vols:
            try:
                vp = vol.path()
            except Exception as exc:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to resolve volume path in storage pool '{pool_name}' before stopping: {exc}",
                ) from exc
            if not vp:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Storage pool '{pool_name}' returned a volume with an empty path; refusing to stop.",
                )
            _vc, vdi = _file_identity_for_existing_path(
                vp,
                fail_on_access_error=True,
                context=f"volume '{vp}' in pool '{pool_name}'",
            )
            if vdi is not None:
                pool_vol_devinos.add(vdi)

        def _identity_uses_pool(canon_p: str, devino: tuple[int, int] | None) -> bool:
            if _path_is_within_pool_target(canon_p, canon_target):
                return True
            if devino is not None and devino in pool_vol_devinos:
                return True
            return False

        def _path_or_chain_uses_pool(raw_p: str, *, peer_name: str, label: str, inspect_chain: bool = True) -> bool:
            canon_p, devino = _file_identity_for_existing_path(
                raw_p,
                fail_on_access_error=True,
                context=f"VM '{peer_name}' ({label})",
            )
            if _identity_uses_pool(canon_p, devino):
                return True
            if inspect_chain:
                backing_deps, ext_deps = _collect_peer_on_disk_chain(raw_p, peer_name, label, conn=conn)
                for dep_c, dep_di in backing_deps + ext_deps:
                    if _identity_uses_pool(dep_c, dep_di):
                        return True
            return False

        in_use_running: list[str] = []
        try:
            all_doms = conn.listAllDomains(0)
        except Exception as exc:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Unable to enumerate domains to verify storage pool '{pool_name}' dependencies: {exc}",
            ) from exc

        for dom in all_doms:
            try:
                if not bool(dom.isActive()):
                    continue
                peer_name = str(dom.name())
                droot = ET.fromstring(dom.XMLDesc(0))
            except Exception as exc:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to inspect active domain while checking storage pool '{pool_name}': {exc}",
                ) from exc

            used = False
            # 1. Guest UEFI NVRAM files
            for nv_p in _collect_xml_nvram_paths(droot, conn, context=f"VM '{peer_name}'"):
                if _path_or_chain_uses_pool(nv_p, peer_name=peer_name, label="nvram", inspect_chain=False):
                    used = True
                    break

            # 2. Disk sources, pool volumes, on-disk backing chains, external data files, XML <backingStore>/<dataStore>
            devs = droot.find("devices")
            if not used and devs is not None:
                for d_el in devs.findall("disk"):
                    t_el = d_el.find("target")
                    tdev = t_el.attrib.get("dev", "").strip() if t_el is not None else "disk"
                    src = d_el.find("source")
                    top_p: str | None = None
                    is_dir_disk = False
                    if src is not None:
                        if src.attrib.get("pool") == pool_name:
                            used = True
                            break
                        if "file" in src.attrib and src.attrib["file"] != "":
                            top_p = src.attrib["file"]
                        elif "dev" in src.attrib and src.attrib["dev"] != "":
                            top_p = src.attrib["dev"]
                        elif "dir" in src.attrib and src.attrib["dir"] != "":
                            top_p = src.attrib["dir"]
                            is_dir_disk = True
                        elif "pool" in src.attrib and "volume" in src.attrib:
                            p_ref = src.attrib["pool"]
                            v_ref = src.attrib["volume"]
                            try:
                                p_obj = conn.storagePoolLookupByName(p_ref)
                                v_obj = p_obj.storageVolLookupByName(v_ref)
                                top_p = v_obj.path()
                            except Exception as exc:
                                raise BackendError(
                                    "DEPENDENCY_CHECK_FAILED",
                                    f"Unable to resolve pool volume '{p_ref}/{v_ref}' on active VM '{peer_name}': {exc}",
                                ) from exc

                    if top_p and _path_or_chain_uses_pool(
                        top_p,
                        peer_name=peer_name,
                        label=tdev,
                        inspect_chain=not is_dir_disk,
                    ):
                        used = True
                        break

                    for bs_p in _collect_xml_backing_store_paths(d_el, conn):
                        if _path_or_chain_uses_pool(bs_p, peer_name=peer_name, label=f"{tdev} backingStore", inspect_chain=True):
                            used = True
                            break
                    if used:
                        break

                    for ds_p in _collect_xml_data_store_paths(d_el, conn, context=f"VM '{peer_name}' ({tdev})"):
                        if _path_or_chain_uses_pool(ds_p, peer_name=peer_name, label=f"{tdev} dataStore", inspect_chain=False):
                            used = True
                            break
                    if used:
                        break

            # 3. Guest filesystem passthrough shares (<filesystem type='mount|file|block|template'>)
            if not used and devs is not None:
                for fs_el in devs.findall("filesystem"):
                    fs_type = (fs_el.attrib.get("type") or "mount").strip().lower()
                    fs_src = fs_el.find("source")
                    if fs_type in ("mount", "file", "block", "template"):
                        if fs_src is None:
                            raise BackendError(
                                "DEPENDENCY_CHECK_FAILED",
                                f"Active VM '{peer_name}' has a '{fs_type}' filesystem device missing <source>.",
                            )
                        fs_path = (
                            fs_src.attrib.get("dir")
                            or fs_src.attrib.get("file")
                            or fs_src.attrib.get("dev")
                            or ""
                        )
                        if fs_path == "":
                            if fs_type == "mount" and "socket" in fs_src.attrib:
                                continue
                            raise BackendError(
                                "DEPENDENCY_CHECK_FAILED",
                                f"Active VM '{peer_name}' has an unresolved '{fs_type}' filesystem source.",
                            )
                        if _path_or_chain_uses_pool(
                            fs_path,
                            peer_name=peer_name,
                            label=f"filesystem:{fs_type}",
                            inspect_chain=False,
                        ):
                            used = True
                            break

            if used:
                in_use_running.append(peer_name)

        if in_use_running:
            raise BackendError(
                "POOL_IN_USE",
                f"Storage pool '{pool_name}' is referenced by running VM(s): {', '.join(sorted(in_use_running))}.",
                details={"uuid": normalized, "name": pool_name, "runningDomains": sorted(in_use_running)},
            )

        try:
            pool.destroy()
        except Exception as exc:
            raise BackendError(
                "POOL_STOP_FAILED",
                f"Failed to stop storage pool '{pool_name}': {exc}",
                details={"uuid": normalized, "name": pool_name},
            ) from exc

        fresh = _lookup_pool_by_uuid(conn, normalized, libvirt)
        if bool(fresh.isActive()):
            raise BackendError(
                "POOL_VERIFICATION_FAILED",
                f"Storage pool '{pool_name}' remained active after stop.",
                details={"uuid": normalized, "name": pool_name},
            )
        return {"pool": _serialize_pool(fresh, qemu_id=qemu_id), "changed": True}
    finally:
        try:
            conn.close()
        except Exception:
            pass


def set_storage_pool_autostart(
    uri: str,
    pool_uuid: str,
    *,
    enabled: bool,
    qemu_conf_path: str | None = None,
) -> dict[str, Any]:
    """Toggle autostart on a persistent storage pool and verify."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(pool_uuid)
    if not isinstance(enabled, bool):
        raise BackendError("INVALID_PARAM", "Pool autostart 'enabled' must be a boolean.")

    conn, _state, last_error = open_connection(uri, require_write=True)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        pool = _lookup_pool_by_uuid(conn, normalized, libvirt)
        pool_name = str(pool.name())
        qemu_id = detect_qemu_identity(qemu_conf_path=qemu_conf_path)
        if not bool(pool.isPersistent()):
            raise BackendError(
                "INVALID_STATE",
                f"Cannot configure autostart on transient storage pool '{pool_name}'.",
                details={"uuid": normalized, "name": pool_name},
            )
        prev = bool(pool.autostart())
        if prev == enabled:
            return {"pool": _serialize_pool(pool, qemu_id=qemu_id), "changed": False}
        try:
            pool.setAutostart(1 if enabled else 0)
        except Exception as exc:
            raise BackendError(
                "POOL_AUTOSTART_FAILED",
                f"Failed to set autostart on storage pool '{pool_name}': {exc}",
                details={"uuid": normalized, "name": pool_name},
            ) from exc
        fresh = _lookup_pool_by_uuid(conn, normalized, libvirt)
        if bool(fresh.autostart()) != enabled:
            raise BackendError(
                "POOL_VERIFICATION_FAILED",
                f"Storage pool '{pool_name}' autostart did not match requested state.",
                details={"uuid": normalized, "name": pool_name},
            )
        return {"pool": _serialize_pool(fresh, qemu_id=qemu_id), "changed": True}
    finally:
        try:
            conn.close()
        except Exception:
            pass


def set_preferred_storage_pool(
    uri: str,
    pool_uuid: str,
    *,
    settings_path: Path | None = None,
    qemu_conf_path: str | None = None,
) -> dict[str, Any]:
    """Validate and persist the preferred storage pool for future VM creation and imports."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(pool_uuid)
    conn, _state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        pool = _lookup_pool_by_uuid(conn, normalized, libvirt)
        pool_name = str(pool.name())
        saved_at = save_preferred_pool_setting(normalized, pool_name, settings_path=settings_path)
        qemu_id = detect_qemu_identity(qemu_conf_path=qemu_conf_path)
        return {
            "pool": _serialize_pool(pool, qemu_id=qemu_id, preferred_uuid=normalized),
            "settingsPath": str(saved_at),
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
