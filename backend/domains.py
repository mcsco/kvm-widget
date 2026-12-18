"""Libvirt domain discovery, lifecycle actions, console resolution, and safe undefine helpers."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import Any

from backend.validation import BackendError, validate_path, validate_uuid

DOMAIN_STATE_MAP = {
    0: "nostate",
    1: "running",
    2: "blocked",
    3: "paused",
    4: "shutdown",
    5: "shutoff",
    6: "crashed",
    7: "pmsuspended",
}

ACTIVE_STATES = frozenset({"running", "blocked", "paused", "shutdown", "pmsuspended"})
INACTIVE_STATES = frozenset({"shutoff", "crashed"})

_LIBOSINFO_NS = "http://libosinfo.org/xmlns/libvirt/domain/1.0"
_QEMU_IMG_TIMEOUT_SECONDS = 5.0


def _import_libvirt():
    try:
        import libvirt  # type: ignore[import-not-found]
    except ImportError as exc:
        raise BackendError(
            "LIBVIRT_UNAVAILABLE",
            f"libvirt-python is not installed: {exc}",
        ) from exc
    libvirt.registerErrorHandler(lambda _ctx, _err: None, None)
    return libvirt


def format_libvirt_version(raw_version: int) -> str:
    major = raw_version // 1_000_000
    minor = (raw_version % 1_000_000) // 1_000
    patch = raw_version % 1_000
    return f"{major}.{minor}.{patch}"


def open_connection(uri: str, *, require_write: bool = False) -> tuple[Any, str, str | None]:
    """Open a libvirt connection returning ``(conn, state, last_error)``."""
    libvirt = _import_libvirt()
    conn = None
    last_error: str | None = None

    try:
        conn = libvirt.open(uri)
        if conn is not None:
            return conn, "rw", None
    except libvirt.libvirtError as exc:
        last_error = str(exc)

    if require_write:
        raise BackendError(
            "PERMISSION_DENIED",
            last_error or f"Write access to {uri} is unavailable.",
            details={"uri": uri},
        )

    try:
        conn = libvirt.openReadOnly(uri)
        if conn is not None:
            return conn, "ro", last_error
    except libvirt.libvirtError as exc:
        last_error = str(exc)

    return None, "unavailable", last_error or "Unable to connect to libvirt."


def _domain_state_name(dom: Any) -> str:
    code, _reason = dom.state()
    return DOMAIN_STATE_MAP.get(code, "nostate")


def _extract_os_name_from_metadata(root: ET.Element) -> str | None:
    """Extract guest OS metadata if present; never returns virtualization type like 'hvm'."""
    metadata = root.find("metadata")
    if metadata is None:
        return None

    os_el = metadata.find(f".//{{{_LIBOSINFO_NS}}}os")
    if os_el is not None:
        os_id = os_el.attrib.get("id", "").strip()
        if os_id:
            tail = os_id.rstrip("/").split("/")[-2:]
            label = " ".join(part for part in tail if part)
            if label and label.lower() != "hvm":
                return label
    return None


def extract_domain_xml_metadata(xml_text: str) -> dict[str, Any]:
    """Safely parse read-only firmware, OS metadata, NVRAM, and graphics info from domain XML."""
    firmware = "bios"
    os_name: str | None = None
    has_graphics = False
    graphics_uri: str | None = None
    nvram_path: str | None = None

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {
            "firmware": firmware,
            "osName": os_name,
            "hasGraphics": has_graphics,
            "graphicsUri": graphics_uri,
            "nvramPath": nvram_path,
        }

    os_el = root.find("os")
    if os_el is not None:
        if os_el.attrib.get("firmware", "").lower() == "efi":
            firmware = "uefi"
        loader = os_el.find("loader")
        if loader is not None:
            loader_type = loader.attrib.get("type", "").lower()
            loader_text = (loader.text or "").lower()
            if loader_type == "pflash" or "ovmf" in loader_text or "edk2" in loader_text:
                firmware = "uefi"
        nvram_el = os_el.find("nvram")
        if nvram_el is not None:
            nvram_text = (nvram_el.text or "").strip()
            if nvram_text:
                nvram_path = nvram_text

    os_name = _extract_os_name_from_metadata(root)

    devices = root.find("devices")
    if devices is not None:
        for gfx in devices.findall("graphics"):
            gtype = gfx.attrib.get("type", "").lower()
            if gtype in ("spice", "vnc"):
                has_graphics = True
                port_raw = gfx.attrib.get("port", "")
                listen = gfx.attrib.get("listen", "127.0.0.1") or "127.0.0.1"
                try:
                    port = int(port_raw)
                except ValueError:
                    port = -1
                if port > 0 and graphics_uri is None:
                    host = "127.0.0.1" if listen in ("0.0.0.0", "::") else listen
                    graphics_uri = f"{gtype}://{host}:{port}"

    return {
        "firmware": firmware,
        "osName": os_name,
        "hasGraphics": has_graphics,
        "graphicsUri": graphics_uri,
        "nvramPath": nvram_path,
    }


def _discover_primary_network(conn: Any) -> dict[str, Any] | None:
    """Dynamically inspect libvirt networks without hardcoding virbr0/br0."""
    try:
        networks = conn.listAllNetworks(0)
    except Exception:
        return None
    if not networks:
        return None

    def _serialize_net(net: Any) -> dict[str, Any]:
        bridge = None
        try:
            bridge = net.bridgeName()
        except Exception:
            bridge = None
        return {
            "name": net.name(),
            "bridge": bridge,
            "active": bool(net.isActive()),
        }

    serialized = [_serialize_net(n) for n in networks]
    for item in serialized:
        if item["name"] == "default":
            return item
    for item in serialized:
        if item["active"]:
            return item
    return serialized[0]


def _serialize_domain(dom: Any, libvirt_mod: Any) -> dict[str, Any]:
    state = _domain_state_name(dom)
    info = dom.info()  # [state, maxMemKiB, memoryKiB, nrVirtCpu, cpuTime]
    max_mem_kib = int(info[1]) if len(info) > 1 else 0
    cur_mem_kib = int(info[2]) if len(info) > 2 else 0
    mem_kib = cur_mem_kib if cur_mem_kib > 0 else max_mem_kib
    vcpus = int(info[3]) if len(info) > 3 else 0

    title = ""
    try:
        title = dom.metadata(libvirt_mod.VIR_DOMAIN_METADATA_TITLE, None, 0) or ""
    except Exception:
        title = ""

    autostart = False
    try:
        autostart = bool(dom.autostart())
    except Exception:
        autostart = False

    xml_meta = {"firmware": "bios", "osName": None, "hasGraphics": False}
    try:
        xml_meta = extract_domain_xml_metadata(dom.XMLDesc(0))
    except Exception:
        pass

    return {
        "uuid": dom.UUIDString().lower(),
        "name": dom.name(),
        "title": title,
        "state": state,
        "vcpus": vcpus,
        "memoryMiB": max(0, mem_kib // 1024),
        "persistent": bool(dom.isPersistent()),
        "autostart": autostart,
        "firmware": xml_meta["firmware"],
        "osName": xml_meta["osName"],
        "hasGraphics": bool(xml_meta["hasGraphics"]),
    }


def _domain_sort_key(item: dict[str, Any]) -> tuple[int, str, str]:
    state = item["state"]
    if state in ("running", "blocked", "shutdown"):
        rank = 0
    elif state in ("paused", "pmsuspended"):
        rank = 1
    else:
        rank = 2
    return (rank, item["name"].lower(), item["uuid"])


def list_domains(uri: str) -> dict[str, Any]:
    """Return full Phase 1 domain inventory and connection health."""
    libvirt = _import_libvirt()
    conn, state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        return {
            "inventoryValid": False,
            "connection": {
                "uri": uri,
                "state": "unavailable",
                "canRead": False,
                "canWrite": False,
                "libvirtVersion": None,
                "error": last_error,
            },
            "primaryNetwork": None,
            "summary": None,
            "domains": None,
        }

    try:
        try:
            version_str = format_libvirt_version(conn.getLibVersion())
        except Exception:
            version_str = None

        raw_domains = conn.listAllDomains(0)
        domains = [_serialize_domain(dom, libvirt) for dom in raw_domains]
        domains.sort(key=_domain_sort_key)
        running = sum(1 for d in domains if d["state"] == "running")

        return {
            "inventoryValid": True,
            "connection": {
                "uri": uri,
                "state": state,
                "canRead": True,
                "canWrite": state == "rw",
                "libvirtVersion": version_str,
                "error": last_error if state == "ro" else None,
            },
            "primaryNetwork": _discover_primary_network(conn),
            "summary": {
                "total": len(domains),
                "running": running,
            },
            "domains": domains,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _lookup_domain_by_uuid(conn: Any, domain_uuid: str, libvirt_mod: Any) -> Any:
    normalized = validate_uuid(domain_uuid)
    try:
        return conn.lookupByUUIDString(normalized)
    except libvirt_mod.libvirtError as exc:
        raise BackendError(
            "DOMAIN_NOT_FOUND",
            f"Domain with UUID {normalized} was not found.",
            details={"uuid": normalized, "libvirtError": str(exc)},
        ) from exc


def domain_lifecycle_action(uri: str, domain_uuid: str, action: str) -> dict[str, Any]:
    """Execute a Phase 1 lifecycle action on a domain identified by UUID."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    conn, _conn_state, _err = open_connection(uri, require_write=True)
    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        name = dom.name()
        state = _domain_state_name(dom)
        was_persistent = bool(dom.isPersistent())
        asynchronous = False

        try:
            if action == "start":
                if state in ACTIVE_STATES:
                    raise BackendError(
                        "INVALID_STATE",
                        f"Domain '{name}' is already {state}.",
                        details={"uuid": normalized, "state": state},
                    )
                dom.create()
            elif action == "shutdown":
                if state not in ("running", "blocked", "shutdown"):
                    raise BackendError(
                        "INVALID_STATE",
                        f"Domain '{name}' cannot receive graceful shutdown while {state}.",
                        details={"uuid": normalized, "state": state},
                    )
                dom.shutdown()
                asynchronous = True
            elif action == "reboot":
                if state not in ("running", "blocked"):
                    raise BackendError(
                        "INVALID_STATE",
                        f"Domain '{name}' cannot reboot while {state}.",
                        details={"uuid": normalized, "state": state},
                    )
                dom.reboot(0)
                asynchronous = True
            elif action == "suspend":
                if state not in ("running", "blocked"):
                    raise BackendError(
                        "INVALID_STATE",
                        f"Domain '{name}' cannot be suspended while {state}.",
                        details={"uuid": normalized, "state": state},
                    )
                dom.suspend()
            elif action == "resume":
                if state == "paused":
                    dom.resume()
                elif state == "pmsuspended":
                    dom.pMWakeup(0)
                else:
                    raise BackendError(
                        "INVALID_STATE",
                        f"Domain '{name}' cannot be resumed while {state}.",
                        details={"uuid": normalized, "state": state},
                    )
            elif action == "force_off":
                if state not in ACTIVE_STATES:
                    raise BackendError(
                        "INVALID_STATE",
                        f"Domain '{name}' is already {state}.",
                        details={"uuid": normalized, "state": state},
                    )
                dom.destroy()
            else:
                raise BackendError("UNKNOWN_ACTION", f"Unsupported lifecycle action: {action!r}.")
        except BackendError:
            raise
        except libvirt.libvirtError as exc:
            raise BackendError(
                "LIBVIRT_ERROR",
                f"Failed to {action.replace('_', ' ')} domain '{name}': {exc}",
                details={"uuid": normalized, "action": action},
            ) from exc

        try:
            new_state = _domain_state_name(dom)
        except Exception:
            new_state = "shutoff"

        return {
            "uuid": normalized,
            "name": name,
            "action": action,
            "state": new_state,
            "persistent": was_persistent,
            "asynchronous": asynchronous,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def resolve_console_command(uri: str, domain_uuid: str) -> dict[str, Any]:
    """Resolve an argv-only graphical console launcher for an active domain."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    conn, _state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        name = dom.name()
        state = _domain_state_name(dom)
        if state not in ACTIVE_STATES:
            raise BackendError(
                "INVALID_STATE",
                f"Console requires domain '{name}' to be running or paused (currently {state}).",
                details={"uuid": normalized, "state": state},
            )

        xml_meta = extract_domain_xml_metadata(dom.XMLDesc(0))
        if not xml_meta["hasGraphics"]:
            raise BackendError(
                "NO_GRAPHICS",
                f"Domain '{name}' has no SPICE or VNC graphics device configured.",
                details={"uuid": normalized},
            )

        if shutil.which("virt-viewer") is not None:
            viewer = "virt-viewer"
            argv = ["virt-viewer", "--connect", uri, "--uuid", "--", normalized]
        elif xml_meta["graphicsUri"] and shutil.which("remote-viewer") is not None:
            viewer = "remote-viewer"
            argv = ["remote-viewer", xml_meta["graphicsUri"]]
        elif shutil.which("virt-manager") is not None:
            viewer = "virt-manager"
            argv = ["virt-manager", "--connect", uri, "--show-domain-console", normalized]
        else:
            raise BackendError(
                "CONSOLE_UNAVAILABLE",
                "No graphical console viewer found (install virt-viewer or virt-manager).",
            )

        return {
            "uuid": normalized,
            "name": name,
            "viewer": viewer,
            "argv": argv,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _canonical_file_id(path: str) -> str:
    clean = validate_path(path, must_be_absolute=True)
    return os.path.realpath(clean)


def _inspect_backing_chain_files(path: str) -> tuple[set[str], str | None]:
    """Return canonical file paths in ``path``'s backing chain via ``qemu-img info``.

    Returns ``(paths, error_reason)``. If ``path`` does not exist, returns ``(set(), None)``.
    If ``qemu-img`` is unavailable or fails on an existing file, returns an error so callers
    treat ownership as ambiguous rather than blindly assuming exclusivity.
    """
    canonical = _canonical_file_id(path)
    if not os.path.lexists(canonical):
        return set(), None

    qemu_img = shutil.which("qemu-img")
    if qemu_img is None:
        return {canonical}, "qemu-img unavailable for backing-chain inspection"

    try:
        proc = subprocess.run(
            [qemu_img, "info", "-U", "--output=json", "--backing-chain", canonical],
            shell=False,
            capture_output=True,
            text=True,
            timeout=_QEMU_IMG_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {canonical}, f"qemu-img info timed out inspecting {canonical}"
    except OSError as exc:
        return {canonical}, f"qemu-img info failed inspecting {canonical}: {exc}"

    if proc.returncode != 0:
        err_text = (proc.stderr or proc.stdout or "").strip()
        return {canonical}, f"qemu-img info failed for {canonical}: {err_text or proc.returncode}"

    try:
        parsed = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return {canonical}, f"qemu-img info returned invalid JSON for {canonical}: {exc}"

    entries = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
    paths: set[str] = {canonical}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for key in ("filename", "backing-filename", "full-backing-filename"):
            raw = entry.get(key)
            if isinstance(raw, str) and raw.strip():
                resolved = raw if os.path.isabs(raw) else os.path.join(os.path.dirname(canonical), raw)
                paths.add(os.path.realpath(os.path.normpath(resolved)))
    return paths, None


def _extract_xml_storage_refs(
    conn: Any,
    xml_text: str,
    *,
    inspect_backing_chains: bool,
) -> tuple[set[str], set[tuple[str, str]], list[str]]:
    """Extract all file paths, volume keys, and backing-chain dependencies from a domain XML."""
    file_ids: set[str] = set()
    vol_ids: set[tuple[str, str]] = set()
    ambiguities: list[str] = []

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return file_ids, vol_ids, [f"XML parse error: {exc}"]

    # Include NVRAM path if present
    nvram_el = root.find("./os/nvram")
    if nvram_el is not None and (nvram_el.text or "").strip():
        try:
            file_ids.add(_canonical_file_id(nvram_el.text.strip()))
        except BackendError as exc:
            ambiguities.append(str(exc))

    def _walk_source_elements(parent: ET.Element) -> None:
        for source in parent.findall(".//source"):
            raw_file = source.attrib.get("file", "")
            if raw_file:
                try:
                    cpath = _canonical_file_id(raw_file)
                    file_ids.add(cpath)
                    if inspect_backing_chains:
                        chain_paths, err = _inspect_backing_chain_files(cpath)
                        file_ids.update(chain_paths)
                        if err:
                            ambiguities.append(err)
                except BackendError as exc:
                    ambiguities.append(str(exc))
            pool_name = source.attrib.get("pool", "")
            vol_name = source.attrib.get("volume", "")
            if pool_name and vol_name:
                vol_ids.add((pool_name, vol_name))
                try:
                    pool = conn.storagePoolLookupByName(pool_name)
                    vol = pool.storageVolLookupByName(vol_name)
                    vol_path = vol.path()
                    if vol_path:
                        cpath = _canonical_file_id(vol_path)
                        file_ids.add(cpath)
                        if inspect_backing_chains:
                            chain_paths, err = _inspect_backing_chain_files(cpath)
                            file_ids.update(chain_paths)
                            if err:
                                ambiguities.append(err)
                except Exception as exc:
                    ambiguities.append(f"Unable to resolve volume {pool_name}/{vol_name}: {exc}")

    devices = root.find("devices")
    if devices is not None:
        for disk in devices.findall("disk"):
            _walk_source_elements(disk)

    return file_ids, vol_ids, ambiguities


def _collect_peer_storage_references(
    conn: Any,
    libvirt_mod: Any,
    *,
    exclude_uuid: str | None,
) -> tuple[dict[str, list[str]], dict[tuple[str, str], list[str]], list[str]]:
    """Enumerate all storage references & backing chains across all peer domains."""
    file_owners: dict[str, list[str]] = {}
    vol_owners: dict[tuple[str, str], list[str]] = {}
    ambiguities: list[str] = []

    inactive_flag = int(getattr(libvirt_mod, "VIR_DOMAIN_XML_INACTIVE", 2))
    try:
        all_domains = conn.listAllDomains(0)
    except Exception as exc:
        return file_owners, vol_owners, [f"Unable to enumerate host domains: {exc}"]

    for peer in all_domains:
        try:
            peer_uuid = peer.UUIDString().lower()
            peer_name = peer.name()
        except Exception as exc:
            ambiguities.append(f"Unable to identify peer domain: {exc}")
            continue

        if exclude_uuid is not None and peer_uuid == exclude_uuid:
            continue

        xml_blobs: list[str] = []
        try:
            xml_blobs.append(peer.XMLDesc(0))
        except Exception as exc:
            ambiguities.append(f"Unable to read active XML for domain '{peer_name}': {exc}")

        if peer.isPersistent():
            try:
                inactive_xml = peer.XMLDesc(inactive_flag)
                if inactive_xml not in xml_blobs:
                    xml_blobs.append(inactive_xml)
            except Exception:
                pass

        for xml_blob in xml_blobs:
            f_ids, v_ids, errs = _extract_xml_storage_refs(
                conn, xml_blob, inspect_backing_chains=True
            )
            for fid in f_ids:
                file_owners.setdefault(fid, [])
                if peer_name not in file_owners[fid]:
                    file_owners[fid].append(peer_name)
            for vid in v_ids:
                vol_owners.setdefault(vid, [])
                if peer_name not in vol_owners[vid]:
                    vol_owners[vid].append(peer_name)
            for err in errs:
                ambiguities.append(f"Domain '{peer_name}': {err}")

    return file_owners, vol_owners, ambiguities


def _collect_disk_storage_targets(
    conn: Any,
    xml_text: str,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Identify writable attached disk targets vs. skipped read-only/media disks."""
    removable: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise BackendError("XML_PARSE_ERROR", f"Failed to parse domain XML: {exc}") from exc

    devices = root.find("devices")
    if devices is None:
        return removable, skipped

    for disk in devices.findall("disk"):
        device = disk.attrib.get("device", "disk")
        disk_type = disk.attrib.get("type", "")
        target_el = disk.find("target")
        target_dev = target_el.attrib.get("dev", "unknown") if target_el is not None else "unknown"
        source = disk.find("source")
        if source is None:
            continue

        if device != "disk":
            skipped.append({"target": target_dev, "reason": f"non-disk device ({device})"})
            continue
        if disk.find("readonly") is not None:
            skipped.append({"target": target_dev, "reason": "readonly disk"})
            continue
        if disk.find("shareable") is not None:
            skipped.append({"target": target_dev, "reason": "shareable disk"})
            continue

        if disk_type == "file":
            raw_file = source.attrib.get("file", "")
            if raw_file:
                clean_path = validate_path(raw_file, must_be_absolute=True)
                canonical = os.path.realpath(clean_path)
                removable.append(
                    {
                        "kind": "file",
                        "target": target_dev,
                        "path": clean_path,
                        "canonicalPath": canonical,
                        "display": clean_path,
                    }
                )
        elif disk_type == "volume":
            pool_name = source.attrib.get("pool", "")
            vol_name = source.attrib.get("volume", "")
            if pool_name and vol_name:
                canonical_vol_path: str | None = None
                try:
                    pool = conn.storagePoolLookupByName(pool_name)
                    vol = pool.storageVolLookupByName(vol_name)
                    vp = vol.path()
                    if vp:
                        canonical_vol_path = os.path.realpath(validate_path(vp, must_be_absolute=True))
                except Exception:
                    canonical_vol_path = None
                removable.append(
                    {
                        "kind": "volume",
                        "target": target_dev,
                        "pool": pool_name,
                        "volume": vol_name,
                        "canonicalPath": canonical_vol_path,
                        "display": f"{pool_name}/{vol_name}",
                    }
                )
        else:
            skipped.append({"target": target_dev, "reason": f"unsupported disk type ({disk_type})"})

    return removable, skipped


def _check_domain_undefine_dependencies(dom: Any, xml_text: str, libvirt_mod: Any = None) -> dict[str, Any]:
    """Inspect managed-save, snapshot metadata, and UEFI NVRAM dependencies.

    Fails closed on unexpected libvirt errors so plain undefine cannot silently
    bypass managed-save or snapshot checks; tolerates VIR_ERR_NO_SUPPORT for
    drivers that do not implement a given query.
    """
    no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1)) if libvirt_mod else -1
    dep_errors: list[str] = []

    has_managed_save = False
    try:
        has_managed_save = bool(dom.hasManagedSaveImage(0))
    except Exception as exc:
        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
        if err_code != no_support:
            dep_errors.append(f"Unable to check managed-save state: {exc}")

    snapshot_count = 0
    try:
        snapshot_count = int(dom.snapshotNum(0))
    except Exception as exc:
        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
        if err_code != no_support:
            dep_errors.append(f"Unable to check snapshot count: {exc}")

    xml_meta = extract_domain_xml_metadata(xml_text)
    has_nvram = xml_meta["nvramPath"] is not None or xml_meta["firmware"] == "uefi"

    return {
        "hasManagedSave": has_managed_save,
        "snapshotCount": snapshot_count,
        "hasNvram": has_nvram,
        "nvramPath": xml_meta["nvramPath"],
        "firmware": xml_meta["firmware"],
        "dependencyErrors": dep_errors,
    }


def _evaluate_storage_exclusivity(
    conn: Any,
    libvirt_mod: Any,
    removable: list[dict[str, Any]],
    *,
    exclude_uuid: str | None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Return ``(shared_conflicts, ambiguities)`` for candidate storage targets."""
    if not removable:
        return [], []

    file_owners, vol_owners, ambiguities = _collect_peer_storage_references(
        conn, libvirt_mod, exclude_uuid=exclude_uuid
    )

    conflicts: list[dict[str, Any]] = []
    for item in removable:
        owners: list[str] = []
        cpath = item.get("canonicalPath")
        if cpath and cpath in file_owners:
            owners.extend(file_owners[cpath])
        if item["kind"] == "volume":
            vkey = (item["pool"], item["volume"])
            if vkey in vol_owners:
                for owner in vol_owners[vkey]:
                    if owner not in owners:
                        owners.append(owner)
        if owners:
            conflicts.append(
                {
                    "target": item["target"],
                    "storage": item["display"],
                    "referencedBy": sorted(set(owners)),
                }
            )
    return conflicts, ambiguities


def _build_undefine_plan_on_conn(
    conn: Any,
    libvirt_mod: Any,
    dom: Any,
    *,
    delete_storage: bool,
) -> dict[str, Any]:
    normalized = dom.UUIDString().lower()
    name = dom.name()
    state = _domain_state_name(dom)
    persistent = bool(dom.isPersistent())

    inactive_flag = int(getattr(libvirt_mod, "VIR_DOMAIN_XML_INACTIVE", 2))
    try:
        xml_text = dom.XMLDesc(inactive_flag)
    except libvirt_mod.libvirtError:
        xml_text = dom.XMLDesc(0)

    deps = _check_domain_undefine_dependencies(dom, xml_text, libvirt_mod)
    removable, skipped = _collect_disk_storage_targets(conn, xml_text)

    blockers: list[dict[str, Any]] = []
    if deps.get("dependencyErrors"):
        blockers.append(
            {
                "code": "DEPENDENCY_CHECK_FAILED",
                "message": "; ".join(deps["dependencyErrors"]),
            }
        )
    if state not in INACTIVE_STATES:
        blockers.append(
            {
                "code": "INVALID_STATE",
                "message": f"Domain '{name}' must be shut off before undefining (currently {state}).",
            }
        )
    if not persistent:
        blockers.append(
            {
                "code": "INVALID_STATE",
                "message": f"Domain '{name}' is transient and has no persistent definition to undefine.",
            }
        )
    if deps["hasManagedSave"]:
        blockers.append(
            {
                "code": "HAS_MANAGED_SAVE",
                "message": (
                    f"Domain '{name}' has a managed-save memory state image. "
                    "Start the VM or explicitly clear managed-save state before undefining."
                ),
            }
        )
    if deps["snapshotCount"] > 0:
        blockers.append(
            {
                "code": "HAS_SNAPSHOTS",
                "message": (
                    f"Domain '{name}' has {deps['snapshotCount']} snapshot(s). "
                    "Delete snapshot metadata explicitly before undefining."
                ),
            }
        )

    conflicts: list[dict[str, Any]] = []
    ambiguities: list[str] = []
    if delete_storage:
        conflicts, ambiguities = _evaluate_storage_exclusivity(
            conn, libvirt_mod, removable, exclude_uuid=normalized
        )
        if conflicts:
            summary = "; ".join(
                f"{c['storage']} (used by {', '.join(c['referencedBy'])})" for c in conflicts
            )
            blockers.append(
                {
                    "code": "STORAGE_NOT_EXCLUSIVE",
                    "message": (
                        f"Refused to delete storage because it is referenced by another domain: {summary}."
                    ),
                    "details": conflicts,
                }
            )
        if ambiguities:
            blockers.append(
                {
                    "code": "STORAGE_AMBIGUOUS",
                    "message": (
                        "Refused to delete storage because exclusive ownership could not be verified: "
                        + "; ".join(ambiguities[:3])
                    ),
                    "details": ambiguities,
                }
            )

    return {
        "uuid": normalized,
        "name": name,
        "state": state,
        "persistent": persistent,
        "deleteStorage": delete_storage,
        "canProceed": len(blockers) == 0,
        "blockers": blockers,
        "storageToDelete": [item["display"] for item in removable] if delete_storage else [],
        "storagePreserved": [] if delete_storage else [item["display"] for item in removable],
        "skippedStorage": skipped,
        "removableItems": removable,
        "nvramAction": ("delete" if delete_storage else "preserve") if deps["hasNvram"] else "none",
        "nvramPath": deps["nvramPath"],
        "hasManagedSave": deps["hasManagedSave"],
        "snapshotCount": deps["snapshotCount"],
    }


def inspect_undefine_plan(
    uri: str,
    domain_uuid: str,
    *,
    delete_storage: bool = False,
) -> dict[str, Any]:
    """Return an explicit pre-confirmation plan for undefining a domain."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    conn, _state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")
    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        plan = _build_undefine_plan_on_conn(conn, libvirt, dom, delete_storage=delete_storage)
        # Strip internal item dicts from public IPC response
        public_plan = {k: v for k, v in plan.items() if k != "removableItems"}
        return public_plan
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _undefine_domain_object(
    dom: Any,
    libvirt_mod: Any,
    *,
    delete_nvram: bool,
    has_nvram: bool,
) -> None:
    """Undefine a persistent domain without silently removing snapshots or managed-save state."""
    flags = 0
    if has_nvram:
        if delete_nvram:
            flags |= int(getattr(libvirt_mod, "VIR_DOMAIN_UNDEFINE_NVRAM", 0))
        else:
            flags |= int(getattr(libvirt_mod, "VIR_DOMAIN_UNDEFINE_KEEP_NVRAM", 0))

    if flags == 0:
        dom.undefine()
        return

    try:
        dom.undefineFlags(flags)
    except libvirt_mod.libvirtError as exc:
        err_code = exc.get_error_code()
        no_support = getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1)
        invalid_arg = getattr(libvirt_mod, "VIR_ERR_INVALID_ARG", -1)
        # Only fall back to dom.undefine() when the driver itself doesn't implement undefineFlags
        # (such as test:///default); never silently drop KEEP_NVRAM on real QEMU if rejected otherwise.
        if err_code in (no_support, invalid_arg):
            dom.undefine()
        else:
            raise


def _domain_still_exists(conn: Any, domain_uuid: str, libvirt_mod: Any) -> tuple[bool, bool]:
    """Return ``(exists, is_active)`` after undefining to detect concurrent activation."""
    try:
        dom = conn.lookupByUUIDString(domain_uuid)
    except libvirt_mod.libvirtError as exc:
        no_domain = getattr(libvirt_mod, "VIR_ERR_NO_DOMAIN", -1)
        if exc.get_error_code() == no_domain:
            return False, False
        # Ambiguous lookup failure -> treat as existing so storage is preserved.
        return True, True
    try:
        return True, bool(dom.isActive())
    except Exception:
        return True, True


def domain_undefine(uri: str, domain_uuid: str, *, delete_storage: bool = False) -> dict[str, Any]:
    """Safely undefine an inactive persistent domain, with TOCTOU & shared-disk protection."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    conn, _state, _err = open_connection(uri, require_write=True)
    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        plan = _build_undefine_plan_on_conn(conn, libvirt, dom, delete_storage=delete_storage)

        if not plan["canProceed"]:
            first = plan["blockers"][0]
            raise BackendError(
                first["code"],
                first["message"],
                details={"uuid": normalized, "blockers": plan["blockers"]},
            )

        name = plan["name"]
        removable = plan["removableItems"]
        skipped = list(plan["skippedStorage"])
        has_nvram = plan["nvramAction"] != "none"

        # Undefine the domain definition FIRST so failed undefines never delete disk data.
        try:
            _undefine_domain_object(
                dom,
                libvirt,
                delete_nvram=delete_storage,
                has_nvram=has_nvram,
            )
        except libvirt.libvirtError as exc:
            raise BackendError(
                "LIBVIRT_ERROR",
                f"Failed to undefine domain '{name}': {exc}",
                details={"uuid": normalized},
            ) from exc

        removed_storage: list[str] = []
        failed_storage: list[dict[str, str]] = []
        preserved_storage: list[str] = list(plan["storagePreserved"])

        if delete_storage and removable:
            # Post-undefine TOCTOU guard: verify the domain actually disappeared (was NOT
            # concurrently started and converted into a running transient guest).
            still_exists, is_active = _domain_still_exists(conn, normalized, libvirt)
            if still_exists:
                preserved_storage = [item["display"] for item in removable]
                raise BackendError(
                    "CONCURRENT_ACTIVATION",
                    (
                        f"Domain '{name}' is still present"
                        + (" and active" if is_active else "")
                        + " after undefine (concurrent start detected). "
                        "Aborted storage deletion and preserved all disk images."
                    ),
                    details={
                        "uuid": normalized,
                        "stillActive": is_active,
                        "preservedStorage": preserved_storage,
                    },
                )

            # Re-verify exclusive ownership across ALL remaining domains right before unlink.
            post_conflicts, post_ambiguities = _evaluate_storage_exclusivity(
                conn, libvirt, removable, exclude_uuid=None
            )
            if post_conflicts or post_ambiguities:
                preserved_storage = [item["display"] for item in removable]
                raise BackendError(
                    "STORAGE_DELETE_ABORTED",
                    (
                        f"Domain '{name}' was undefined, but storage deletion was aborted because "
                        "exclusive ownership could no longer be guaranteed. All disk images were preserved."
                    ),
                    details={
                        "uuid": normalized,
                        "conflicts": post_conflicts,
                        "ambiguities": post_ambiguities,
                        "preservedStorage": preserved_storage,
                    },
                )

            for item in removable:
                if item["kind"] == "file":
                    path = item["path"]
                    try:
                        if os.path.lexists(path):
                            os.unlink(path)
                            removed_storage.append(path)
                        else:
                            skipped.append({"target": item["target"], "reason": f"missing file ({path})"})
                    except OSError as exc:
                        failed_storage.append({"path": path, "error": str(exc)})
                elif item["kind"] == "volume":
                    ref = f"{item['pool']}/{item['volume']}"
                    try:
                        pool = conn.storagePoolLookupByName(item["pool"])
                        vol = pool.storageVolLookupByName(item["volume"])
                        vol.delete(0)
                        removed_storage.append(ref)
                    except Exception as exc:
                        failed_storage.append({"path": ref, "error": str(exc)})

        return {
            "uuid": normalized,
            "name": name,
            "action": "undefine_with_storage" if delete_storage else "undefine",
            "nvramAction": plan["nvramAction"],
            "removedStorage": removed_storage,
            "preservedStorage": preserved_storage,
            "skippedStorage": skipped,
            "failedStorage": failed_storage,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
