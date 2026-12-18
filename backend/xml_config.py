"""Phase 3.0 safe libvirt XML mutation foundation.

Invariants enforced on every persistent configuration change:
1. Reads inactive persistent XML (preferring ``VIR_DOMAIN_XML_INACTIVE | VIR_DOMAIN_XML_SECURE``).
2. Identifies target devices explicitly (disk target ``dev`` or NIC ``mac``) — never assumes ``vda`` or index 0.
3. Requires a SHA-256 configuration fingerprint matching the current inactive XML to detect external edits.
4. Preserves all XML namespaces (e.g., ``xmlns:qemu``, ``xmlns:libosinfo``) and unrelated configuration.
5. Validates modified XML before defining (including ``VIR_DOMAIN_DEFINE_VALIDATE`` where supported).
6. Retains a rollback backup, re-reads the defined XML, and verifies the resulting change.
7. Never automatically overwrites a newer external configuration during rollback.
8. Checks snapshot-disk relationships before allowing storage-altering mutations.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import threading
import xml.etree.ElementTree as ET
from xml.sax.saxutils import quoteattr as _xml_quoteattr
from typing import Any, Callable

from backend.domains import (
    _import_libvirt,
    _lookup_domain_by_uuid,
    extract_domain_xml_metadata,
    open_connection,
)
from backend.validation import BackendError, validate_uuid

_CONFIG_FP_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_MAC_RE = re.compile(r"\A([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z")
_RESERVED_NS_PREFIX_RE = re.compile(r"\Ans\d+\Z")
_NCNAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9._-]*\Z")
_NS_SERIALIZE_LOCK = threading.Lock()


class _NamespaceMap(dict):
    """Dict of ``{prefix: uri}`` plus full namespace declaration metadata for safe round-tripping."""

    def __init__(
        self,
        mapping: dict[str, str] | None = None,
        *,
        all_bindings: list[tuple[str, str]] | None = None,
        root_bindings: list[tuple[str, str]] | None = None,
        unsupported_reason: str | None = None,
    ) -> None:
        super().__init__(mapping or {})
        self.all_bindings: list[tuple[str, str]] = list(all_bindings or [])
        self.root_bindings: list[tuple[str, str]] = list(root_bindings or [])
        self.unsupported_reason: str | None = unsupported_reason


def compute_config_fingerprint(domain_uuid: str, inactive_xml: str) -> str:
    """Compute a deterministic SHA-256 fingerprint for a domain's inactive persistent XML."""
    hasher = hashlib.sha256()
    hasher.update(domain_uuid.lower().encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update(inactive_xml.encode("utf-8"))
    return hasher.hexdigest()


def validate_config_fingerprint(value: Any) -> str:
    if not isinstance(value, str) or _CONFIG_FP_RE.fullmatch(value) is None:
        raise BackendError(
            "INVALID_FINGERPRINT",
            "A valid configuration fingerprint is required before modifying VM XML.",
        )
    return value


def read_inactive_domain_xml(
    dom: Any,
    libvirt_mod: Any,
    *,
    require_secure: bool = False,
) -> str:
    """Read inactive persistent XML while preserving security-sensitive attributes when permitted.

    When ``require_secure`` is True (for mutation paths), an ``OPERATION_DENIED`` or
    ``AUTH_FAILED`` error refuses to fall back to redacted XML so secrets/passwords are
    never silently stripped on ``defineXML``.
    """
    xml_text, _secure = read_inactive_domain_xml_with_meta(
        dom, libvirt_mod, require_secure=require_secure
    )
    return xml_text


def read_inactive_domain_xml_with_meta(
    dom: Any,
    libvirt_mod: Any,
    *,
    require_secure: bool = False,
) -> tuple[str, bool]:
    """Return ``(inactive_xml, secure_xml_used)`` for a persistent domain."""
    if not dom.isPersistent():
        raise BackendError(
            "INVALID_STATE",
            f"Domain '{dom.name()}' is transient and has no persistent XML configuration.",
            details={"uuid": dom.UUIDString().lower()},
        )

    inactive_flag = int(getattr(libvirt_mod, "VIR_DOMAIN_XML_INACTIVE", 2))
    secure_flag = int(getattr(libvirt_mod, "VIR_DOMAIN_XML_SECURE", 1))
    no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1))
    op_denied = int(getattr(libvirt_mod, "VIR_ERR_OPERATION_DENIED", -1))
    auth_fail = int(getattr(libvirt_mod, "VIR_ERR_AUTH_FAILED", -1))

    try:
        return dom.XMLDesc(inactive_flag | secure_flag), True
    except libvirt_mod.libvirtError as exc:
        code = exc.get_error_code()
        if code in (no_support, op_denied, auth_fail):
            if require_secure:
                raise BackendError(
                    "XML_SECURE_REQUIRED",
                    (
                        f"Cannot read full secure XML for '{dom.name()}'; refusing mutation "
                        "to avoid stripping protected attributes."
                    ),
                    details={"uuid": dom.UUIDString().lower()},
                ) from exc
            return dom.XMLDesc(inactive_flag), False
        raise BackendError(
            "LIBVIRT_ERROR",
            f"Unable to read inactive persistent XML for '{dom.name()}': {exc}",
            details={"uuid": dom.UUIDString().lower()},
        ) from exc


def _collect_ns_bindings(xml_text: str) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Return ``(all_bindings, root_bindings)`` declared in ``xml_text``."""
    all_bindings: list[tuple[str, str]] = []
    root_bindings: list[tuple[str, str]] = []
    pending: list[tuple[str, str]] = []
    depth = 0
    for event, elem in ET.iterparse(io.StringIO(xml_text), events=("start", "start-ns", "end")):
        if event == "start-ns":
            prefix, uri = elem
            pending.append((prefix or "", uri or ""))
        elif event == "start":
            if pending:
                all_bindings.extend(pending)
                if depth == 0:
                    root_bindings.extend(pending)
                pending = []
            depth += 1
        elif event == "end":
            depth -= 1
    return all_bindings, root_bindings


def parse_domain_xml(xml_text: str) -> tuple[ET.Element, dict[str, str]]:
    """Parse domain XML while capturing all declared namespace prefix bindings."""
    try:
        all_bindings, root_bindings = _collect_ns_bindings(xml_text)
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise BackendError("XML_PARSE_ERROR", f"Malformed domain XML: {exc}") from exc

    mapping: dict[str, str] = {}
    unsupported_reason: str | None = None
    for prefix, uri in all_bindings:
        if not uri:
            continue
        if not prefix:
            unsupported_reason = (
                unsupported_reason
                or f"Domain XML uses default namespace '{uri}', which cannot be safely round-tripped."
            )
            continue
        if _RESERVED_NS_PREFIX_RE.fullmatch(prefix):
            unsupported_reason = (
                unsupported_reason
                or f"Domain XML declares reserved namespace prefix 'xmlns:{prefix}', which cannot be safely preserved."
            )
            continue
        if prefix in mapping and mapping[prefix] != uri:
            unsupported_reason = (
                unsupported_reason
                or f"Domain XML rebinds namespace prefix 'xmlns:{prefix}' to multiple URIs."
            )
            continue
        mapping[prefix] = uri

    ns_map = _NamespaceMap(
        mapping,
        all_bindings=all_bindings,
        root_bindings=root_bindings,
        unsupported_reason=unsupported_reason,
    )
    return root, ns_map


def _inject_root_namespaces(xml_text: str, missing_root_ns: list[tuple[str, str]]) -> str:
    """Re-attach root ``xmlns:prefix`` declarations that ElementTree dropped (e.g., attribute-value-only)."""
    if not missing_root_ns:
        return xml_text
    match = re.search(r"<([A-Za-z_][A-Za-z0-9._:-]*)([^>]*?)(/?)>", xml_text)
    if match is None:
        raise BackendError("XML_UNSUPPORTED_NAMESPACE", "Unable to locate root element for namespace preservation.")
    injected_parts: list[str] = []
    for prefix, uri in missing_root_ns:
        if not _NCNAME_RE.fullmatch(prefix) or _RESERVED_NS_PREFIX_RE.fullmatch(prefix):
            raise BackendError(
                "XML_UNSUPPORTED_NAMESPACE",
                f"Cannot safely preserve unsupported namespace prefix 'xmlns:{prefix}'.",
            )
        injected_parts.append(f" xmlns:{prefix}={_xml_quoteattr(uri)}")
    insert_pos = match.start(3)
    return xml_text[:insert_pos] + "".join(injected_parts) + xml_text[insert_pos:]


def serialize_domain_xml(root: ET.Element, namespaces: dict[str, str]) -> str:
    """Serialize domain XML while preserving namespace bindings and failing closed on unsupported forms."""
    unsupported_reason = getattr(namespaces, "unsupported_reason", None)
    if unsupported_reason:
        raise BackendError("XML_UNSUPPORTED_NAMESPACE", unsupported_reason)

    for prefix in namespaces.keys():
        if not prefix or _RESERVED_NS_PREFIX_RE.fullmatch(prefix) or not _NCNAME_RE.fullmatch(prefix):
            raise BackendError(
                "XML_UNSUPPORTED_NAMESPACE",
                f"Unsupported or reserved XML namespace prefix 'xmlns:{prefix}' cannot be safely serialized.",
            )

    with _NS_SERIALIZE_LOCK:
        for prefix, uri in namespaces.items():
            ET.register_namespace(prefix, uri)
        serialized = ET.tostring(root, encoding="unicode")

    all_expected: list[tuple[str, str]] = list(getattr(namespaces, "all_bindings", []))
    root_expected: list[tuple[str, str]] = list(getattr(namespaces, "root_bindings", []))
    if not all_expected and namespaces:
        all_expected = list(namespaces.items())
        root_expected = list(namespaces.items())

    if all_expected:
        try:
            actual_all, _actual_root = _collect_ns_bindings(serialized)
        except ET.ParseError as exc:
            raise BackendError("XML_VALIDATION_ERROR", f"Serialized domain XML is malformed: {exc}") from exc

        actual_set = set(actual_all)
        actual_prefixes = {p for p, _u in actual_all if p}
        missing_root = [
            (p, u) for (p, u) in root_expected if u and (p, u) not in actual_set and p not in actual_prefixes
        ]
        if missing_root:
            serialized = _inject_root_namespaces(serialized, missing_root)
            try:
                actual_all, _actual_root = _collect_ns_bindings(serialized)
            except ET.ParseError as exc:
                raise BackendError(
                    "XML_UNSUPPORTED_NAMESPACE",
                    f"Namespace preservation produced invalid XML: {exc}",
                ) from exc
            actual_set = set(actual_all)

        still_missing = [(p, u) for (p, u) in all_expected if u and (p, u) not in actual_set]
        if still_missing:
            labels = ", ".join(f"xmlns:{p}='{u}'" if p else f"xmlns='{u}'" for p, u in still_missing)
            raise BackendError(
                "XML_UNSUPPORTED_NAMESPACE",
                f"Cannot safely preserve XML namespace declaration(s) ({labels}); refusing XML mutation.",
            )

    return serialized


def extract_hardware_config(root: ET.Element) -> dict[str, Any]:
    """Extract persistent vCPU, memory, CPU mode, and firmware details from domain XML."""
    vcpu_el = root.find("vcpu")
    vcpus_max = 0
    vcpus_current = 0
    if vcpu_el is not None and (vcpu_el.text or "").strip().isdigit():
        vcpus_max = int(vcpu_el.text.strip())
        cur_attr = vcpu_el.attrib.get("current", "").strip()
        vcpus_current = int(cur_attr) if cur_attr.isdigit() else vcpus_max

    def _to_kib(el: ET.Element | None) -> int:
        if el is None or not (el.text or "").strip().isdigit():
            return 0
        raw = int(el.text.strip())
        unit = (el.attrib.get("unit") or "KiB").strip()
        if unit in ("b", "bytes"):
            return raw // 1024
        if unit in ("KB", "k"):
            return (raw * 1000) // 1024
        if unit in ("KiB", "K"):
            return raw
        if unit in ("MiB", "M"):
            return raw * 1024
        if unit in ("MB",):
            return (raw * 1000 * 1000) // 1024
        if unit in ("GiB", "G"):
            return raw * 1024 * 1024
        if unit in ("GB",):
            return (raw * 1000 * 1000 * 1000) // 1024
        return raw

    mem_max_kib = _to_kib(root.find("memory"))
    cur_mem_el = root.find("currentMemory")
    mem_cur_kib = _to_kib(cur_mem_el) if cur_mem_el is not None else mem_max_kib

    cpu_el = root.find("cpu")
    cpu_mode = cpu_el.attrib.get("mode") if cpu_el is not None else None
    meta = extract_domain_xml_metadata(ET.tostring(root, encoding="unicode"))

    return {
        "vcpusMax": vcpus_max,
        "vcpusCurrent": vcpus_current,
        "memoryMaxKiB": mem_max_kib,
        "memoryCurrentKiB": mem_cur_kib,
        "memoryMaxMiB": mem_max_kib // 1024,
        "memoryCurrentMiB": mem_cur_kib // 1024,
        "cpuMode": cpu_mode,
        "firmware": meta["firmware"],
    }


def extract_disks_config(root: ET.Element) -> list[dict[str, Any]]:
    """Enumerate all configured disk devices with exact target names and source identities."""
    disks: list[dict[str, Any]] = []
    devices = root.find("devices")
    if devices is None:
        return disks

    for disk in devices.findall("disk"):
        device = disk.attrib.get("device", "disk")
        disk_type = disk.attrib.get("type", "")
        snapshot_policy = disk.attrib.get("snapshot", "").strip().lower() or None
        driver_el = disk.find("driver")
        driver_type = driver_el.attrib.get("type") if driver_el is not None else None
        target_el = disk.find("target")
        target_dev = target_el.attrib.get("dev", "").strip() if target_el is not None else ""
        bus = target_el.attrib.get("bus", "").strip() if target_el is not None else ""
        readonly = disk.find("readonly") is not None
        shareable = disk.find("shareable") is not None

        source_el = disk.find("source")
        source_kind = "none"
        source_value: str | None = None
        source_canonical: str | None = None
        source_ambiguous = False
        pool_name: str | None = None
        vol_name: str | None = None

        if source_el is not None:
            if "file" in source_el.attrib:
                source_kind = "file"
                source_value = source_el.attrib["file"]
                source_canonical = f"file:{os.path.realpath(os.path.normpath(source_value))}"
            elif "dev" in source_el.attrib:
                source_kind = "block"
                source_value = source_el.attrib["dev"]
                source_canonical = f"block:{os.path.realpath(os.path.normpath(source_value))}"
            elif "pool" in source_el.attrib and "volume" in source_el.attrib:
                source_kind = "volume"
                pool_name = source_el.attrib["pool"]
                vol_name = source_el.attrib["volume"]
                source_value = f"{pool_name}/{vol_name}"
                source_canonical = f"volume:{pool_name}/{vol_name}"
            elif disk_type == "network" or "protocol" in source_el.attrib:
                source_kind = "network"
                proto = (source_el.attrib.get("protocol") or "").strip()
                net_name = (source_el.attrib.get("name") or "").strip()
                extra_src_attrs = ",".join(
                    f"{k}={v}"
                    for k, v in sorted(source_el.attrib.items())
                    if k not in ("protocol", "name")
                )
                cfg_el = source_el.find("config")
                cfg_file = (cfg_el.attrib.get("file") or "").strip() if cfg_el is not None else ""
                host_els = source_el.findall("host")
                host_identities: list[str] = []
                host_displays: list[str] = []

                if not proto:
                    source_ambiguous = True

                for h in host_els:
                    transport = (h.attrib.get("transport") or "tcp").strip().lower()
                    raw_socket = (h.attrib.get("socket") or "").strip()
                    canon_socket = (
                        os.path.realpath(os.path.normpath(raw_socket)) if raw_socket else ""
                    )
                    h_name = (h.attrib.get("name") or "").strip()
                    h_port = (h.attrib.get("port") or "").strip()
                    extra_h_attrs = ",".join(
                        f"{k}={v}"
                        for k, v in sorted(h.attrib.items())
                        if k not in ("transport", "socket", "name", "port")
                    )
                    if transport == "unix":
                        if not raw_socket:
                            source_ambiguous = True
                        host_displays.append(f"unix:{raw_socket}")
                    else:
                        if not h_name and not raw_socket:
                            source_ambiguous = True
                        ep = f"{h_name}:{h_port}" if h_port else h_name
                        if raw_socket:
                            ep = f"{ep}[socket={raw_socket}]"
                        host_displays.append(f"{transport}:{ep}")
                    host_identities.append(
                        f"t={transport}|h={h_name}|p={h_port}|s={raw_socket}|cs={canon_socket}|x={extra_h_attrs}"
                    )

                host_identities.sort()
                host_displays.sort()
                if not host_els and not net_name and not cfg_file:
                    source_ambiguous = True

                endpoint_summary = ",".join(host_displays)
                if net_name and endpoint_summary:
                    source_value = f"{proto}://{net_name} ({endpoint_summary})"
                elif endpoint_summary:
                    source_value = f"{proto}://{endpoint_summary}"
                elif net_name:
                    source_value = f"{proto}://{net_name}"
                else:
                    source_value = proto or None

                source_canonical = (
                    f"network:proto={proto}|name={net_name}|cfg={cfg_file}"
                    f"|attrs={extra_src_attrs}|hosts={';'.join(host_identities)}"
                )
            elif "dir" in source_el.attrib:
                source_kind = "dir"
                source_value = source_el.attrib["dir"]
                source_canonical = f"dir:{os.path.realpath(os.path.normpath(source_value))}"
            elif source_el.attrib:
                source_kind = "other"
                pairs = ",".join(f"{k}={v}" for k, v in sorted(source_el.attrib.items()))
                source_value = pairs
                source_canonical = f"other:{pairs}"
        elif disk_type == "network":
            source_kind = "network"
            source_ambiguous = True

        disks.append(
            {
                "target": target_dev,
                "bus": bus,
                "device": device,
                "type": disk_type,
                "driverType": driver_type,
                "sourceKind": source_kind,
                "source": source_value,
                "sourceIdentity": source_canonical,
                "sourceAmbiguous": source_ambiguous,
                "pool": pool_name,
                "volume": vol_name,
                "readonly": readonly,
                "shareable": shareable,
                "writable": (device == "disk" and not readonly),
                "snapshotPolicy": snapshot_policy,
            }
        )
    return disks


def extract_disk_identity_map(xml_text: str) -> tuple[dict[str, dict[str, Any]], str | None]:
    """Return ``{target_dev: disk_info}`` from domain XML for exact drift comparisons."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return {}, f"Unable to parse domain XML disks: {exc}"

    mapping: dict[str, dict[str, Any]] = {}
    for disk in extract_disks_config(root):
        dev = disk["target"]
        if not dev:
            return {}, "Domain XML contains a disk missing a target device name."
        if dev in mapping:
            return {}, f"Domain XML contains duplicate disk target '{dev}'."
        if disk.get("sourceAmbiguous"):
            return {}, f"Disk '{dev}' has an ambiguous network source identity; cannot safely compare."
        mapping[dev] = disk
    return mapping, None


def compare_domain_disks_to_snapshot(
    current_xml: str,
    snapshot_domain_xml: str,
) -> list[str]:
    """Compare current domain disk layout against a snapshot's embedded ``<domain>`` XML.

    Returns a list of human-readable mismatch explanations (empty when identical).
    """
    cur_map, cur_err = extract_disk_identity_map(current_xml)
    if cur_err:
        return [cur_err]
    snap_map, snap_err = extract_disk_identity_map(snapshot_domain_xml)
    if snap_err:
        return [snap_err]

    mismatches: list[str] = []
    all_devs = sorted(set(cur_map.keys()) | set(snap_map.keys()))

    for dev in all_devs:
        in_cur = dev in cur_map
        in_snap = dev in snap_map
        if in_snap and not in_cur:
            mismatches.append(
                f"Snapshot references disk '{dev}' ({snap_map[dev]['source'] or 'no media'}), "
                "which is no longer attached to the VM."
            )
            continue
        if in_cur and not in_snap:
            mismatches.append(
                f"Current VM has disk '{dev}' ({cur_map[dev]['source'] or 'no media'}), "
                "which did not exist in the snapshot."
            )
            continue

        cur = cur_map[dev]
        snp = snap_map[dev]
        if cur["device"] != snp["device"] or cur["writable"] != snp["writable"]:
            mismatches.append(
                f"Disk '{dev}' mode/writability changed since snapshot "
                f"(current: {cur['device']}/{'rw' if cur['writable'] else 'ro'}, "
                f"snapshot: {snp['device']}/{'rw' if snp['writable'] else 'ro'})."
            )
        elif cur["sourceIdentity"] != snp["sourceIdentity"] or cur["source"] != snp["source"]:
            mismatches.append(
                f"Disk '{dev}' source changed since snapshot "
                f"(current: '{cur['source'] or 'none'}', snapshot: '{snp['source'] or 'none'}')."
            )
        elif (cur["driverType"] or "") != (snp["driverType"] or ""):
            mismatches.append(
                f"Disk '{dev}' driver format changed since snapshot "
                f"(current: '{cur['driverType'] or 'unknown'}', snapshot: '{snp['driverType'] or 'unknown'}')."
            )
        elif (cur["bus"] or "") != (snp["bus"] or ""):
            mismatches.append(
                f"Disk '{dev}' bus changed since snapshot "
                f"(current: '{cur['bus'] or 'unknown'}', snapshot: '{snp['bus'] or 'unknown'}')."
            )

    return mismatches


def find_disk_element(root: ET.Element, target_dev: str) -> ET.Element:
    """Locate the unique ``<disk>`` element for ``target_dev`` (never assumes ``vda``)."""
    if not isinstance(target_dev, str) or not target_dev.strip():
        raise BackendError("INVALID_PARAM", "Disk target device name must be a non-empty string.")
    devices = root.find("devices")
    if devices is None:
        raise BackendError("DEVICE_NOT_FOUND", f"Disk target '{target_dev}' not found.")

    matches = []
    for disk in devices.findall("disk"):
        t = disk.find("target")
        if t is not None and t.attrib.get("dev", "").strip() == target_dev:
            matches.append(disk)

    if not matches:
        raise BackendError("DEVICE_NOT_FOUND", f"Disk target '{target_dev}' not found.")
    if len(matches) > 1:
        raise BackendError("AMBIGUOUS_DEVICE", f"Multiple disk elements matched target '{target_dev}'.")
    return matches[0]


def extract_interfaces_config(root: ET.Element) -> list[dict[str, Any]]:
    """Enumerate all configured network interfaces keyed by MAC address."""
    interfaces: list[dict[str, Any]] = []
    devices = root.find("devices")
    if devices is None:
        return interfaces

    for iface in devices.findall("interface"):
        iface_type = iface.attrib.get("type", "")
        source_el = iface.find("source")
        source_name = ""
        if source_el is not None:
            source_name = (
                source_el.attrib.get("network")
                or source_el.attrib.get("bridge")
                or source_el.attrib.get("dev")
                or ""
            )
        mac_el = iface.find("mac")
        mac = mac_el.attrib.get("address", "").strip().lower() if mac_el is not None else ""
        model_el = iface.find("model")
        model = model_el.attrib.get("type") if model_el is not None else None
        target_el = iface.find("target")
        target = target_el.attrib.get("dev") if target_el is not None else None
        interfaces.append(
            {
                "mac": mac or None,
                "type": iface_type,
                "source": source_name,
                "model": model,
                "target": target,
            }
        )
    return interfaces


def find_interface_element(root: ET.Element, mac_address: str) -> ET.Element:
    """Locate the unique ``<interface>`` element by MAC address."""
    if not isinstance(mac_address, str) or _MAC_RE.fullmatch(mac_address.strip()) is None:
        raise BackendError("INVALID_PARAM", "Interface MAC address must be a valid MAC (xx:xx:xx:xx:xx:xx).")
    needle = mac_address.strip().lower()
    devices = root.find("devices")
    if devices is None:
        raise BackendError("DEVICE_NOT_FOUND", f"Interface with MAC '{needle}' not found.")

    matches = []
    for iface in devices.findall("interface"):
        mac_el = iface.find("mac")
        if mac_el is not None and mac_el.attrib.get("address", "").strip().lower() == needle:
            matches.append(iface)

    if not matches:
        raise BackendError("DEVICE_NOT_FOUND", f"Interface with MAC '{needle}' not found.")
    if len(matches) > 1:
        raise BackendError("AMBIGUOUS_DEVICE", f"Multiple interfaces matched MAC '{needle}'.")
    return matches[0]


def check_snapshot_disk_conflict(
    dom: Any,
    libvirt_mod: Any,
    target_dev: str,
) -> None:
    """Block disk mutations when existing snapshots reference or depend on ``target_dev``.

    Fails closed on unexpected libvirt errors (tolerates ``VIR_ERR_NO_SUPPORT``).
    """
    no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1))
    try:
        snaps = dom.listAllSnapshots(0)
    except Exception as exc:
        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
        if err_code == no_support:
            return
        raise BackendError(
            "DEPENDENCY_CHECK_FAILED",
            f"Unable to verify existing snapshots before modifying disk '{target_dev}': {exc}",
        ) from exc

    if not snaps:
        return

    affected: list[str] = []
    incomplete: list[tuple[str, str]] = []
    for snap in snaps:
        snap_name = snap.getName()
        try:
            snap_xml = snap.getXMLDesc(0)
            sroot = ET.fromstring(snap_xml)
        except Exception as exc:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Unable to inspect snapshot '{snap_name}' before modifying disk '{target_dev}': {exc}",
            ) from exc

        disk_nodes = sroot.findall("./disks/disk")
        dom_el = sroot.find("domain")
        devices_el = dom_el.find("devices") if dom_el is not None else None
        dom_disk_nodes = devices_el.findall("disk") if devices_el is not None else []

        # Check explicit references first (both <disks><disk name=...> and <domain><devices><disk>)
        found = False
        has_unnamed_snap_disk = False
        for d in disk_nodes:
            dname = d.attrib.get("name", "").strip()
            if not dname:
                has_unnamed_snap_disk = True
            elif dname == target_dev:
                found = True

        has_untargeted_dom_disk = False
        for disk_el in dom_disk_nodes:
            t = disk_el.find("target")
            tdev = t.attrib.get("dev", "").strip() if t is not None else ""
            if not tdev:
                has_untargeted_dom_disk = True
            elif tdev == target_dev:
                found = True

        if found:
            affected.append(snap_name)
            continue

        # To prove target_dev is independent of this snapshot, require complete <domain><devices>
        # metadata (rejecting missing <domain>, empty <domain/>, legacy UUID-only <domain>, or
        # untargeted disk elements).
        if dom_el is None or devices_el is None:
            incomplete.append((snap_name, "missing embedded <domain><devices> metadata"))
        elif has_untargeted_dom_disk:
            incomplete.append((snap_name, "embedded domain disk missing <target dev>"))
        elif has_unnamed_snap_disk:
            incomplete.append((snap_name, "snapshot <disk> entry missing name attribute"))

    if affected:
        raise BackendError(
            "SNAPSHOT_CONFLICT",
            (
                f"Cannot modify or relink disk '{target_dev}' while snapshots reference it "
                f"({', '.join(sorted(affected))}). Delete or reconcile snapshots first."
            ),
            details={"target": target_dev, "snapshots": sorted(affected)},
        )

    if incomplete:
        reasons = "; ".join(f"'{n}' ({r})" for n, r in sorted(incomplete))
        raise BackendError(
            "DEPENDENCY_CHECK_FAILED",
            (
                f"Cannot verify disk '{target_dev}' independence from snapshot(s): {reasons}. "
                "Refusing disk edit."
            ),
            details={"target": target_dev, "snapshots": sorted(n for n, _ in incomplete)},
        )


def _define_xml_validated(conn: Any, xml_text: str, libvirt_mod: Any) -> Any:
    """Define persistent domain XML with RelaxNG schema validation when supported."""
    validate_flag = int(getattr(libvirt_mod, "VIR_DOMAIN_DEFINE_VALIDATE", 1))
    no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1))
    try:
        return conn.defineXMLFlags(xml_text, validate_flag)
    except libvirt_mod.libvirtError as exc:
        if exc.get_error_code() == no_support:
            return conn.defineXML(xml_text)
        raise


def _validate_identity_preserved(before_root: ET.Element, after_xml: str) -> None:
    """Ensure XML mutation produced well-formed XML and never altered domain UUID or name."""
    try:
        after_root = ET.fromstring(after_xml)
    except ET.ParseError as exc:
        raise BackendError("XML_VALIDATION_ERROR", f"Mutated XML is malformed: {exc}") from exc

    for tag in ("uuid", "name"):
        old_val = (before_root.findtext(tag) or "").strip()
        new_val = (after_root.findtext(tag) or "").strip()
        if old_val and old_val != new_val:
            raise BackendError(
                "XML_VALIDATION_ERROR",
                f"XML mutation illegally altered domain <{tag}>.",
            )


def _memory_text_to_kib(text: str, unit: str) -> int | None:
    raw_s = text.strip()
    if not raw_s.isdigit():
        return None
    raw = int(raw_s)
    u = (unit or "KiB").strip()
    if u in ("b", "bytes"):
        return raw // 1024
    if u in ("KB", "k"):
        return (raw * 1000) // 1024
    if u in ("KiB", "K"):
        return raw
    if u in ("MiB", "M"):
        return raw * 1024
    if u == "MB":
        return (raw * 1000 * 1000) // 1024
    if u in ("GiB", "G"):
        return raw * 1024 * 1024
    if u == "GB":
        return (raw * 1000 * 1000 * 1000) // 1024
    return None


def _canonicalize_element(el: ET.Element, depth: int = 0) -> tuple[Any, ...]:
    """Produce a canonical structural tuple accounting for safe libvirt XML normalization."""
    tag = el.tag
    text = (el.text or "").strip()
    attrib = dict(el.attrib)

    # Normalize <memory> / <currentMemory> units to KiB (libvirt commonly re-emits MiB/GiB as KiB)
    if depth == 1 and tag in ("memory", "currentMemory") and text:
        kib = _memory_text_to_kib(text, attrib.get("unit", "KiB"))
        if kib is not None:
            text = str(kib)
            attrib["unit"] = "KiB"

    # Normalize <vcpu current="N">N</vcpu> where libvirt may omit implicit current==max
    if depth == 1 and tag == "vcpu" and text and attrib.get("current", "").strip() == text:
        attrib.pop("current", None)

    norm_attrs = tuple(sorted(attrib.items()))
    norm_children = tuple(_canonicalize_element(child, depth + 1) for child in list(el))
    return (tag, norm_attrs, text, norm_children)


def _xml_matches_intended(intended_xml: str, actual_xml: str) -> bool:
    """Return True only when ``actual_xml`` can be attributed to ``intended_xml``."""
    try:
        intended_root = ET.fromstring(intended_xml)
        actual_root = ET.fromstring(actual_xml)
    except ET.ParseError:
        return False
    return _canonicalize_element(intended_root) == _canonicalize_element(actual_root)


def mutate_inactive_domain_xml(
    conn: Any,
    dom: Any,
    libvirt_mod: Any,
    *,
    expected_fingerprint: str,
    mutator_fn: Callable[[ET.Element], None],
    verify_fn: Callable[[str], str | None],
    precheck_fn: Callable[[Any, ET.Element, str], None] | None = None,
    predefine_inspect_fn: Callable[[Any], None] | None = None,
    predefine_recheck_fn: Callable[[Any], None] | None = None,
) -> dict[str, Any]:
    """Execute the complete Phase 3.0 safe XML mutation pipeline with ownership-verified rollback."""
    domain_uuid = dom.UUIDString().lower()
    expected_fp = validate_config_fingerprint(expected_fingerprint)

    # 1. Read inactive persistent XML (requiring secure XML) and capture backup
    backup_xml = read_inactive_domain_xml(dom, libvirt_mod, require_secure=True)
    current_fp = compute_config_fingerprint(domain_uuid, backup_xml)
    if current_fp != expected_fp:
        raise BackendError(
            "CONFIG_CHANGED",
            "VM configuration changed externally since it was loaded. Refresh and retry.",
            details={"uuid": domain_uuid},
        )

    # 2. Parse preserving namespaces and run optional prechecks
    root, namespaces = parse_domain_xml(backup_xml)
    if precheck_fn is not None:
        precheck_fn(dom, root, backup_xml)

    # 3. Apply targeted mutation & pre-define validation
    mutator_fn(root)
    new_xml = serialize_domain_xml(root, namespaces)
    orig_root, _ = parse_domain_xml(backup_xml)
    _validate_identity_preserved(orig_root, new_xml)

    # 4a. Run any expensive pre-define inspections (e.g. qemu-img / peer dependency scans)
    #     BEFORE the final fingerprint and fast-state gate so concurrent edits during slow
    #     inspections are always caught immediately prior to defineXMLFlags().
    if predefine_inspect_fn is not None:
        predefine_inspect_fn(dom)

    # 4b. Final tight gate immediately before defineXMLFlags(): re-read inactive secure XML
    #     fingerprint and run fast libvirt state/managed-save checks (separate libvirt calls
    #     cannot provide an atomic compare-and-mutate guarantee, so no slow I/O runs after this).
    latest_xml = read_inactive_domain_xml(dom, libvirt_mod, require_secure=True)
    if compute_config_fingerprint(domain_uuid, latest_xml) != expected_fp:
        raise BackendError(
            "CONFIG_CHANGED",
            "VM configuration changed externally immediately before saving. Aborted.",
            details={"uuid": domain_uuid},
        )
    if predefine_recheck_fn is not None:
        predefine_recheck_fn(dom)

    # 5. Define validated XML
    try:
        defined_dom = _define_xml_validated(conn, new_xml, libvirt_mod) or dom
    except libvirt_mod.libvirtError as exc:
        raise BackendError(
            "XML_DEFINE_FAILED",
            f"Libvirt rejected the modified configuration: {exc}",
            details={"uuid": domain_uuid},
        ) from exc

    # 6. Re-read defined inactive XML and verify result (distinct error if post-define read fails)
    try:
        defined_xml = read_inactive_domain_xml(defined_dom, libvirt_mod, require_secure=True)
    except Exception as exc:
        raise BackendError(
            "CONFIG_APPLIED_UNVERIFIED",
            (
                "Configuration was submitted to libvirt, but reading back the resulting "
                f"configuration failed ({exc}). Refresh and inspect the VM before retrying."
            ),
            details={
                "uuid": domain_uuid,
                "previousFingerprint": current_fp,
                "recoveryRequired": True,
                "readError": str(exc),
            },
        ) from exc

    written_fp = compute_config_fingerprint(domain_uuid, defined_xml)

    verify_error: str | None = None
    try:
        verify_error = verify_fn(defined_xml)
    except Exception as exc:
        verify_error = str(exc)

    if verify_error is None:
        return {
            "uuid": domain_uuid,
            "previousFingerprint": current_fp,
            "newFingerprint": written_fp,
            "xml": defined_xml,
        }

    # 7. Verification failed -> ONLY roll back when current config is provably our own intended write!
    # Check 1 (independent of first read-back): does defined_xml match our intended new_xml?
    if not _xml_matches_intended(new_xml, defined_xml):
        raise BackendError(
            "ROLLBACK_SKIPPED_EXTERNAL_CHANGE",
            (
                f"Post-save verification failed ({verify_error}), and automatic rollback was "
                "skipped because the current VM configuration does not match this plugin's write."
            ),
            details={
                "uuid": domain_uuid,
                "previousFingerprint": current_fp,
                "verificationError": verify_error,
                "recoveryRequired": True,
            },
        )

    # Check 2 (pre-rollback re-read): ensure no external edit occurred during verify_fn either.
    try:
        check_xml = read_inactive_domain_xml(defined_dom, libvirt_mod, require_secure=True)
    except Exception as exc:
        raise BackendError(
            "CONFIG_APPLIED_UNVERIFIED",
            (
                f"Post-save verification failed ({verify_error}) and re-reading the configuration "
                f"before rollback failed ({exc}). Automatic rollback was skipped; refresh and inspect."
            ),
            details={
                "uuid": domain_uuid,
                "previousFingerprint": current_fp,
                "verificationError": verify_error,
                "recoveryRequired": True,
                "readError": str(exc),
            },
        ) from exc

    check_fp = compute_config_fingerprint(domain_uuid, check_xml)
    if check_fp != written_fp or not _xml_matches_intended(new_xml, check_xml):
        raise BackendError(
            "ROLLBACK_SKIPPED_EXTERNAL_CHANGE",
            (
                f"Post-save verification failed ({verify_error}), and automatic rollback was "
                "skipped because another client modified the VM configuration afterward."
            ),
            details={
                "uuid": domain_uuid,
                "previousFingerprint": current_fp,
                "verificationError": verify_error,
                "recoveryRequired": True,
            },
        )

    try:
        try:
            restored_dom = _define_xml_validated(conn, backup_xml, libvirt_mod) or defined_dom
        except libvirt_mod.libvirtError:
            restored_dom = conn.defineXML(backup_xml) or defined_dom
        restored_xml = read_inactive_domain_xml(restored_dom, libvirt_mod, require_secure=True)
        restored_fp = compute_config_fingerprint(domain_uuid, restored_xml)
        if restored_fp != current_fp:
            raise BackendError(
                "ROLLBACK_FAILED",
                f"Post-save verification failed ({verify_error}) and rollback verification mismatched.",
                details={"uuid": domain_uuid, "previousFingerprint": current_fp, "recoveryRequired": True},
            )
    except BackendError:
        raise
    except Exception as exc:
        raise BackendError(
            "ROLLBACK_FAILED",
            f"Post-save verification failed ({verify_error}) and rollback failed: {exc}",
            details={"uuid": domain_uuid, "previousFingerprint": current_fp, "recoveryRequired": True},
        ) from exc

    raise BackendError(
        "VERIFICATION_FAILED_ROLLED_BACK",
        f"Configuration verification failed ({verify_error}); previous configuration was restored.",
        details={"uuid": domain_uuid, "verificationError": verify_error},
    )


def inspect_domain_config(uri: str, domain_uuid: str) -> dict[str, Any]:
    """Read-only Phase 3.0 inspection returning inactive config fingerprint, hardware, disks, and NICs."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    conn, _state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        inactive_xml, secure_xml = read_inactive_domain_xml_with_meta(dom, libvirt, require_secure=False)
        root, namespaces = parse_domain_xml(inactive_xml)
        config_fp = compute_config_fingerprint(normalized, inactive_xml)

        snapshot_count: int | None = None
        try:
            snapshot_count = int(dom.snapshotNum(0))
        except Exception:
            snapshot_count = None

        return {
            "uuid": normalized,
            "name": dom.name(),
            "persistent": bool(dom.isPersistent()),
            "secureXmlAvailable": secure_xml,
            "configFingerprint": config_fp,
            "namespaces": sorted(namespaces.keys()),
            "hardware": extract_hardware_config(root),
            "disks": extract_disks_config(root),
            "interfaces": extract_interfaces_config(root),
            "snapshotCount": snapshot_count,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
