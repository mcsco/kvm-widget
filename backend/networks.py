"""Phase 4.1 & 4.2 host virtual network discovery, DHCP leases, and safe lifecycle controls.

Invariants enforced:
- Dynamic discovery of all libvirt virtual networks (``conn.listAllNetworks``) and host Linux
  bridges (``/sys/class/net/*/bridge``) without hardcoding ``default`` or ``virbr0``.
- Networks are identified internally by lowercase RFC 4122 UUID (``networkLookupByUUIDString``)
  while preserving exact verbatim network names when matching domain ``<source network=.../>``.
- Graceful DHCP lease discovery (``net.DHCPLeases``): unsupported drivers or inactive networks
  return an empty lease list rather than failing discovery.
- Fail-closed pre-stop impact checks: stopping a network used by running VMs (or a transient
  network that disappears on stop) requires explicit confirmation bound to a SHA-256 plan
  fingerprint covering the affected running domains, rejecting newly started consumers with
  ``PLAN_CHANGED``.
- Every mutation re-reads state from a fresh libvirt handle to verify the resulting state.
"""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from typing import Any

from backend.domains import (
    _domain_state_name,
    _import_libvirt,
    open_connection,
)
from backend.networking import discover_network_options
from backend.validation import BackendError, validate_uuid

_PLAN_FP_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_LIBVIRT_MANAGED_FORWARD_MODES = frozenset({"isolated", "nat", "route", "open"})


def _read_network_bridge_and_mode(
    net: Any,
    *,
    active: bool = False,
    fail_closed: bool = False,
) -> tuple[str | None, str]:
    """Read a libvirt network's bridge name and forward mode, preserving exact bridge names.

    When ``fail_closed=True`` (used during stop impact inspection and stop execution),
    raises ``DEPENDENCY_CHECK_FAILED`` if bridge ownership cannot be established reliably.
    """
    bridge_name: str | None = None
    forward_mode = "isolated"
    net_label = ""
    try:
        net_label = str(net.name())
    except Exception:
        net_label = "unknown"

    try:
        xml_text = net.XMLDesc(0)
        nroot = ET.fromstring(xml_text)
    except Exception as exc:
        if fail_closed:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Unable to inspect network XML for '{net_label}' to verify bridge ownership: {exc}",
            ) from exc
        nroot = None

    if nroot is not None:
        b_el = nroot.find("bridge")
        if b_el is not None and b_el.attrib.get("name"):
            bridge_name = b_el.attrib["name"]
        fwd_el = nroot.find("forward")
        if fwd_el is not None:
            forward_mode = (fwd_el.attrib.get("mode") or "nat").strip().lower()

    if not bridge_name:
        try:
            b = net.bridgeName()
            if b:
                bridge_name = str(b)
        except Exception as exc:
            if fail_closed and active and forward_mode in _LIBVIRT_MANAGED_FORWARD_MODES:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to determine bridge name for active virtual network '{net_label}': {exc}",
                ) from exc

    return bridge_name, forward_mode


def _network_manages_bridge(bridge_name: str | None, forward_mode: str) -> bool:
    """Return True only when the libvirt network itself creates and owns ``bridge_name``."""
    return bool(bridge_name and forward_mode in _LIBVIRT_MANAGED_FORWARD_MODES)


def _merge_attached_domains_for_network(
    net_name: str,
    bridge_name: str | None,
    forward_mode: str,
    by_network: dict[str, list[dict[str, Any]]],
    by_bridge: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Combine network-attached and managed-bridge-attached domains, deduplicated by UUID."""
    merged: dict[str, dict[str, Any]] = {}

    def _add(entry: dict[str, Any], *, via_managed_bridge: bool) -> None:
        uid = str(entry["uuid"]).lower()
        existing = merged.get(uid)
        if existing is None:
            merged[uid] = {
                **entry,
                "viaManagedBridge": via_managed_bridge,
            }
        else:
            existing["running"] = bool(existing["running"] or entry["running"])
            existing["inActiveXml"] = bool(existing["inActiveXml"] or entry["inActiveXml"])
            existing["inInactiveXml"] = bool(existing["inInactiveXml"] or entry["inInactiveXml"])
            existing["viaManagedBridge"] = bool(existing["viaManagedBridge"] or via_managed_bridge)

    for d in by_network.get(net_name, []):
        _add(d, via_managed_bridge=False)

    if _network_manages_bridge(bridge_name, forward_mode) and bridge_name:
        for d in by_bridge.get(bridge_name, []):
            _add(d, via_managed_bridge=True)

    result = list(merged.values())
    result.sort(key=lambda d: (0 if d["running"] else 1, d["name"].lower(), d["uuid"]))
    return result


def _lookup_network_by_uuid(conn: Any, net_uuid: str, libvirt_mod: Any) -> Any:
    no_network = int(getattr(libvirt_mod, "VIR_ERR_NO_NETWORK", 43))
    try:
        return conn.networkLookupByUUIDString(net_uuid)
    except Exception as exc:
        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
        if err_code == no_network:
            raise BackendError(
                "NETWORK_NOT_FOUND",
                f"Virtual network '{net_uuid}' was not found.",
                details={"uuid": net_uuid},
            ) from exc
        raise BackendError(
            "LIBVIRT_ERROR",
            f"Unable to look up virtual network '{net_uuid}': {exc}",
            details={"uuid": net_uuid},
        ) from exc


def _parse_network_ip_ranges(xml_text: str) -> list[dict[str, Any]]:
    """Extract IP subnet and DHCP range metadata from a libvirt network XML document."""
    ranges: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return ranges

    for ip_el in root.findall("ip"):
        family = (ip_el.attrib.get("family") or "ipv4").strip().lower()
        address = (ip_el.attrib.get("address") or "").strip()
        netmask = (ip_el.attrib.get("netmask") or "").strip()
        prefix = (ip_el.attrib.get("prefix") or "").strip()
        dhcp_ranges: list[dict[str, str]] = []
        dhcp_el = ip_el.find("dhcp")
        if dhcp_el is not None:
            for r_el in dhcp_el.findall("range"):
                start = (r_el.attrib.get("start") or "").strip()
                end = (r_el.attrib.get("end") or "").strip()
                if start or end:
                    dhcp_ranges.append({"start": start, "end": end})
        if address:
            ranges.append(
                {
                    "family": family,
                    "address": address,
                    "netmask": netmask or None,
                    "prefix": prefix or None,
                    "dhcpRanges": dhcp_ranges,
                }
            )
    return ranges


def _read_network_leases(net: Any, active: bool, libvirt_mod: Any) -> tuple[list[dict[str, Any]], bool]:
    """Read DHCP leases for an active network, degrading gracefully when unsupported."""
    if not active:
        return [], True
    no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1))
    op_invalid = int(getattr(libvirt_mod, "VIR_ERR_OPERATION_INVALID", -1))
    try:
        raw_leases = net.DHCPLeases(None, 0)
    except Exception as exc:
        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
        if err_code in (no_support, op_invalid):
            return [], False
        return [], False

    leases: list[dict[str, Any]] = []
    if isinstance(raw_leases, list):
        for entry in raw_leases:
            if not isinstance(entry, dict):
                continue
            ip_addr = str(entry.get("ipaddr") or "").strip()
            if not ip_addr:
                continue
            leases.append(
                {
                    "ip": ip_addr,
                    "prefix": entry.get("prefix"),
                    "mac": str(entry.get("mac") or "").strip().lower() or None,
                    "hostname": str(entry.get("hostname") or "").strip() or None,
                    "expiryTime": entry.get("expirytime"),
                    "iface": str(entry.get("iface") or "").strip() or None,
                    "clientId": str(entry.get("clientid") or "").strip() or None,
                }
            )
    leases.sort(key=lambda l: (l["ip"], l["mac"] or ""))
    return leases, True


def _scan_domain_network_attachments(
    conn: Any,
    libvirt_mod: Any,
    *,
    fail_closed: bool = False,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]]]:
    """Map exact libvirt network names and host bridge names to attached domains.

    Matches ``<source network='...'/>`` and ``<source bridge='...'/>`` verbatim without trimming.
    """
    inactive_flag = int(getattr(libvirt_mod, "VIR_DOMAIN_XML_INACTIVE", 2))
    by_network: dict[str, list[dict[str, Any]]] = {}
    by_bridge: dict[str, list[dict[str, Any]]] = {}

    try:
        domains = conn.listAllDomains(0)
    except Exception as exc:
        if fail_closed:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Unable to enumerate VMs to inspect network impact: {exc}",
            ) from exc
        return by_network, by_bridge

    for dom in domains:
        try:
            dom_uuid = dom.UUIDString().lower()
            dom_name = dom.name()
            dom_state = _domain_state_name(dom)
            is_active = bool(dom.isActive())
            is_persistent = bool(dom.isPersistent())
        except Exception as exc:
            if fail_closed:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to inspect VM state while checking network impact: {exc}",
                ) from exc
            continue

        active_nets: set[str] = set()
        inactive_nets: set[str] = set()
        active_bridges: set[str] = set()
        inactive_bridges: set[str] = set()

        def _extract_from_xml(xml_str: str, nets_out: set[str], bridges_out: set[str]) -> None:
            root = ET.fromstring(xml_str)
            devs = root.find("devices")
            if devs is None:
                return
            for iface in devs.findall("interface"):
                itype = (iface.attrib.get("type") or "").strip().lower()
                src = iface.find("source")
                if src is None:
                    continue
                if itype == "network" and "network" in src.attrib and src.attrib["network"] != "":
                    nets_out.add(src.attrib["network"])
                elif itype == "bridge" and "bridge" in src.attrib and src.attrib["bridge"] != "":
                    bridges_out.add(src.attrib["bridge"])

        try:
            if is_active:
                _extract_from_xml(dom.XMLDesc(0), active_nets, active_bridges)
            if is_persistent:
                _extract_from_xml(dom.XMLDesc(inactive_flag), inactive_nets, inactive_bridges)
        except Exception as exc:
            if fail_closed:
                raise BackendError(
                    "DEPENDENCY_CHECK_FAILED",
                    f"Unable to inspect network interfaces on VM '{dom_name}': {exc}",
                ) from exc
            continue

        for net_name in active_nets | inactive_nets:
            by_network.setdefault(net_name, []).append(
                {
                    "uuid": dom_uuid,
                    "name": dom_name,
                    "state": dom_state,
                    "running": is_active,
                    "persistent": is_persistent,
                    "inActiveXml": net_name in active_nets,
                    "inInactiveXml": net_name in inactive_nets,
                }
            )
        for br_name in active_bridges | inactive_bridges:
            by_bridge.setdefault(br_name, []).append(
                {
                    "uuid": dom_uuid,
                    "name": dom_name,
                    "state": dom_state,
                    "running": is_active,
                    "persistent": is_persistent,
                    "inActiveXml": br_name in active_bridges,
                    "inInactiveXml": br_name in inactive_bridges,
                }
            )

    for lst in by_network.values():
        lst.sort(key=lambda d: (0 if d["running"] else 1, d["name"].lower(), d["uuid"]))
    for lst in by_bridge.values():
        lst.sort(key=lambda d: (0 if d["running"] else 1, d["name"].lower(), d["uuid"]))
    return by_network, by_bridge


def _compute_network_stop_fingerprint(
    *,
    net_uuid: str,
    net_name: str,
    active: bool,
    persistent: bool,
    affected_running: list[dict[str, Any]],
) -> str:
    h = hashlib.sha256()

    def _feed(val: Any) -> None:
        h.update(str(val).encode("utf-8"))
        h.update(b"\x00")

    _feed("network_stop")
    _feed(net_uuid.lower())
    _feed(net_name)
    _feed(bool(active))
    _feed(bool(persistent))
    _feed(len(affected_running))
    for d in sorted(affected_running, key=lambda x: x["uuid"]):
        _feed(d["uuid"])
        _feed(d["name"])
    return h.hexdigest()


def _validate_stop_plan_fingerprint(value: Any) -> str:
    if not isinstance(value, str) or _PLAN_FP_RE.fullmatch(value) is None:
        raise BackendError(
            "INVALID_FINGERPRINT",
            "A valid network stop confirmation fingerprint is required.",
        )
    return value


def list_host_networks(uri: str, *, sys_class_net: str | None = None) -> dict[str, Any]:
    """Discover all libvirt virtual networks, DHCP leases, attached VMs, and host bridges."""
    libvirt = _import_libvirt()
    conn, conn_state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        base = discover_network_options(conn, libvirt, sys_class_net=sys_class_net)
        by_network, by_bridge = _scan_domain_network_attachments(conn, libvirt, fail_closed=False)

        no_support = int(getattr(libvirt, "VIR_ERR_NO_SUPPORT", -1))
        net_handles_by_name: dict[str, Any] = {}
        try:
            for net in conn.listAllNetworks(0):
                try:
                    net_handles_by_name[str(net.name())] = net
                except Exception:
                    continue
        except Exception as exc:
            err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
            if err_code != no_support:
                raise BackendError(
                    "NETWORK_DISCOVERY_FAILED",
                    f"Unable to enumerate libvirt virtual networks: {exc}",
                ) from exc

        enriched_networks: list[dict[str, Any]] = []
        for entry in base["networks"]:
            name = entry["name"]
            net = net_handles_by_name.get(name)
            net_uuid = ""
            ip_ranges: list[dict[str, Any]] = []
            leases: list[dict[str, Any]] = []
            leases_supported = True
            if net is not None:
                try:
                    net_uuid = str(net.UUIDString()).lower()
                except Exception:
                    net_uuid = ""
                try:
                    ip_ranges = _parse_network_ip_ranges(net.XMLDesc(0))
                except Exception:
                    ip_ranges = []
                leases, leases_supported = _read_network_leases(net, bool(entry["active"]), libvirt)

            attached = _merge_attached_domains_for_network(
                name,
                entry["bridge"],
                str(entry["forwardMode"] or "isolated"),
                by_network,
                by_bridge,
            )
            running_attached = [d for d in attached if d["running"] and d["inActiveXml"]]

            enriched_networks.append(
                {
                    "uuid": net_uuid,
                    "name": name,
                    "active": bool(entry["active"]),
                    "autostart": bool(entry["autostart"]),
                    "persistent": bool(entry["persistent"]),
                    "bridge": entry["bridge"],
                    "forwardMode": entry["forwardMode"],
                    "ipRanges": ip_ranges,
                    "leases": leases,
                    "leasesSupported": leases_supported,
                    "attachedDomains": attached,
                    "runningDomainCount": len(running_attached),
                    "canStart": not bool(entry["active"]),
                    "canStop": bool(entry["active"]),
                    "canToggleAutostart": bool(entry["persistent"]),
                    "stopRequiresConfirmation": bool(entry["active"]) and (
                        len(running_attached) > 0 or not bool(entry["persistent"])
                    ),
                }
            )

        enriched_bridges: list[dict[str, Any]] = []
        for br in base["bridges"]:
            bname = br["name"]
            b_attached = by_bridge.get(bname, [])
            b_running = [d for d in b_attached if d["running"] and d["inActiveXml"]]
            enriched_bridges.append(
                {
                    **br,
                    "attachedDomains": b_attached,
                    "runningDomainCount": len(b_running),
                }
            )

        primary: dict[str, Any] | None = None
        for n in enriched_networks:
            if n["name"] == "default":
                primary = n
                break
        if primary is None:
            for n in enriched_networks:
                if n["active"]:
                    primary = n
                    break
        if primary is None and enriched_networks:
            primary = enriched_networks[0]

        return {
            "connectionState": conn_state,
            "networks": enriched_networks,
            "bridges": enriched_bridges,
            "libvirtManagedBridges": base["libvirtManagedBridges"],
            "primaryNetwork": primary,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def inspect_network_stop_plan(uri: str, network_uuid: str) -> dict[str, Any]:
    """Fail-closed pre-stop impact check listing running domains attached to ``network_uuid``."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(network_uuid)
    conn, _state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        net = _lookup_network_by_uuid(conn, normalized, libvirt)
        net_name = str(net.name())
        active = bool(net.isActive())
        persistent = bool(net.isPersistent())
        bridge_name, forward_mode = _read_network_bridge_and_mode(net, active=active, fail_closed=True)

        by_network, by_bridge = _scan_domain_network_attachments(conn, libvirt, fail_closed=True)
        merged_attached = _merge_attached_domains_for_network(
            net_name,
            bridge_name,
            forward_mode,
            by_network,
            by_bridge,
        )
        affected_running = [
            {
                "uuid": d["uuid"],
                "name": d["name"],
                "state": d["state"],
                "viaManagedBridge": bool(d.get("viaManagedBridge", False)),
            }
            for d in merged_attached
            if d["running"] and d["inActiveXml"]
        ]
        plan_fp = _compute_network_stop_fingerprint(
            net_uuid=normalized,
            net_name=net_name,
            active=active,
            persistent=persistent,
            affected_running=affected_running,
        )
        return {
            "uuid": normalized,
            "name": net_name,
            "bridge": bridge_name,
            "forwardMode": forward_mode,
            "managesBridge": _network_manages_bridge(bridge_name, forward_mode),
            "active": active,
            "persistent": persistent,
            "transientWarning": not persistent,
            "affectedRunningDomains": affected_running,
            "requiresConfirmation": active and (len(affected_running) > 0 or not persistent),
            "planFingerprint": plan_fp,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def start_host_network(uri: str, network_uuid: str) -> dict[str, Any]:
    """Start an inactive libvirt virtual network and verify resulting active state."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(network_uuid)
    conn, _state, last_error = open_connection(uri, require_write=True)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        net = _lookup_network_by_uuid(conn, normalized, libvirt)
        net_name = str(net.name())
        if bool(net.isActive()):
            return {
                "uuid": normalized,
                "name": net_name,
                "active": True,
                "autostart": bool(net.autostart()),
                "persistent": bool(net.isPersistent()),
                "changed": False,
            }

        try:
            net.create()
        except Exception as exc:
            raise BackendError(
                "NETWORK_START_FAILED",
                f"Failed to start virtual network '{net_name}': {exc}",
                details={"uuid": normalized, "name": net_name},
            ) from exc

        fresh = _lookup_network_by_uuid(conn, normalized, libvirt)
        actual_active = bool(fresh.isActive())
        if not actual_active:
            raise BackendError(
                "NETWORK_VERIFICATION_FAILED",
                f"Virtual network '{net_name}' did not become active after start.",
                details={"uuid": normalized, "name": net_name},
            )
        return {
            "uuid": normalized,
            "name": str(fresh.name()),
            "active": True,
            "autostart": bool(fresh.autostart()),
            "persistent": bool(fresh.isPersistent()),
            "changed": True,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def stop_host_network(
    uri: str,
    network_uuid: str,
    *,
    confirm_affected: bool = False,
    expected_plan_fingerprint: Any = None,
) -> dict[str, Any]:
    """Stop an active libvirt virtual network with fail-closed running-VM & transient checks."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(network_uuid)
    if not isinstance(confirm_affected, bool):
        raise BackendError("INVALID_PARAM", "Parameter 'confirmAffected' must be a boolean.")
    expected_fp: str | None = None
    if expected_plan_fingerprint is not None:
        expected_fp = _validate_stop_plan_fingerprint(expected_plan_fingerprint)

    conn, _state, last_error = open_connection(uri, require_write=True)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        net = _lookup_network_by_uuid(conn, normalized, libvirt)
        net_name = str(net.name())
        active = bool(net.isActive())
        persistent = bool(net.isPersistent())
        bridge_name, forward_mode = _read_network_bridge_and_mode(net, active=active, fail_closed=True)

        if not active:
            return {
                "uuid": normalized,
                "name": net_name,
                "active": False,
                "persistent": persistent,
                "removed": False,
                "changed": False,
            }

        by_network, by_bridge = _scan_domain_network_attachments(conn, libvirt, fail_closed=True)
        merged_attached = _merge_attached_domains_for_network(
            net_name,
            bridge_name,
            forward_mode,
            by_network,
            by_bridge,
        )
        affected_running = [
            {
                "uuid": d["uuid"],
                "name": d["name"],
                "state": d["state"],
                "viaManagedBridge": bool(d.get("viaManagedBridge", False)),
            }
            for d in merged_attached
            if d["running"] and d["inActiveXml"]
        ]
        current_fp = _compute_network_stop_fingerprint(
            net_uuid=normalized,
            net_name=net_name,
            active=active,
            persistent=persistent,
            affected_running=affected_running,
        )

        needs_confirm = (len(affected_running) > 0) or (not persistent)
        if needs_confirm:
            if not confirm_affected:
                names = ", ".join(d["name"] for d in affected_running)
                msg = (
                    f"Virtual network '{net_name}' is in use by running VM(s): {names}. Confirm stop to proceed."
                    if affected_running
                    else f"Virtual network '{net_name}' is transient and will be removed when stopped. Confirm stop to proceed."
                )
                raise BackendError(
                    "NETWORK_IN_USE",
                    msg,
                    details={
                        "uuid": normalized,
                        "name": net_name,
                        "affectedRunningDomains": affected_running,
                        "transientWarning": not persistent,
                        "planFingerprint": current_fp,
                    },
                )
            if expected_fp is None:
                raise BackendError(
                    "INVALID_FINGERPRINT",
                    f"A valid confirmation planFingerprint is required to stop in-use or transient network '{net_name}'.",
                    details={
                        "uuid": normalized,
                        "name": net_name,
                        "affectedRunningDomains": affected_running,
                        "transientWarning": not persistent,
                        "planFingerprint": current_fp,
                    },
                )

        if expected_fp is not None and current_fp != expected_fp:
            raise BackendError(
                "PLAN_CHANGED",
                f"Active VMs or state for virtual network '{net_name}' changed since confirmation. Review and retry.",
                details={
                    "uuid": normalized,
                    "name": net_name,
                    "affectedRunningDomains": affected_running,
                    "transientWarning": not persistent,
                    "planFingerprint": current_fp,
                },
            )

        try:
            net.destroy()
        except Exception as exc:
            raise BackendError(
                "NETWORK_STOP_FAILED",
                f"Failed to stop virtual network '{net_name}': {exc}",
                details={"uuid": normalized, "name": net_name},
            ) from exc

        no_network = int(getattr(libvirt, "VIR_ERR_NO_NETWORK", 43))
        if persistent:
            fresh = _lookup_network_by_uuid(conn, normalized, libvirt)
            if bool(fresh.isActive()):
                raise BackendError(
                    "NETWORK_VERIFICATION_FAILED",
                    f"Virtual network '{net_name}' remained active after stop.",
                    details={"uuid": normalized, "name": net_name},
                )
            return {
                "uuid": normalized,
                "name": str(fresh.name()),
                "active": False,
                "autostart": bool(fresh.autostart()),
                "persistent": True,
                "removed": False,
                "changed": True,
            }

        # Transient network: verify it disappeared
        try:
            fresh = conn.networkLookupByUUIDString(normalized)
            if bool(fresh.isActive()):
                raise BackendError(
                    "NETWORK_VERIFICATION_FAILED",
                    f"Transient virtual network '{net_name}' remained active after stop.",
                    details={"uuid": normalized, "name": net_name},
                )
            removed = False
        except BackendError:
            raise
        except Exception as exc:
            err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
            if err_code != no_network:
                raise BackendError(
                    "NETWORK_VERIFICATION_FAILED",
                    f"Unable to verify transient network '{net_name}' removal: {exc}",
                    details={"uuid": normalized, "name": net_name},
                ) from exc
            removed = True

        return {
            "uuid": normalized,
            "name": net_name,
            "active": False,
            "autostart": False,
            "persistent": False,
            "removed": removed,
            "changed": True,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def set_host_network_autostart(uri: str, network_uuid: str, *, enabled: bool) -> dict[str, Any]:
    """Toggle autostart on a persistent libvirt virtual network and verify."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(network_uuid)
    if not isinstance(enabled, bool):
        raise BackendError("INVALID_PARAM", "Network autostart 'enabled' must be a boolean.")

    conn, _state, last_error = open_connection(uri, require_write=True)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        net = _lookup_network_by_uuid(conn, normalized, libvirt)
        net_name = str(net.name())
        if not bool(net.isPersistent()):
            raise BackendError(
                "INVALID_STATE",
                f"Cannot configure autostart on transient virtual network '{net_name}'.",
                details={"uuid": normalized, "name": net_name},
            )
        prev = bool(net.autostart())
        if prev == enabled:
            return {
                "uuid": normalized,
                "name": net_name,
                "autostart": prev,
                "active": bool(net.isActive()),
                "changed": False,
            }
        try:
            net.setAutostart(1 if enabled else 0)
        except Exception as exc:
            raise BackendError(
                "NETWORK_AUTOSTART_FAILED",
                f"Failed to update autostart for virtual network '{net_name}': {exc}",
                details={"uuid": normalized, "name": net_name},
            ) from exc

        fresh = _lookup_network_by_uuid(conn, normalized, libvirt)
        actual = bool(fresh.autostart())
        if actual != enabled:
            raise BackendError(
                "NETWORK_VERIFICATION_FAILED",
                f"Autostart for virtual network '{net_name}' did not match requested state.",
                details={"uuid": normalized, "name": net_name, "autostart": actual},
            )
        return {
            "uuid": normalized,
            "name": str(fresh.name()),
            "autostart": actual,
            "active": bool(fresh.isActive()),
            "changed": True,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
