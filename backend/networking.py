"""Phase 3.4 per-VM networking discovery, inspection, and safe MAC-targeted XML mutations.

Invariants enforced:
- Dynamic discovery of libvirt virtual networks (``conn.listAllNetworks``) and Linux host
  bridges (``/sys/class/net/*/bridge``, excluding libvirt-managed virtual network bridges).
- Explicit interface targeting by lowercase normalized MAC address (never assumes NIC index 0).
- Strict XML preservation: only ``<interface type=...>`` and ``<source network|bridge=...>``
  are modified; ``<mac>``, ``<model>``, ``<address>``, ``<alias>``, ``<target>``,
  ``<bandwidth>``, ``<driver>``, ``<filterref>``, ``<vlan>``, ``<mtu>``, ``<boot>``,
  ``<link>``, ``<rom>``, sibling interfaces, and unrelated domain XML are preserved and verified.
- Explicit scope separation (``persistent``, ``live``, ``live_and_persistent``) with
  independent verification and partial-success reporting without reversing successful changes.
- Persistent mutations run through ``mutate_inactive_domain_xml()`` with secure XML,
  fingerprint conflict checks, pre-define managed-save revalidation, and ownership-verified rollback.
"""

from __future__ import annotations

import copy
import os
import re
import xml.etree.ElementTree as ET
from typing import Any

from backend.domains import (
    _domain_state_name,
    _import_libvirt,
    _lookup_domain_by_uuid,
    open_connection,
)
from backend.validation import BackendError, validate_uuid
from backend.xml_config import (
    _canonicalize_element,
    compute_config_fingerprint,
    find_interface_element,
    mutate_inactive_domain_xml,
    parse_domain_xml,
    read_inactive_domain_xml,
    read_inactive_domain_xml_with_meta,
    validate_config_fingerprint,
)

ALLOWED_INTERFACE_TYPES = frozenset({"network", "bridge"})
VALID_NETWORK_SCOPES = frozenset({"persistent", "live", "live_and_persistent"})
_MAC_RE = re.compile(r"\A([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\Z")
_IFACE_NAME_RE = re.compile(r"\A[a-zA-Z0-9._:@-]{1,64}\Z")
_SYS_CLASS_NET = "/sys/class/net"


def validate_mac_address(value: Any) -> str:
    """Validate and normalize a MAC address to lowercase ``xx:xx:xx:xx:xx:xx``."""
    if not isinstance(value, str) or _MAC_RE.fullmatch(value.strip()) is None:
        raise BackendError(
            "INVALID_PARAM",
            "Interface MAC address must be a valid MAC (xx:xx:xx:xx:xx:xx).",
        )
    return value.strip().lower()


def validate_interface_type(value: Any) -> str:
    """Validate target interface attachment type (``network`` or ``bridge``)."""
    if not isinstance(value, str) or value.strip().lower() not in ALLOWED_INTERFACE_TYPES:
        raise BackendError(
            "INVALID_PARAM",
            "Interface type must be 'network' or 'bridge'.",
        )
    return value.strip().lower()


def validate_network_scope(value: Any) -> str:
    """Validate apply scope (``persistent``, ``live``, or ``live_and_persistent``)."""
    if value is None:
        return "persistent"
    if not isinstance(value, str) or value.strip().lower() not in VALID_NETWORK_SCOPES:
        raise BackendError(
            "INVALID_PARAM",
            "Scope must be 'persistent', 'live', or 'live_and_persistent'.",
        )
    return value.strip().lower()


def _check_managed_save(dom: Any, libvirt_mod: Any) -> tuple[bool, str | None]:
    no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1))
    try:
        return bool(dom.hasManagedSaveImage(0)), None
    except Exception as exc:
        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
        if err_code == no_support:
            return False, None
        return False, f"Unable to verify managed-save state: {exc}"


def discover_network_options(
    conn: Any,
    libvirt_mod: Any,
    *,
    sys_class_net: str | None = None,
) -> dict[str, Any]:
    """Dynamically discover libvirt virtual networks and host Linux bridges."""
    networks: list[dict[str, Any]] = []
    libvirt_managed_bridges: set[str] = set()
    no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1))

    try:
        raw_nets = conn.listAllNetworks(0)
    except Exception as exc:
        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
        if err_code == no_support:
            raw_nets = []
        else:
            raise BackendError(
                "NETWORK_DISCOVERY_FAILED",
                f"Unable to enumerate libvirt virtual networks: {exc}",
            ) from exc

    for net in raw_nets:
        try:
            name = str(net.name())
        except Exception:
            continue
        active = False
        autostart = False
        persistent = True
        bridge_name: str | None = None
        forward_mode = "isolated"

        try:
            active = bool(net.isActive())
        except Exception:
            active = False
        try:
            autostart = bool(net.autostart())
        except Exception:
            autostart = False
        try:
            persistent = bool(net.isPersistent())
        except Exception:
            persistent = True
        try:
            bname = net.bridgeName()
            if bname:
                bridge_name = str(bname)
        except Exception:
            bridge_name = None

        try:
            nxml = net.XMLDesc(0)
            nroot = ET.fromstring(nxml)
            if not bridge_name:
                b_el = nroot.find("bridge")
                if b_el is not None and b_el.attrib.get("name"):
                    bridge_name = b_el.attrib["name"]
            fwd_el = nroot.find("forward")
            if fwd_el is not None:
                forward_mode = (fwd_el.attrib.get("mode") or "nat").strip().lower()
        except Exception:
            pass

        # Only exclude bridges that libvirt itself creates and manages (isolated, nat, route, open).
        # Networks with <forward mode="bridge"/> reference an externally configured host bridge.
        if bridge_name and forward_mode in ("isolated", "nat", "route", "open"):
            libvirt_managed_bridges.add(bridge_name)

        net_uuid = ""
        try:
            net_uuid = str(net.UUIDString()).lower()
        except Exception:
            net_uuid = ""

        networks.append(
            {
                "uuid": net_uuid,
                "name": name,
                "active": active,
                "autostart": autostart,
                "persistent": persistent,
                "bridge": bridge_name,
                "forwardMode": forward_mode,
            }
        )

    networks.sort(key=lambda n: (0 if n["name"] == "default" else 1, n["name"].lower()))

    bridges: list[dict[str, Any]] = []
    net_root = sys_class_net if sys_class_net is not None else _SYS_CLASS_NET
    if net_root and os.path.isdir(net_root):
        try:
            entries = sorted(os.listdir(net_root))
        except OSError:
            entries = []
        for iface_name in entries:
            if iface_name == "lo" or not _IFACE_NAME_RE.fullmatch(iface_name):
                continue
            if iface_name in libvirt_managed_bridges:
                continue
            bridge_dir = os.path.join(net_root, iface_name, "bridge")
            if not os.path.isdir(bridge_dir):
                continue
            operstate = "unknown"
            oper_path = os.path.join(net_root, iface_name, "operstate")
            try:
                with open(oper_path, "r", encoding="utf-8") as fh:
                    raw_op = fh.read().strip().lower()
                    if raw_op:
                        operstate = raw_op
            except OSError:
                pass
            bridges.append(
                {
                    "name": iface_name,
                    "operstate": operstate,
                    "up": operstate == "up",
                }
            )

    return {
        "networks": networks,
        "bridges": bridges,
        "libvirtManagedBridges": sorted(libvirt_managed_bridges),
    }


def list_network_options(uri: str, *, sys_class_net: str | None = None) -> dict[str, Any]:
    """Read-only IPC entrypoint returning discovered libvirt networks and host bridges."""
    libvirt = _import_libvirt()
    conn, _state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")
    try:
        return discover_network_options(conn, libvirt, sys_class_net=sys_class_net)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _network_forward_bridge_name(options: dict[str, Any], network_name: Any) -> str | None:
    """Return the bridge name when ``network_name`` is a libvirt ``<forward mode='bridge'/>`` network."""
    if not isinstance(network_name, str) or not network_name:
        return None
    for net_opt in options.get("networks", []):
        if (
            net_opt.get("name") == network_name
            and str(net_opt.get("forwardMode") or "").strip().lower() == "bridge"
            and net_opt.get("bridge")
        ):
            return str(net_opt["bridge"])
    return None


def _live_attachment_matches_config(
    live_type: Any,
    live_source: Any,
    config_type: Any,
    config_source: Any,
    options: dict[str, Any],
) -> bool:
    """Return True when a live NIC attachment matches a configured/requested attachment, accounting
    for QEMU's live expansion of ``<forward mode='bridge'/>`` networks to ``type='bridge'``."""
    if live_type == config_type and live_source == config_source:
        return True
    if config_type == "network" and live_type == "bridge":
        fw_bridge = _network_forward_bridge_name(options, config_source)
        if fw_bridge is not None and live_source == fw_bridge:
            return True
    return False


def _inspect_interface_element(iface_el: ET.Element) -> dict[str, Any]:
    """Extract normalized interface metadata and editability constraints from an ``<interface>`` element."""
    iface_type = (iface_el.attrib.get("type") or "").strip().lower()
    mac_el = iface_el.find("mac")
    mac = mac_el.attrib.get("address", "").strip().lower() if mac_el is not None else ""
    source_el = iface_el.find("source")
    source_name = ""
    if source_el is not None:
        if iface_type == "network":
            source_name = source_el.attrib.get("network") or ""
        elif iface_type == "bridge":
            source_name = source_el.attrib.get("bridge") or ""
        else:
            source_name = (
                source_el.attrib.get("network")
                or source_el.attrib.get("bridge")
                or source_el.attrib.get("dev")
                or ""
            )

    model_el = iface_el.find("model")
    model = (model_el.attrib.get("type") or "").strip() if model_el is not None else None
    target_el = iface_el.find("target")
    target = (target_el.attrib.get("dev") or "").strip() if target_el is not None else None

    has_virtualport = iface_el.find("virtualport") is not None
    has_portgroup = source_el is not None and bool((source_el.attrib.get("portgroup") or "").strip())
    has_source_children = source_el is not None and len(list(source_el)) > 0

    editable = True
    unsupported_reason: str | None = None
    unsupported_code: str | None = None

    if not mac or _MAC_RE.fullmatch(mac) is None:
        editable = False
        unsupported_code = "UNSUPPORTED_INTERFACE_CONFIG"
        unsupported_reason = "Interface has no valid MAC address; edit in virt-manager."
    elif iface_type not in ALLOWED_INTERFACE_TYPES:
        editable = False
        unsupported_code = "UNSUPPORTED_INTERFACE_TYPE"
        unsupported_reason = (
            f"Interface type '{iface_type or 'unknown'}' is not editable here; edit in virt-manager."
        )
    elif has_virtualport:
        editable = False
        unsupported_code = "UNSUPPORTED_INTERFACE_CONFIG"
        unsupported_reason = (
            "Interface defines <virtualport> (e.g., Open vSwitch/802.1Qbg); edit in virt-manager."
        )
    elif has_portgroup:
        editable = False
        unsupported_code = "UNSUPPORTED_INTERFACE_CONFIG"
        unsupported_reason = (
            "Interface specifies a network portgroup; edit in virt-manager to preserve portgroup policy."
        )
    elif has_source_children:
        editable = False
        unsupported_code = "UNSUPPORTED_INTERFACE_CONFIG"
        unsupported_reason = (
            "Interface <source> contains nested XML elements; edit in virt-manager."
        )

    return {
        "mac": mac or None,
        "type": iface_type,
        "source": source_name,
        "model": model or None,
        "target": target or None,
        "editable": editable,
        "unsupportedCode": unsupported_code,
        "unsupportedReason": unsupported_reason,
    }


def _extract_interfaces_by_mac(root: ET.Element) -> list[dict[str, Any]]:
    devices = root.find("devices")
    if devices is None:
        return []
    return [_inspect_interface_element(el) for el in devices.findall("interface")]


def _canonical_interface_preserved_parts(iface_el: ET.Element) -> tuple[Any, ...]:
    """Canonical snapshot of everything on ``<interface>`` EXCEPT ``type`` and ``<source>``."""
    kept_attrs = tuple(sorted((k, v) for k, v in iface_el.attrib.items() if k != "type"))
    kept_children = tuple(
        _canonicalize_element(child)
        for child in iface_el
        if child.tag != "source"
    )
    return (kept_attrs, kept_children)


def _canonical_sibling_interfaces(root: ET.Element, target_mac: str) -> dict[str, tuple[Any, ...]]:
    """Canonical snapshots of all other ``<interface>`` elements to prove siblings were untouched."""
    devices = root.find("devices")
    if devices is None:
        return {}
    siblings: dict[str, tuple[Any, ...]] = {}
    for idx, iface_el in enumerate(devices.findall("interface")):
        mac_el = iface_el.find("mac")
        mac = mac_el.attrib.get("address", "").strip().lower() if mac_el is not None else ""
        if mac == target_mac:
            continue
        key = mac or f"__nomac_{idx}"
        siblings[key] = _canonicalize_element(iface_el)
    return siblings


def _mutate_interface_element(iface_el: ET.Element, new_type: str, new_source: str) -> None:
    """Update ONLY ``<interface type=...>`` and ``<source network|bridge=...>`` in place."""
    info = _inspect_interface_element(iface_el)
    if not info["editable"]:
        raise BackendError(
            info["unsupportedCode"] or "UNSUPPORTED_INTERFACE_CONFIG",
            info["unsupportedReason"] or "Interface cannot be edited here; use virt-manager.",
            details={"mac": info["mac"], "type": info["type"]},
        )

    iface_el.set("type", new_type)
    source_el = iface_el.find("source")
    if source_el is None:
        source_el = ET.SubElement(iface_el, "source")
    for stale_attr in ("network", "bridge", "portgroup"):
        if stale_attr in source_el.attrib:
            del source_el.attrib[stale_attr]
    if new_type == "network":
        source_el.set("network", new_source)
    else:
        source_el.set("bridge", new_source)


def _validate_target_source(
    options: dict[str, Any],
    new_type: str,
    new_source: Any,
    *,
    require_active_network: bool,
) -> tuple[str, dict[str, Any]]:
    """Verify ``new_source`` exists verbatim in dynamically discovered libvirt networks or host bridges."""
    if (
        not isinstance(new_source, str)
        or new_source == ""
        or new_source.strip() == ""
        or "\x00" in new_source
        or "\n" in new_source
        or "\r" in new_source
    ):
        raise BackendError("INVALID_PARAM", "Target network or bridge name is required and must not contain control characters.")
    exact_source = new_source

    if new_type == "network":
        match = next((n for n in options["networks"] if n["name"] == exact_source), None)
        if match is None:
            raise BackendError(
                "NETWORK_NOT_FOUND",
                f"Libvirt virtual network '{exact_source}' was not found on this host.",
                details={"type": new_type, "source": exact_source},
            )
        if require_active_network and not match.get("active", False):
            raise BackendError(
                "NETWORK_INACTIVE",
                f"Libvirt virtual network '{exact_source}' is inactive; start it before attaching live.",
                details={"type": new_type, "source": exact_source},
            )
        return exact_source, match

    match = next((b for b in options["bridges"] if b["name"] == exact_source), None)
    if match is None:
        if exact_source in options.get("libvirtManagedBridges", []):
            raise BackendError(
                "BRIDGE_MANAGED_BY_LIBVIRT",
                (
                    f"Bridge '{exact_source}' is managed by a libvirt virtual network; "
                    "select type 'network' instead of raw host bridge."
                ),
                details={"type": new_type, "source": exact_source},
            )
        raise BackendError(
            "BRIDGE_NOT_FOUND",
            f"Host bridge '{exact_source}' was not found in /sys/class/net.",
            details={"type": new_type, "source": exact_source},
        )
    return exact_source, match


def build_domain_network_summary(
    conn: Any,
    dom: Any,
    libvirt_mod: Any,
    *,
    sys_class_net: str | None = None,
) -> dict[str, Any]:
    """Build combined host network options and per-NIC persistent/live metadata for ``domain_details``."""
    dom_uuid = dom.UUIDString().lower()
    state = _domain_state_name(dom)
    is_persistent = False
    try:
        is_persistent = bool(dom.isPersistent())
    except Exception:
        is_persistent = False

    options = discover_network_options(conn, libvirt_mod, sys_class_net=sys_class_net)

    has_ms, ms_err = _check_managed_save(dom, libvirt_mod)

    persistent_fp: str | None = None
    persistent_ifaces: list[dict[str, Any]] = []
    ns_unsupported: str | None = None
    secure_used = False

    if is_persistent:
        try:
            inactive_xml, secure_used = read_inactive_domain_xml_with_meta(dom, libvirt_mod, require_secure=False)
            proot, pns = parse_domain_xml(inactive_xml)
            ns_unsupported = getattr(pns, "unsupported_reason", None)
            if secure_used and not ns_unsupported:
                persistent_fp = compute_config_fingerprint(dom_uuid, inactive_xml)
            persistent_ifaces = _extract_interfaces_by_mac(proot)
        except Exception:
            persistent_ifaces = []

    live_fp: str | None = None
    live_ifaces: list[dict[str, Any]] = []
    if state == "running":
        try:
            live_xml = dom.XMLDesc(0)
            lroot, _lns = parse_domain_xml(live_xml)
            live_fp = compute_config_fingerprint(dom_uuid, live_xml)
            live_ifaces = _extract_interfaces_by_mac(lroot)
        except Exception:
            live_ifaces = []

    pers_by_mac = {i["mac"]: i for i in persistent_ifaces if i.get("mac")}
    live_by_mac = {i["mac"]: i for i in live_ifaces if i.get("mac")}

    ordered_macs: list[str] = []
    for src_list in (live_ifaces if state == "running" else persistent_ifaces, persistent_ifaces, live_ifaces):
        for item in src_list:
            m = item.get("mac")
            if m and m not in ordered_macs:
                ordered_macs.append(m)

    merged: list[dict[str, Any]] = []
    for mac in ordered_macs:
        p = pers_by_mac.get(mac)
        l = live_by_mac.get(mac)
        primary = l if (state == "running" and l is not None) else (p or l)
        assert primary is not None
        pending_next_boot = bool(
            state == "running"
            and p is not None
            and l is not None
            and not _live_attachment_matches_config(
                l["type"], l["source"], p["type"], p["source"], options
            )
        )
        merged.append(
            {
                "mac": mac,
                "type": primary["type"],
                "source": primary["source"],
                "model": primary["model"],
                "target": primary["target"],
                "editable": bool((p and p["editable"]) or (l and l["editable"])),
                "unsupportedReason": (
                    (p["unsupportedReason"] if p and not p["editable"] else None)
                    or (l["unsupportedReason"] if l and not l["editable"] else None)
                ),
                "persistentType": p["type"] if p else None,
                "persistentSource": p["source"] if p else None,
                "persistentEditable": bool(p["editable"]) if p else False,
                "persistentUnsupportedReason": p["unsupportedReason"] if p else "Interface is not defined in persistent XML.",
                "liveType": l["type"] if l else None,
                "liveSource": l["source"] if l else None,
                "liveEditable": bool(l["editable"]) if l else False,
                "liveUnsupportedReason": l["unsupportedReason"] if l else "Interface is not present on the running VM.",
                "pendingNextBoot": pending_next_boot,
            }
        )

    # Also append any MAC-less interfaces as read-only entries so UI reflects them honestly
    for item in (live_ifaces if state == "running" else persistent_ifaces):
        if not item.get("mac"):
            merged.append(
                {
                    "mac": None,
                    "type": item["type"],
                    "source": item["source"],
                    "model": item["model"],
                    "target": item["target"],
                    "editable": False,
                    "unsupportedReason": item["unsupportedReason"],
                    "persistentType": item["type"] if is_persistent else None,
                    "persistentSource": item["source"] if is_persistent else None,
                    "persistentEditable": False,
                    "persistentUnsupportedReason": item["unsupportedReason"],
                    "liveType": item["type"] if state == "running" else None,
                    "liveSource": item["source"] if state == "running" else None,
                    "liveEditable": False,
                    "liveUnsupportedReason": item["unsupportedReason"],
                    "pendingNextBoot": False,
                }
            )

    can_edit_persistent = bool(
        is_persistent and secure_used and not has_ms and not ms_err and not ns_unsupported
    )
    can_edit_live = bool(state == "running" and live_fp is not None)

    return {
        "options": options,
        "persistent": is_persistent,
        "state": state,
        "hasManagedSave": has_ms,
        "managedSaveError": ms_err,
        "configFingerprint": persistent_fp,
        "liveFingerprint": live_fp,
        "canEditPersistent": can_edit_persistent,
        "canEditLive": can_edit_live,
        "interfaces": merged,
    }


def _read_actual_interface_state(
    conn: Any,
    libvirt_mod: Any,
    domain_uuid: str,
    mac: str,
) -> dict[str, Any]:
    """Exception-safe read-back via a fresh UUID lookup of actual persistent/live attachment and runtime ID.

    Distinguishes confirmed state loss (``VIR_ERR_NO_DOMAIN``, ``isPersistent() == False``,
    inactive/stopped guest, or changed runtime ID) from temporary verification read failures.
    """
    actual_p: dict[str, Any] | None = None
    actual_l: dict[str, Any] | None = None
    new_cfg_fp: str | None = None
    new_live_fp: str | None = None
    is_persistent: bool | None = None
    runtime_id: int | None = None
    domain_missing = False
    lookup_failed = False
    live_state_confirmed: str | None = None  # "running" | "inactive" | None
    live_read_failed = False

    no_domain_code = int(getattr(libvirt_mod, "VIR_ERR_NO_DOMAIN", 42))
    try:
        fresh_dom = conn.lookupByUUIDString(domain_uuid)
    except Exception as exc:
        err_code = None
        get_code = getattr(exc, "get_error_code", None)
        if callable(get_code):
            try:
                err_code = int(get_code())
            except Exception:
                err_code = None
        if err_code == no_domain_code:
            domain_missing = True
            is_persistent = False
            live_state_confirmed = "inactive"
        else:
            lookup_failed = True
        return {
            "persistent": None,
            "live": None,
            "isPersistent": is_persistent,
            "runtimeId": None,
            "domainMissing": domain_missing,
            "lookupFailed": lookup_failed,
            "liveStateConfirmed": live_state_confirmed,
            "liveReadFailed": False,
            "configFingerprint": None,
            "liveFingerprint": None,
        }

    try:
        is_persistent = bool(fresh_dom.isPersistent())
        if is_persistent:
            ixml, secure_ok = read_inactive_domain_xml_with_meta(fresh_dom, libvirt_mod, require_secure=False)
            if secure_ok:
                new_cfg_fp = compute_config_fingerprint(domain_uuid, ixml)
            iroot = ET.fromstring(ixml)
            iface = find_interface_element(iroot, mac)
            info = _inspect_interface_element(iface)
            actual_p = {"type": info["type"], "source": info["source"], "model": info["model"]}
    except Exception:
        actual_p = None

    try:
        active = bool(fresh_dom.isActive())
        cur_state = _domain_state_name(fresh_dom) if active else "shutoff"
        if active and cur_state == "running":
            runtime_id = int(fresh_dom.ID())
            live_state_confirmed = "running"
        else:
            live_state_confirmed = "inactive"
    except Exception:
        live_state_confirmed = None
        live_read_failed = True

    if live_state_confirmed == "running":
        try:
            lxml = fresh_dom.XMLDesc(0)
            new_live_fp = compute_config_fingerprint(domain_uuid, lxml)
            lroot = ET.fromstring(lxml)
            iface = find_interface_element(lroot, mac)
            info = _inspect_interface_element(iface)
            actual_l = {"type": info["type"], "source": info["source"], "model": info["model"]}
        except Exception:
            actual_l = None
            live_read_failed = True

    return {
        "persistent": actual_p,
        "live": actual_l,
        "isPersistent": is_persistent,
        "runtimeId": runtime_id,
        "domainMissing": domain_missing,
        "lookupFailed": lookup_failed,
        "liveStateConfirmed": live_state_confirmed,
        "liveReadFailed": live_read_failed,
        "configFingerprint": new_cfg_fp,
        "liveFingerprint": new_live_fp,
    }


def inspect_interface_network_plan(
    uri: str,
    domain_uuid: str,
    *,
    mac: Any,
    scope: Any = "persistent",
    new_type: Any,
    new_source: Any,
    sys_class_net: str | None = None,
) -> dict[str, Any]:
    """Read-only inspection returning warnings, blockers, and fingerprints before network change."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    clean_mac = validate_mac_address(mac)
    clean_scope = validate_network_scope(scope)
    clean_type = validate_interface_type(new_type)
    if (
        not isinstance(new_source, str)
        or new_source == ""
        or new_source.strip() == ""
        or "\x00" in new_source
        or "\n" in new_source
        or "\r" in new_source
    ):
        raise BackendError("INVALID_PARAM", "Target network or bridge name is required and must not contain control characters.")
    clean_source = new_source

    conn, _state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        dom_name = dom.name()
        summary = build_domain_network_summary(conn, dom, libvirt, sys_class_net=sys_class_net)

        blockers: list[str] = []
        warnings: list[str] = []
        want_persistent = clean_scope in ("persistent", "live_and_persistent")
        want_live = clean_scope in ("live", "live_and_persistent")

        target_meta: dict[str, Any] | None = None
        try:
            _, target_meta = _validate_target_source(
                summary["options"],
                clean_type,
                clean_source,
                require_active_network=want_live,
            )
        except BackendError as exc:
            blockers.append(exc.message)

        iface_entry = next((i for i in summary["interfaces"] if i.get("mac") == clean_mac), None)
        if iface_entry is None:
            blockers.append(f"Interface with MAC '{clean_mac}' was not found on VM '{dom_name}'.")

        if want_persistent:
            if not summary["persistent"]:
                blockers.append(f"VM '{dom_name}' is transient and has no persistent XML to update.")
            elif summary["managedSaveError"]:
                blockers.append(summary["managedSaveError"])
            elif summary["hasManagedSave"]:
                blockers.append("Clear managed-save state before editing persistent network configuration.")
            elif summary["configFingerprint"] is None:
                blockers.append("Full secure XML is unavailable on this connection; persistent edits require read-write access.")
            if iface_entry is not None and not iface_entry["persistentEditable"]:
                blockers.append(
                    iface_entry["persistentUnsupportedReason"]
                    or f"Interface '{clean_mac}' cannot be edited persistently here."
                )

        if want_live:
            if summary["state"] != "running":
                blockers.append(
                    f"Live network changes require a running VM (current state: {summary['state']})."
                )
            if iface_entry is not None and not iface_entry["liveEditable"]:
                blockers.append(
                    iface_entry["liveUnsupportedReason"]
                    or f"Interface '{clean_mac}' cannot be edited live here."
                )

        p_changed = bool(
            want_persistent
            and iface_entry is not None
            and (iface_entry["persistentType"] != clean_type or iface_entry["persistentSource"] != clean_source)
        )
        l_changed = bool(
            want_live
            and iface_entry is not None
            and not _live_attachment_matches_config(
                iface_entry["liveType"], iface_entry["liveSource"], clean_type, clean_source, summary["options"]
            )
        )
        any_changed = p_changed or l_changed

        interrupts_connectivity = bool(want_live and l_changed)
        if interrupts_connectivity:
            warnings.append(
                "Changing network attachment on a running VM interrupts active guest connections "
                "and may require DHCP renewal inside the guest."
            )
        if clean_type == "network" and target_meta is not None and not target_meta.get("active", False) and not want_live:
            warnings.append(
                f"Virtual network '{clean_source}' is currently inactive; start it before booting '{dom_name}'."
            )
        if clean_type == "bridge" and target_meta is not None and not target_meta.get("up", False):
            warnings.append(
                f"Host bridge '{clean_source}' currently reports link state '{target_meta.get('operstate', 'unknown')}'."
            )

        return {
            "uuid": normalized,
            "name": dom_name,
            "mac": clean_mac,
            "scope": clean_scope,
            "requestedType": clean_type,
            "requestedSource": clean_source,
            "currentPersistent": (
                {"type": iface_entry["persistentType"], "source": iface_entry["persistentSource"]}
                if iface_entry and iface_entry["persistentType"] is not None
                else None
            ),
            "currentLive": (
                {"type": iface_entry["liveType"], "source": iface_entry["liveSource"]}
                if iface_entry and iface_entry["liveType"] is not None
                else None
            ),
            "changed": any_changed,
            "interruptsConnectivity": interrupts_connectivity,
            "warnings": warnings,
            "blockers": blockers,
            "canProceed": len(blockers) == 0,
            "configFingerprint": summary["configFingerprint"],
            "liveFingerprint": summary["liveFingerprint"],
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def set_domain_interface_network(
    uri: str,
    domain_uuid: str,
    *,
    mac: Any,
    scope: Any = "persistent",
    new_type: Any,
    new_source: Any,
    expected_config_fingerprint: Any = None,
    expected_live_fingerprint: Any = None,
    sys_class_net: str | None = None,
) -> dict[str, Any]:
    """Update a VM's network interface attachment targeted by MAC address.

    Supports ``persistent``, ``live``, and ``live_and_persistent`` scopes with explicit
    partial-success reporting and zero reversal of successful mutations.
    """
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    clean_mac = validate_mac_address(mac)
    clean_scope = validate_network_scope(scope)
    clean_type = validate_interface_type(new_type)

    want_persistent = clean_scope in ("persistent", "live_and_persistent")
    want_live = clean_scope in ("live", "live_and_persistent")

    expected_cfg_fp = validate_config_fingerprint(expected_config_fingerprint) if want_persistent else None
    expected_live_fp = validate_config_fingerprint(expected_live_fingerprint) if want_live else None

    conn, _state, last_error = open_connection(uri, require_write=True)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        dom_name = dom.name()
        options = discover_network_options(conn, libvirt, sys_class_net=sys_class_net)
        clean_source, _source_meta = _validate_target_source(
            options,
            clean_type,
            new_source,
            require_active_network=want_live,
        )

        # Preflight live requirements before touching persistent XML when live_and_persistent
        # is requested, so obvious invalid-state / bad-MAC / drift errors reject cleanly up front.
        initial_dom_id: int | None = None
        if want_live:
            live_state = _domain_state_name(dom)
            if live_state != "running":
                raise BackendError(
                    "INVALID_STATE",
                    f"Live network changes require a running VM (current state: {live_state}).",
                    details={"uuid": normalized, "mac": clean_mac, "state": live_state},
                )
            initial_dom_id = int(dom.ID())
            live_xml_pre = dom.XMLDesc(0)
            actual_live_fp_pre = compute_config_fingerprint(normalized, live_xml_pre)
            if actual_live_fp_pre != expected_live_fp:
                raise BackendError(
                    "CONFIG_CHANGED",
                    "Live VM network configuration changed externally. Reload and retry.",
                    details={"uuid": normalized, "mac": clean_mac, "scope": "live"},
                )
            lroot_pre, _ = parse_domain_xml(live_xml_pre)
            liface_pre = find_interface_element(lroot_pre, clean_mac)
            linfo_pre = _inspect_interface_element(liface_pre)
            if not linfo_pre["editable"]:
                raise BackendError(
                    linfo_pre["unsupportedCode"] or "UNSUPPORTED_INTERFACE_CONFIG",
                    linfo_pre["unsupportedReason"] or "Interface cannot be edited live here.",
                    details={"uuid": normalized, "mac": clean_mac, "type": linfo_pre["type"]},
                )

        persistent_status = "skipped"
        live_status = "skipped"
        errors: list[dict[str, Any]] = []
        reconciliation_required = False
        new_cfg_fp: str | None = expected_cfg_fp

        # ---- Step A: Persistent XML update (via mutate_inactive_domain_xml)
        if want_persistent:
            if not dom.isPersistent():
                raise BackendError(
                    "INVALID_STATE",
                    f"VM '{dom_name}' is transient and has no persistent XML to update.",
                    details={"uuid": normalized, "mac": clean_mac},
                )
            backup_xml = read_inactive_domain_xml(dom, libvirt, require_secure=True)
            cur_cfg_fp = compute_config_fingerprint(normalized, backup_xml)
            if cur_cfg_fp != expected_cfg_fp:
                raise BackendError(
                    "CONFIG_CHANGED",
                    "Persistent VM configuration changed externally. Reload and retry.",
                    details={"uuid": normalized, "mac": clean_mac, "scope": "persistent"},
                )
            proot_before, _ = parse_domain_xml(backup_xml)
            piface_before = find_interface_element(proot_before, clean_mac)
            pinfo_before = _inspect_interface_element(piface_before)
            if not pinfo_before["editable"]:
                raise BackendError(
                    pinfo_before["unsupportedCode"] or "UNSUPPORTED_INTERFACE_CONFIG",
                    pinfo_before["unsupportedReason"] or "Interface cannot be edited persistently here.",
                    details={"uuid": normalized, "mac": clean_mac, "type": pinfo_before["type"]},
                )

            if pinfo_before["type"] == clean_type and pinfo_before["source"] == clean_source:
                has_ms, ms_err = _check_managed_save(dom, libvirt)
                if ms_err:
                    raise BackendError("DEPENDENCY_CHECK_FAILED", ms_err, details={"uuid": normalized})
                if has_ms:
                    raise BackendError(
                        "HAS_MANAGED_SAVE",
                        "Clear managed-save state before editing persistent network configuration.",
                        details={"uuid": normalized},
                    )
                persistent_status = "unchanged"
                new_cfg_fp = cur_cfg_fp
            else:
                preserved_before = _canonical_interface_preserved_parts(piface_before)
                siblings_before = _canonical_sibling_interfaces(proot_before, clean_mac)

                def _check_persistent_gate(d: Any) -> None:
                    if not d.isPersistent():
                        raise BackendError(
                            "INVALID_STATE",
                            f"VM '{dom_name}' is no longer persistent; network update aborted.",
                            details={"uuid": normalized, "mac": clean_mac},
                        )
                    has_ms_g, ms_err_g = _check_managed_save(d, libvirt)
                    if ms_err_g:
                        raise BackendError("DEPENDENCY_CHECK_FAILED", ms_err_g, details={"uuid": normalized})
                    if has_ms_g:
                        raise BackendError(
                            "HAS_MANAGED_SAVE",
                            "Clear managed-save state before editing persistent network configuration.",
                            details={"uuid": normalized},
                        )

                def precheck(d: Any, _root: ET.Element, _xml: str) -> None:
                    _check_persistent_gate(d)

                def predefine_recheck(d: Any) -> None:
                    _check_persistent_gate(d)

                def mutate(root: ET.Element) -> None:
                    iface_el = find_interface_element(root, clean_mac)
                    _mutate_interface_element(iface_el, clean_type, clean_source)

                def verify(defined_xml: str) -> str | None:
                    vroot = ET.fromstring(defined_xml)
                    viface = find_interface_element(vroot, clean_mac)
                    vinfo = _inspect_interface_element(viface)
                    if vinfo["type"] != clean_type or vinfo["source"] != clean_source:
                        return (
                            f"Expected interface '{clean_mac}' to be {clean_type}:{clean_source}, "
                            f"got {vinfo['type']}:{vinfo['source']}."
                        )
                    if _canonical_interface_preserved_parts(viface) != preserved_before:
                        return (
                            f"Unrelated configuration on interface '{clean_mac}' "
                            "(model, address, bandwidth, or attributes) changed unexpectedly."
                        )
                    if _canonical_sibling_interfaces(vroot, clean_mac) != siblings_before:
                        return "Sibling network interface configuration changed unexpectedly."
                    return None

                p_res = mutate_inactive_domain_xml(
                    conn,
                    dom,
                    libvirt,
                    expected_fingerprint=expected_cfg_fp,
                    precheck_fn=precheck,
                    predefine_recheck_fn=predefine_recheck,
                    mutator_fn=mutate,
                    verify_fn=verify,
                )
                persistent_status = "applied"
                new_cfg_fp = p_res["newFingerprint"]

        def _live_attachment_matches(obs_type: Any, obs_source: Any) -> bool:
            return _live_attachment_matches_config(obs_type, obs_source, clean_type, clean_source, options)

        # ---- Step B: Live updateDeviceFlags (independent, fresh UUID handle, never reverses persistent success)
        if want_live:
            live_flag = int(getattr(libvirt, "VIR_DOMAIN_AFFECT_LIVE", 1))
            unsupported_err_codes = {
                int(getattr(libvirt, name, -9999))
                for name in (
                    "VIR_ERR_NO_SUPPORT",
                    "VIR_ERR_OPERATION_UNSUPPORTED",
                    "VIR_ERR_CONFIG_UNSUPPORTED",
                    "VIR_ERR_ARGUMENT_UNSUPPORTED",
                )
            }
            live_update_submitted = False
            try:
                fresh_dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
                cur_state = _domain_state_name(fresh_dom)
                if cur_state != "running" or (initial_dom_id is not None and int(fresh_dom.ID()) != initial_dom_id):
                    raise BackendError(
                        "LIVE_STATE_LOST",
                        f"VM '{dom_name}' left running state or restarted before live network update.",
                        details={"uuid": normalized, "mac": clean_mac},
                    )
                live_xml = fresh_dom.XMLDesc(0)
                if compute_config_fingerprint(normalized, live_xml) != expected_live_fp:
                    raise BackendError(
                        "CONFIG_CHANGED",
                        "Live VM network configuration changed externally before live update.",
                        details={"uuid": normalized, "mac": clean_mac},
                    )
                lroot, _ = parse_domain_xml(live_xml)
                liface = find_interface_element(lroot, clean_mac)
                linfo = _inspect_interface_element(liface)
                if not linfo["editable"]:
                    raise BackendError(
                        linfo["unsupportedCode"] or "UNSUPPORTED_INTERFACE_CONFIG",
                        linfo["unsupportedReason"] or "Interface cannot be edited live here.",
                        details={"uuid": normalized, "mac": clean_mac},
                    )

                if _live_attachment_matches(linfo["type"], linfo["source"]):
                    live_status = "unchanged"
                else:
                    preserved_live_before = _canonical_interface_preserved_parts(liface)
                    iface_copy = copy.deepcopy(liface)
                    _mutate_interface_element(iface_copy, clean_type, clean_source)
                    iface_xml = ET.tostring(iface_copy, encoding="unicode")

                    try:
                        fresh_dom.updateDeviceFlags(iface_xml, live_flag)
                        live_update_submitted = True
                    except Exception as exc:
                        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
                        if err_code in unsupported_err_codes:
                            raise BackendError(
                                "LIVE_NETWORK_UNSUPPORTED",
                                (
                                    f"Hypervisor does not support live network switch to {clean_type}:{clean_source} "
                                    f"for '{clean_mac}': {exc}"
                                ),
                                details={"uuid": normalized, "mac": clean_mac},
                            ) from exc
                        raise BackendError(
                            "LIVE_NETWORK_FAILED",
                            f"Live network update failed for '{clean_mac}': {exc}",
                            details={"uuid": normalized, "mac": clean_mac},
                        ) from exc

                    # Verify live XML via a FRESH UUID lookup (detects VM restarts whose IDs
                    # are not refreshed on an existing libvirt domain handle!).
                    try:
                        verify_dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
                        if (
                            not verify_dom.isActive()
                            or _domain_state_name(verify_dom) != "running"
                            or (initial_dom_id is not None and int(verify_dom.ID()) != initial_dom_id)
                        ):
                            live_status = "unverified"
                            reconciliation_required = True
                            errors.append(
                                {
                                    "scope": "live",
                                    "code": "LIVE_STATE_LOST",
                                    "message": f"VM '{dom_name}' left running state or restarted during live network verification.",
                                }
                            )
                        else:
                            after_lxml = verify_dom.XMLDesc(0)
                            after_lroot = ET.fromstring(after_lxml)
                            after_liface = find_interface_element(after_lroot, clean_mac)
                            after_linfo = _inspect_interface_element(after_liface)
                            if (
                                _live_attachment_matches(after_linfo["type"], after_linfo["source"])
                                and _canonical_interface_preserved_parts(after_liface) == preserved_live_before
                            ):
                                live_status = "applied"
                            else:
                                live_status = "unverified"
                                reconciliation_required = True
                                errors.append(
                                    {
                                        "scope": "live",
                                        "code": "LIVE_VERIFICATION_FAILED",
                                        "message": (
                                            f"Live interface '{clean_mac}' reported "
                                            f"{after_linfo['type']}:{after_linfo['source']} after update."
                                        ),
                                    }
                                )
                    except Exception as exc:
                        live_status = "unverified"
                        reconciliation_required = True
                        errors.append(
                            {
                                "scope": "live",
                                "code": "LIVE_VERIFICATION_UNAVAILABLE",
                                "message": f"Unable to verify live interface state after update: {exc}",
                            }
                        )
            except BackendError as exc:
                live_status = "unverified" if live_update_submitted else "failed"
                reconciliation_required = True
                errors.append({"scope": "live", "code": exc.code, "message": exc.message})
                if not want_persistent:
                    actual_state = _read_actual_interface_state(conn, libvirt, normalized, clean_mac)
                    raise BackendError(
                        exc.code,
                        exc.message,
                        details={
                            **(exc.details or {}),
                            "persistent": persistent_status,
                            "live": live_status,
                            "actual": {
                                "persistent": actual_state["persistent"],
                                "live": actual_state["live"],
                            },
                            "reconciliationRequired": True,
                        },
                    ) from exc
            except Exception as exc:
                # Never drop a successful persistent update into INTERNAL_ERROR on a libvirt/read failure!
                err_code_str = "LIVE_VERIFICATION_UNAVAILABLE" if live_update_submitted else "LIVE_NETWORK_FAILED"
                err_msg_str = f"Unable to complete live network phase for '{clean_mac}': {exc}"
                live_status = "unverified" if live_update_submitted else "failed"
                reconciliation_required = True
                errors.append({"scope": "live", "code": err_code_str, "message": err_msg_str})
                if not want_persistent:
                    actual_state = _read_actual_interface_state(conn, libvirt, normalized, clean_mac)
                    raise BackendError(
                        err_code_str,
                        err_msg_str,
                        details={
                            "uuid": normalized,
                            "mac": clean_mac,
                            "persistent": persistent_status,
                            "live": live_status,
                            "actual": {
                                "persistent": actual_state["persistent"],
                                "live": actual_state["live"],
                            },
                            "reconciliationRequired": True,
                        },
                    ) from exc

        # ---- Final Reconciliation (fresh UUID read-back comparing every requested scope)
        actual_state = _read_actual_interface_state(conn, libvirt, normalized, clean_mac)

        if want_persistent and persistent_status in ("applied", "unchanged"):
            act_p = actual_state["persistent"]
            if act_p is None:
                persistent_status = "unverified"
                new_cfg_fp = None
                reconciliation_required = True
                err_c = "PERSISTENT_STATE_LOST" if actual_state["isPersistent"] is False else "PERSISTENT_VERIFICATION_UNAVAILABLE"
                err_m = (
                    f"VM '{dom_name}' lost persistent definition after update."
                    if err_c == "PERSISTENT_STATE_LOST"
                    else f"Unable to re-read persistent interface '{clean_mac}' after update."
                )
                errors.append({"scope": "persistent", "code": err_c, "message": err_m})
            elif act_p["type"] != clean_type or act_p["source"] != clean_source:
                persistent_status = "unverified"
                reconciliation_required = True
                errors.append(
                    {
                        "scope": "persistent",
                        "code": "CONFIG_CHANGED",
                        "message": (
                            f"Persistent interface '{clean_mac}' drifted externally to "
                            f"{act_p['type']}:{act_p['source']} (requested {clean_type}:{clean_source})."
                        ),
                    }
                )

        if want_live and live_status in ("applied", "unchanged"):
            act_l = actual_state["live"]
            runtime_restarted = (
                initial_dom_id is not None
                and actual_state["runtimeId"] is not None
                and actual_state["runtimeId"] != initial_dom_id
            )
            confirmed_live_lost = bool(
                actual_state.get("domainMissing")
                or actual_state.get("liveStateConfirmed") == "inactive"
                or runtime_restarted
            )
            if confirmed_live_lost:
                live_status = "unverified"
                reconciliation_required = True
                errors.append(
                    {
                        "scope": "live",
                        "code": "LIVE_STATE_LOST",
                        "message": f"VM '{dom_name}' left running state or restarted during final network reconciliation.",
                    }
                )
            elif act_l is None:
                live_status = "unverified"
                reconciliation_required = True
                errors.append(
                    {
                        "scope": "live",
                        "code": "LIVE_VERIFICATION_UNAVAILABLE",
                        "message": f"Unable to re-read live interface '{clean_mac}' during final network reconciliation.",
                    }
                )
            elif not _live_attachment_matches(act_l["type"], act_l["source"]):
                live_status = "unverified"
                reconciliation_required = True
                errors.append(
                    {
                        "scope": "live",
                        "code": "CONFIG_CHANGED",
                        "message": (
                            f"Live interface '{clean_mac}' drifted externally to "
                            f"{act_l['type']}:{act_l['source']} (requested {clean_type}:{clean_source})."
                        ),
                    }
                )

        statuses = [s for s in (persistent_status, live_status) if s != "skipped"]
        if any(s == "failed" for s in statuses) and any(s in ("applied", "unchanged", "unverified") for s in statuses):
            outcome = "partial"
        elif any(s == "unverified" for s in statuses):
            outcome = "partial" if any(s in ("applied", "unchanged") for s in statuses) else "unverified"
        elif all(s == "unchanged" for s in statuses):
            outcome = "unchanged"
        else:
            outcome = "applied"

        effective_next_boot = bool(
            clean_scope == "persistent"
            and persistent_status == "applied"
            and actual_state["live"] is not None
        )

        return {
            "uuid": normalized,
            "name": dom_name,
            "mac": clean_mac,
            "appliedScope": clean_scope,
            "requestedType": clean_type,
            "requestedSource": clean_source,
            "outcome": outcome,
            "changed": persistent_status == "applied" or live_status == "applied",
            "persistent": persistent_status,
            "live": live_status,
            "effectiveOnNextBoot": effective_next_boot,
            "reconciliationRequired": reconciliation_required,
            "errors": errors,
            "actual": {
                "persistent": actual_state["persistent"],
                "live": actual_state["live"],
            },
            "configFingerprint": actual_state["configFingerprint"] if actual_state["configFingerprint"] is not None else new_cfg_fp,
            "liveFingerprint": actual_state["liveFingerprint"],
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
