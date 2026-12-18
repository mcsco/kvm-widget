"""Phase 3.1 & 3.2 persistent and live vCPU/RAM configuration built on ``backend.xml_config``.

Key invariants:
- Supports three explicit scopes: ``persistent`` (next-boot inactive XML), ``live``
  (running guest only), and ``live_and_persistent`` (both, with independent verification).
- Supports partial updates (``vcpus`` only, ``memoryMiB`` only, or both) and preserves
  untouched resource elements verbatim.
- Distinguishes startup/current allocations from maximum allocations and fails closed
  with ``HOST_LIMITS_UNAVAILABLE`` on any resource increase when host capacity cannot
  be established (while still permitting unchanged allocations and safe reductions).
- Inspects CPU-indexed tuning (``<cputune>`` ``<vcpupin>`` / ``<vcpusched>``), NUMA,
  per-vCPU ``<vcpus>`` lists, and memballoon availability before applying mutations.
- Revalidates managed-save eligibility immediately before ``defineXML`` alongside the
  final fingerprint check (acknowledging libvirt's non-atomic API boundary).
- Never automatically reverses successful live changes when another step fails; instead
  re-reads actual live and persistent allocations and returns a structured ``partial``
  outcome with ``reconciliationRequired: true``.
"""

from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from typing import Any

from backend.domains import (
    _domain_state_name,
    _import_libvirt,
    _lookup_domain_by_uuid,
    open_connection,
)
from backend.validation import PRODUCTION_URI, BackendError, validate_uuid
from backend.xml_config import (
    _canonicalize_element,
    _memory_text_to_kib,
    compute_config_fingerprint,
    extract_disks_config,
    extract_hardware_config,
    extract_interfaces_config,
    mutate_inactive_domain_xml,
    parse_domain_xml,
    read_inactive_domain_xml,
    read_inactive_domain_xml_with_meta,
    validate_config_fingerprint,
)

MIN_VCPUS = 1
MAX_VCPUS_ABS = 1024
MIN_MEMORY_MIB = 128
MAX_MEMORY_MIB_ABS = 16 * 1024 * 1024  # 16 TiB sanity ceiling
VALID_SCOPES = frozenset({"persistent", "live", "live_and_persistent"})
LIVE_VERIFY_ATTEMPTS = 4
LIVE_VERIFY_POLL_SECONDS = 0.05


def get_host_hardware_limits(conn: Any) -> dict[str, int | None]:
    """Return host logical CPU count and total RAM (MiB) via ``conn.getInfo()``."""
    try:
        info = conn.getInfo()  # [model, memMiB, cpus, mhz, nodes, sockets, cores, threads]
        host_mem_mib = int(info[1]) if len(info) > 1 and int(info[1]) > 0 else None
        host_cpus = int(info[2]) if len(info) > 2 and int(info[2]) > 0 else None
        return {"hostMaxVcpus": host_cpus, "hostTotalMemoryMiB": host_mem_mib}
    except Exception:
        return {"hostMaxVcpus": None, "hostTotalMemoryMiB": None}


def _check_managed_save(dom: Any, libvirt_mod: Any) -> tuple[bool, str | None]:
    no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1))
    try:
        return bool(dom.hasManagedSaveImage(0)), None
    except Exception as exc:
        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
        if err_code == no_support:
            return False, None
        return False, f"Unable to verify managed-save state: {exc}"


def _parse_cpuset_max_index(spec: str) -> tuple[int | None, str | None]:
    """Return ``(max_vcpu_index, error)`` for a libvirt cpuset string (e.g. ``'0-3,^2'``)."""
    text = (spec or "").strip()
    if not text:
        return None, "empty vcpus specification"
    max_idx: int | None = None
    for part in text.split(","):
        token = part.strip()
        if not token:
            return None, f"malformed vcpus token in '{spec}'"
        if token.startswith("^"):
            token = token[1:].strip()
        if "-" in token:
            bounds = token.split("-", 1)
            if not bounds[0].isdigit() or not bounds[1].isdigit():
                return None, f"unparseable vcpus range '{part}' in '{spec}'"
            lo, hi = int(bounds[0]), int(bounds[1])
            if hi < lo:
                return None, f"inverted vcpus range '{part}' in '{spec}'"
            candidate = hi
        else:
            if not token.isdigit():
                return None, f"unparseable vcpu index '{part}' in '{spec}'"
            candidate = int(token)
        if max_idx is None or candidate > max_idx:
            max_idx = candidate
    return max_idx, None


def _inspect_cputune_vcpu_indices(root: ET.Element) -> tuple[int | None, str | None]:
    """Inspect ``<cputune>`` for CPU-indexed ``<vcpupin>`` and ``<vcpusched>`` assignments."""
    cputune = root.find("cputune")
    if cputune is None:
        return None, None

    highest: int | None = None
    for pin in cputune.findall("vcpupin"):
        raw = (pin.attrib.get("vcpu") or "").strip()
        if not raw.isdigit():
            return None, "VM contains a <vcpupin> entry with an unrecognized vcpu index."
        idx = int(raw)
        if highest is None or idx > highest:
            highest = idx

    for sched in cputune.findall("vcpusched"):
        spec = sched.attrib.get("vcpus") or ""
        idx, err = _parse_cpuset_max_index(spec)
        if err is not None:
            return None, f"VM contains a <vcpusched> entry that cannot be safely checked ({err})."
        if idx is not None and (highest is None or idx > highest):
            highest = idx

    return highest, None


def _inspect_topology_constraints(root: ET.Element, current_vcpus_max: int) -> dict[str, Any]:
    """Inspect XML for NUMA, per-vCPU layout, custom CPU topology, ``<cputune>``, or ``<maxMemory>``."""
    cpu_el = root.find("cpu")
    has_numa = cpu_el is not None and cpu_el.find("numa") is not None
    has_vcpus_list = root.find("vcpus") is not None

    topo_el = cpu_el.find("topology") if cpu_el is not None else None
    has_topology = topo_el is not None
    simple_topology = False
    topo_summary: str | None = None
    if topo_el is not None:
        s = (topo_el.attrib.get("sockets") or "").strip()
        c = (topo_el.attrib.get("cores") or "").strip()
        t = (topo_el.attrib.get("threads") or "").strip()
        dies = (topo_el.attrib.get("dies") or "").strip()
        clusters = (topo_el.attrib.get("clusters") or "").strip()
        topo_summary = f"{s or '?'}s/{c or '?'}c/{t or '?'}t"
        if (
            s == "1"
            and t == "1"
            and dies in ("", "1")
            and clusters in ("", "1")
            and c.isdigit()
            and int(c) == current_vcpus_max
        ):
            simple_topology = True

    max_mem_ceiling_kib: int | None = None
    max_mem_el = root.find("maxMemory")
    if max_mem_el is not None and (max_mem_el.text or "").strip():
        max_mem_ceiling_kib = _memory_text_to_kib(
            max_mem_el.text or "",
            max_mem_el.attrib.get("unit", "KiB"),
        )

    cputune_max_idx, cputune_err = _inspect_cputune_vcpu_indices(root)

    return {
        "hasNuma": has_numa,
        "hasVcpusList": has_vcpus_list,
        "hasTopology": has_topology,
        "simpleTopology": simple_topology,
        "topologySummary": topo_summary,
        "maxMemoryCeilingKiB": max_mem_ceiling_kib,
        "cputuneMaxVcpuIndex": cputune_max_idx,
        "cputuneError": cputune_err,
    }


def _inspect_memballoon(root: ET.Element, uri: str) -> tuple[bool, str | None, str | None]:
    """Return ``(balloon_supported, model, blocked_reason)`` for live memory resizing."""
    devices = root.find("devices")
    balloon_el = devices.find("memballoon") if devices is not None else None
    if balloon_el is not None:
        model = (balloon_el.attrib.get("model") or "").strip().lower()
        if model == "none":
            return (
                False,
                "none",
                "Live RAM resizing is unavailable because memballoon is disabled (model='none').",
            )
        if model:
            return True, model, None
        return (
            False,
            None,
            "Live RAM resizing requires a configured virtio memballoon device.",
        )

    # On production QEMU, live memory resizing requires a memballoon device.
    # On test:///default, the mock hypervisor supports setMemoryFlags natively unless model='none'.
    if uri == PRODUCTION_URI:
        return (
            False,
            None,
            "Live RAM resizing requires a virtio memballoon device (none configured in VM XML).",
        )
    return True, "test-driver", None


def _collect_hardware_hints(root: ET.Element, hw: dict[str, Any]) -> dict[str, Any]:
    disks = extract_disks_config(root)
    ifaces = extract_interfaces_config(root)
    disk_buses = sorted({d["bus"] for d in disks if d["writable"] and d["bus"]})
    nic_models = sorted({i["model"] for i in ifaces if i.get("model")})
    return {
        "cpuMode": hw.get("cpuMode"),
        "diskBuses": disk_buses,
        "nicModels": nic_models,
        "hasVirtioDisk": "virtio" in disk_buses,
        "hasVirtioNic": "virtio" in nic_models,
        "isHostPassthrough": hw.get("cpuMode") == "host-passthrough",
    }


def _enforce_host_bounds(
    *,
    host_cpus: int | None,
    host_mem: int | None,
    vcpu_changing: bool,
    cur_vcpus_cur: int,
    cur_vcpus_max: int,
    desired_vcpus_cur: int,
    desired_vcpus_max: int,
    mem_changing: bool,
    cur_mem_cur_mib: int,
    cur_mem_max_mib: int,
    desired_mem_cur_mib: int,
    desired_mem_max_mib: int,
) -> None:
    """Enforce host capacity on resulting allocations, failing closed on increases if unknown."""
    if vcpu_changing:
        vcpu_increasing = (desired_vcpus_cur > cur_vcpus_cur) or (desired_vcpus_max > cur_vcpus_max)
        if vcpu_increasing and host_cpus is None:
            raise BackendError(
                "HOST_LIMITS_UNAVAILABLE",
                "Cannot establish host logical CPU capacity; refusing vCPU increase.",
                details={"field": "vcpus"},
            )
        if host_cpus is not None:
            if desired_vcpus_cur > host_cpus and desired_vcpus_cur > cur_vcpus_cur:
                raise BackendError(
                    "OUT_OF_RANGE",
                    f"Requested vCPUs ({desired_vcpus_cur}) exceeds host logical CPU count ({host_cpus}).",
                    details={"field": "vcpus", "hostMax": host_cpus, "value": desired_vcpus_cur},
                )
            if desired_vcpus_max > host_cpus and desired_vcpus_max > cur_vcpus_max:
                raise BackendError(
                    "OUT_OF_RANGE",
                    f"Requested maximum vCPUs ({desired_vcpus_max}) exceeds host logical CPU count ({host_cpus}).",
                    details={"field": "vcpus", "hostMax": host_cpus, "value": desired_vcpus_max},
                )

    if mem_changing:
        mem_increasing = (desired_mem_cur_mib > cur_mem_cur_mib) or (desired_mem_max_mib > cur_mem_max_mib)
        if mem_increasing and host_mem is None:
            raise BackendError(
                "HOST_LIMITS_UNAVAILABLE",
                "Cannot establish host physical memory capacity; refusing RAM increase.",
                details={"field": "memoryMiB"},
            )
        if host_mem is not None:
            if desired_mem_cur_mib > host_mem and desired_mem_cur_mib > cur_mem_cur_mib:
                raise BackendError(
                    "OUT_OF_RANGE",
                    f"Requested RAM ({desired_mem_cur_mib} MiB) exceeds host physical memory ({host_mem} MiB).",
                    details={"field": "memoryMiB", "hostMax": host_mem, "value": desired_mem_cur_mib},
                )
            if desired_mem_max_mib > host_mem and desired_mem_max_mib > cur_mem_max_mib:
                raise BackendError(
                    "OUT_OF_RANGE",
                    f"Requested maximum RAM ({desired_mem_max_mib} MiB) exceeds host physical memory ({host_mem} MiB).",
                    details={"field": "memoryMiB", "hostMax": host_mem, "value": desired_mem_max_mib},
                )


def build_persistent_hardware_summary(
    conn: Any,
    dom: Any,
    libvirt_mod: Any,
) -> dict[str, Any]:
    """Collect read-only persistent hardware state, bounds, split-allocation metadata, and hints."""
    host_limits = get_host_hardware_limits(conn)
    if not dom.isPersistent():
        return {
            "configFingerprint": None,
            "secureXmlAvailable": False,
            "canEditPersistent": False,
            "editBlockedReason": "Transient domains have no persistent configuration.",
            "vcpusMax": 0,
            "vcpusCurrent": 0,
            "memoryMaxMiB": 0,
            "memoryCurrentMiB": 0,
            "hasSplitVcpus": False,
            "hasSplitMemory": False,
            "hostMaxVcpus": host_limits["hostMaxVcpus"],
            "hostTotalMemoryMiB": host_limits["hostTotalMemoryMiB"],
            "maxMemoryCeilingMiB": None,
            "hasCustomTopology": False,
            "hasVcpusList": False,
            "topologySummary": None,
            "minVcpusPinned": None,
            "hints": {
                "cpuMode": None,
                "diskBuses": [],
                "nicModels": [],
                "hasVirtioDisk": False,
                "hasVirtioNic": False,
                "isHostPassthrough": False,
            },
        }

    domain_uuid = dom.UUIDString().lower()
    inactive_xml, secure_used = read_inactive_domain_xml_with_meta(dom, libvirt_mod, require_secure=False)
    root, ns_map = parse_domain_xml(inactive_xml)
    hw = extract_hardware_config(root)
    topo = _inspect_topology_constraints(root, hw["vcpusMax"])
    hints = _collect_hardware_hints(root, hw)
    has_ms, ms_err = _check_managed_save(dom, libvirt_mod)

    can_edit = True
    blocked_reason: str | None = None
    if not secure_used:
        can_edit = False
        blocked_reason = "Full secure XML is unavailable on this connection; persistent edits require read-write access."
    elif getattr(ns_map, "unsupported_reason", None):
        can_edit = False
        blocked_reason = str(getattr(ns_map, "unsupported_reason"))
    elif ms_err:
        can_edit = False
        blocked_reason = ms_err
    elif has_ms:
        can_edit = False
        blocked_reason = "Clear managed-save state before modifying VM hardware."
    elif topo["hasNuma"]:
        can_edit = False
        blocked_reason = "VM defines explicit NUMA cell topology; edit hardware in virt-manager."

    ceiling_kib = topo["maxMemoryCeilingKiB"]
    has_split_vcpus = hw["vcpusCurrent"] != hw["vcpusMax"]
    has_split_mem = hw["memoryCurrentKiB"] != hw["memoryMaxKiB"]
    min_vcpus_pinned = (
        int(topo["cputuneMaxVcpuIndex"]) + 1
        if topo["cputuneMaxVcpuIndex"] is not None
        else None
    )

    return {
        "configFingerprint": compute_config_fingerprint(domain_uuid, inactive_xml) if secure_used else None,
        "secureXmlAvailable": secure_used,
        "canEditPersistent": can_edit,
        "editBlockedReason": blocked_reason,
        "vcpusMax": hw["vcpusMax"],
        "vcpusCurrent": hw["vcpusCurrent"],
        "memoryMaxMiB": hw["memoryMaxMiB"],
        "memoryCurrentMiB": hw["memoryCurrentMiB"],
        "hasSplitVcpus": has_split_vcpus,
        "hasSplitMemory": has_split_mem,
        "hostMaxVcpus": host_limits["hostMaxVcpus"],
        "hostTotalMemoryMiB": host_limits["hostTotalMemoryMiB"],
        "maxMemoryCeilingMiB": (ceiling_kib // 1024) if ceiling_kib is not None else None,
        "hasCustomTopology": bool(topo["hasTopology"] and not topo["simpleTopology"]),
        "hasVcpusList": bool(topo["hasVcpusList"]),
        "topologySummary": topo["topologySummary"],
        "minVcpusPinned": min_vcpus_pinned,
        "hints": hints,
    }


def build_live_hardware_summary(
    uri: str,
    conn: Any,
    dom: Any,
    libvirt_mod: Any,
) -> dict[str, Any]:
    """Collect read-only live hardware capabilities, ceilings, balloon support, and fingerprint."""
    host_limits = get_host_hardware_limits(conn)
    state = _domain_state_name(dom)
    if state != "running":
        reason = (
            "Resume the VM to apply live hardware changes."
            if state in ("paused", "pmsuspended")
            else "Start the VM to apply live hardware changes."
        )
        return {
            "isActive": False,
            "liveFingerprint": None,
            "canEditLive": False,
            "liveBlockedReason": reason,
            "canEditLiveVcpus": False,
            "liveVcpusBlockedReason": reason,
            "canEditLiveMemory": False,
            "liveMemoryBlockedReason": reason,
            "vcpusLiveCurrent": 0,
            "vcpusLiveMax": 0,
            "memoryLiveCurrentMiB": 0,
            "memoryLiveMaxMiB": 0,
            "hasBalloon": False,
            "balloonModel": None,
            "hasVcpusList": False,
            "minVcpusPinned": None,
            "hostMaxVcpus": host_limits["hostMaxVcpus"],
            "hostTotalMemoryMiB": host_limits["hostTotalMemoryMiB"],
        }

    domain_uuid = dom.UUIDString().lower()
    live_xml = dom.XMLDesc(0)
    live_fp = compute_config_fingerprint(domain_uuid, live_xml)
    live_root, _ns = parse_domain_xml(live_xml)
    hw = extract_hardware_config(live_root)
    topo = _inspect_topology_constraints(live_root, hw["vcpusMax"])
    has_balloon, balloon_model, balloon_reason = _inspect_memballoon(live_root, uri)

    can_live_vcpu = True
    vcpu_blocked: str | None = None
    if topo["hasNuma"]:
        can_live_vcpu = False
        vcpu_blocked = "VM defines explicit NUMA cell topology; edit hardware in virt-manager."
    elif topo["hasVcpusList"]:
        can_live_vcpu = False
        vcpu_blocked = "VM defines an explicit <vcpus> layout; change vCPUs in virt-manager."
    elif topo["cputuneError"]:
        can_live_vcpu = False
        vcpu_blocked = topo["cputuneError"]

    can_live_mem = True
    mem_blocked: str | None = None
    if topo["hasNuma"]:
        can_live_mem = False
        mem_blocked = "VM defines explicit NUMA cell topology; edit hardware in virt-manager."
    elif not has_balloon:
        can_live_mem = False
        mem_blocked = balloon_reason

    can_edit_live = can_live_vcpu or can_live_mem
    overall_blocked: str | None = None
    if not can_edit_live:
        overall_blocked = vcpu_blocked or mem_blocked or "Live hardware changes are unavailable for this VM."

    min_vcpus_pinned = (
        int(topo["cputuneMaxVcpuIndex"]) + 1
        if topo["cputuneMaxVcpuIndex"] is not None
        else None
    )

    return {
        "isActive": True,
        "liveFingerprint": live_fp,
        "canEditLive": can_edit_live,
        "liveBlockedReason": overall_blocked,
        "canEditLiveVcpus": can_live_vcpu,
        "liveVcpusBlockedReason": vcpu_blocked,
        "canEditLiveMemory": can_live_mem,
        "liveMemoryBlockedReason": mem_blocked,
        "vcpusLiveCurrent": hw["vcpusCurrent"],
        "vcpusLiveMax": hw["vcpusMax"],
        "memoryLiveCurrentKiB": hw["memoryCurrentKiB"],
        "memoryLiveMaxKiB": hw["memoryMaxKiB"],
        "memoryLiveCurrentMiB": hw["memoryCurrentMiB"],
        "memoryLiveMaxMiB": hw["memoryMaxMiB"],
        "hasBalloon": has_balloon,
        "balloonModel": balloon_model,
        "hasVcpusList": bool(topo["hasVcpusList"]),
        "minVcpusPinned": min_vcpus_pinned,
        "hostMaxVcpus": host_limits["hostMaxVcpus"],
        "hostTotalMemoryMiB": host_limits["hostTotalMemoryMiB"],
    }


def _validate_positive_int(value: Any, *, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BackendError("INVALID_PARAM", f"'{name}' must be an integer.")
    if value < minimum or value > maximum:
        raise BackendError(
            "OUT_OF_RANGE",
            f"'{name}' must be between {minimum} and {maximum} (received {value}).",
            details={"field": name, "min": minimum, "max": maximum, "value": value},
        )
    return value


def _apply_persistent_on_domain(
    conn: Any,
    dom: Any,
    libvirt: Any,
    *,
    normalized: str,
    target_vcpus: int | None,
    target_mem_kib: int | None,
    expected_fp: str,
    host_limits: dict[str, int | None],
) -> dict[str, Any]:
    """Internal persistent hardware mutation helper shared by persistent and combined scopes."""
    dom_name = dom.name()
    dom_state = _domain_state_name(dom)

    current_xml = read_inactive_domain_xml(dom, libvirt, require_secure=True)
    current_fp = compute_config_fingerprint(normalized, current_xml)
    if current_fp != expected_fp:
        raise BackendError(
            "CONFIG_CHANGED",
            "VM configuration changed externally since it was loaded. Refresh and retry.",
            details={"uuid": normalized},
        )

    cur_root, _cur_ns = parse_domain_xml(current_xml)
    cur_hw = extract_hardware_config(cur_root)

    vcpu_is_split = cur_hw["vcpusCurrent"] != cur_hw["vcpusMax"]
    mem_is_split = cur_hw["memoryCurrentKiB"] != cur_hw["memoryMaxKiB"]

    if target_vcpus is None:
        vcpu_changing = False
        desired_vcpus_max = cur_hw["vcpusMax"]
        desired_vcpus_cur = cur_hw["vcpusCurrent"]
    elif vcpu_is_split:
        if target_vcpus > cur_hw["vcpusMax"]:
            raise BackendError(
                "SPLIT_ALLOCATION_UNSUPPORTED",
                (
                    f"VM has separate startup ({cur_hw['vcpusCurrent']}) and maximum "
                    f"({cur_hw['vcpusMax']}) vCPUs. Raise maximum vCPUs in virt-manager "
                    f"or choose startup vCPUs <= {cur_hw['vcpusMax']}."
                ),
                details={
                    "uuid": normalized,
                    "field": "vcpus",
                    "current": cur_hw["vcpusCurrent"],
                    "max": cur_hw["vcpusMax"],
                },
            )
        vcpu_changing = target_vcpus != cur_hw["vcpusCurrent"]
        desired_vcpus_max = cur_hw["vcpusMax"]
        desired_vcpus_cur = target_vcpus
    else:
        vcpu_changing = (target_vcpus != cur_hw["vcpusMax"]) or (target_vcpus != cur_hw["vcpusCurrent"])
        desired_vcpus_max = target_vcpus
        desired_vcpus_cur = target_vcpus

    if target_mem_kib is None:
        mem_changing = False
        desired_mem_max_kib = cur_hw["memoryMaxKiB"]
        desired_mem_cur_kib = cur_hw["memoryCurrentKiB"]
    elif mem_is_split:
        if target_mem_kib > cur_hw["memoryMaxKiB"]:
            raise BackendError(
                "SPLIT_ALLOCATION_UNSUPPORTED",
                (
                    f"VM has separate startup ({cur_hw['memoryCurrentMiB']} MiB) and maximum "
                    f"({cur_hw['memoryMaxMiB']} MiB) RAM. Raise maximum RAM in virt-manager "
                    f"or choose startup RAM <= {cur_hw['memoryMaxMiB']} MiB."
                ),
                details={
                    "uuid": normalized,
                    "field": "memoryMiB",
                    "currentMiB": cur_hw["memoryCurrentMiB"],
                    "maxMiB": cur_hw["memoryMaxMiB"],
                },
            )
        mem_changing = target_mem_kib != cur_hw["memoryCurrentKiB"]
        desired_mem_max_kib = cur_hw["memoryMaxKiB"]
        desired_mem_cur_kib = target_mem_kib
    else:
        mem_changing = (
            target_mem_kib != cur_hw["memoryMaxKiB"]
            or target_mem_kib != cur_hw["memoryCurrentKiB"]
        )
        desired_mem_max_kib = target_mem_kib
        desired_mem_cur_kib = target_mem_kib

    _enforce_host_bounds(
        host_cpus=host_limits["hostMaxVcpus"],
        host_mem=host_limits["hostTotalMemoryMiB"],
        vcpu_changing=vcpu_changing,
        cur_vcpus_cur=cur_hw["vcpusCurrent"],
        cur_vcpus_max=cur_hw["vcpusMax"],
        desired_vcpus_cur=desired_vcpus_cur,
        desired_vcpus_max=desired_vcpus_max,
        mem_changing=mem_changing,
        cur_mem_cur_mib=cur_hw["memoryCurrentMiB"],
        cur_mem_max_mib=cur_hw["memoryMaxMiB"],
        desired_mem_cur_mib=desired_mem_cur_kib // 1024,
        desired_mem_max_mib=desired_mem_max_kib // 1024,
    )

    if not vcpu_changing and not mem_changing:
        return {
            "uuid": normalized,
            "name": dom_name,
            "changed": False,
            "vcpuStatus": "unchanged" if target_vcpus is not None else "skipped",
            "memoryStatus": "unchanged" if target_mem_kib is not None else "skipped",
            "appliedScope": "persistent",
            "effectiveOnNextBoot": dom_state != "shutoff",
            "vcpus": desired_vcpus_cur,
            "vcpusMax": desired_vcpus_max,
            "memoryMiB": desired_mem_cur_kib // 1024,
            "memoryMaxMiB": desired_mem_max_kib // 1024,
            "configFingerprint": current_fp,
        }

    adjust_simple_topology = False
    orig_cputune_el = cur_root.find("cputune")
    orig_cputune_canon = _canonicalize_element(orig_cputune_el) if orig_cputune_el is not None else None
    orig_vcpu_canon = _canonicalize_element(cur_root.find("vcpu")) if cur_root.find("vcpu") is not None else None
    orig_mem_canon = _canonicalize_element(cur_root.find("memory")) if cur_root.find("memory") is not None else None
    orig_cur_mem_canon = (
        _canonicalize_element(cur_root.find("currentMemory"))
        if cur_root.find("currentMemory") is not None
        else None
    )

    def _assert_no_managed_save(d: Any, phase_label: str) -> None:
        has_ms, ms_err = _check_managed_save(d, libvirt)
        if ms_err:
            raise BackendError("DEPENDENCY_CHECK_FAILED", ms_err, details={"uuid": normalized})
        if has_ms:
            raise BackendError(
                "HAS_MANAGED_SAVE",
                f"Clear managed-save state before changing VM hardware ({phase_label}).",
                details={"uuid": normalized},
            )

    def precheck(d: Any, root: ET.Element, _xml: str) -> None:
        nonlocal adjust_simple_topology
        _assert_no_managed_save(d, "initial check")

        hw_now = extract_hardware_config(root)
        topo = _inspect_topology_constraints(root, hw_now["vcpusMax"])
        if topo["hasNuma"]:
            raise BackendError(
                "UNSUPPORTED_TOPOLOGY",
                "VM defines explicit NUMA cell topology; edit hardware in virt-manager.",
                details={"uuid": normalized},
            )

        vcpu_max_changing = vcpu_changing and (desired_vcpus_max != hw_now["vcpusMax"])
        if vcpu_changing and topo["hasVcpusList"]:
            raise BackendError(
                "UNSUPPORTED_TOPOLOGY",
                "VM defines explicit per-vCPU layout; edit vCPUs in virt-manager.",
                details={"uuid": normalized},
            )

        if vcpu_max_changing:
            if topo["hasTopology"]:
                if topo["simpleTopology"]:
                    adjust_simple_topology = True
                else:
                    raise BackendError(
                        "UNSUPPORTED_TOPOLOGY",
                        (
                            f"VM defines a custom CPU topology ({topo['topologySummary']}); "
                            "edit vCPUs in virt-manager."
                        ),
                        details={"uuid": normalized},
                    )

            if desired_vcpus_max < hw_now["vcpusMax"]:
                if topo["cputuneError"]:
                    raise BackendError(
                        "UNSUPPORTED_TOPOLOGY",
                        topo["cputuneError"],
                        details={"uuid": normalized},
                    )
                max_pin_idx = topo["cputuneMaxVcpuIndex"]
                if max_pin_idx is not None and max_pin_idx >= desired_vcpus_max:
                    raise BackendError(
                        "UNSUPPORTED_TOPOLOGY",
                        (
                            f"Reducing vCPUs to {desired_vcpus_max} would invalidate existing "
                            f"<cputune> assignment for vCPU {max_pin_idx}; edit CPU tuning in virt-manager."
                        ),
                        details={"uuid": normalized, "maxPinnedVcpuIndex": max_pin_idx},
                    )

        if mem_changing:
            ceiling_kib = topo["maxMemoryCeilingKiB"]
            if ceiling_kib is not None and desired_mem_max_kib > ceiling_kib:
                raise BackendError(
                    "OUT_OF_RANGE",
                    (
                        f"Requested RAM ({desired_mem_max_kib // 1024} MiB) exceeds configured <maxMemory> "
                        f"ceiling ({ceiling_kib // 1024} MiB); edit in virt-manager."
                    ),
                    details={"uuid": normalized, "maxMemoryCeilingMiB": ceiling_kib // 1024},
                )

    def predefine_recheck(d: Any) -> None:
        _assert_no_managed_save(d, "detected immediately before saving")

    def mutate(root: ET.Element) -> None:
        if vcpu_changing:
            vcpu_el = root.find("vcpu")
            if vcpu_el is None:
                vcpu_el = ET.SubElement(root, "vcpu")
            vcpu_el.text = str(desired_vcpus_max)
            if desired_vcpus_cur != desired_vcpus_max:
                vcpu_el.set("current", str(desired_vcpus_cur))
            else:
                vcpu_el.attrib.pop("current", None)

            if adjust_simple_topology:
                topo_el = root.find("./cpu/topology")
                if topo_el is not None:
                    topo_el.set("cores", str(desired_vcpus_max))

        if mem_changing:
            if not mem_is_split:
                mem_el = root.find("memory")
                if mem_el is None:
                    mem_el = ET.SubElement(root, "memory")
                mem_el.set("unit", "KiB")
                mem_el.text = str(desired_mem_max_kib)

            cur_mem_el = root.find("currentMemory")
            if cur_mem_el is None:
                cur_mem_el = ET.Element("currentMemory")
                mem_anchor = root.find("memory")
                children = list(root)
                if mem_anchor is not None:
                    root.insert(children.index(mem_anchor) + 1, cur_mem_el)
                else:
                    root.append(cur_mem_el)
            cur_mem_el.set("unit", "KiB")
            cur_mem_el.text = str(desired_mem_cur_kib)

    def verify(defined_xml: str) -> str | None:
        vroot = ET.fromstring(defined_xml)
        vhw = extract_hardware_config(vroot)
        if vhw["vcpusMax"] != desired_vcpus_max or vhw["vcpusCurrent"] != desired_vcpus_cur:
            return (
                f"Expected persistent vCPUs current={desired_vcpus_cur}/max={desired_vcpus_max}, "
                f"got current={vhw['vcpusCurrent']}/max={vhw['vcpusMax']}."
            )
        if vhw["memoryMaxKiB"] != desired_mem_max_kib or vhw["memoryCurrentKiB"] != desired_mem_cur_kib:
            return (
                f"Expected persistent RAM current={desired_mem_cur_kib // 1024} MiB/"
                f"max={desired_mem_max_kib // 1024} MiB, got current={vhw['memoryCurrentMiB']} MiB/"
                f"max={vhw['memoryMaxMiB']} MiB."
            )
        if adjust_simple_topology:
            vtopo = vroot.find("./cpu/topology")
            if vtopo is None or vtopo.attrib.get("cores") != str(desired_vcpus_max):
                return f"Expected CPU topology cores={desired_vcpus_max} after update."

        if not vcpu_changing and orig_vcpu_canon is not None:
            after_vcpu = vroot.find("vcpu")
            if after_vcpu is None or _canonicalize_element(after_vcpu) != orig_vcpu_canon:
                return "Untouched <vcpu> element unexpectedly changed during RAM update."
        if not mem_changing:
            if orig_mem_canon is not None:
                after_mem = vroot.find("memory")
                if after_mem is None or _canonicalize_element(after_mem) != orig_mem_canon:
                    return "Untouched <memory> element unexpectedly changed during vCPU update."
            if orig_cur_mem_canon is not None:
                after_cur_mem = vroot.find("currentMemory")
                if after_cur_mem is None or _canonicalize_element(after_cur_mem) != orig_cur_mem_canon:
                    return "Untouched <currentMemory> element unexpectedly changed during vCPU update."

        after_cputune_el = vroot.find("cputune")
        after_cputune_canon = _canonicalize_element(after_cputune_el) if after_cputune_el is not None else None
        if after_cputune_canon != orig_cputune_canon:
            return "Existing <cputune> configuration was altered or stripped by libvirt."

        return None

    result = mutate_inactive_domain_xml(
        conn,
        dom,
        libvirt,
        expected_fingerprint=expected_fp,
        precheck_fn=precheck,
        predefine_recheck_fn=predefine_recheck,
        mutator_fn=mutate,
        verify_fn=verify,
    )

    try:
        eff_next_boot = _domain_state_name(dom) != "shutoff"
    except Exception:
        eff_next_boot = dom_state != "shutoff"

    return {
        "uuid": normalized,
        "name": dom_name,
        "changed": True,
        "vcpuStatus": "applied" if vcpu_changing else ("unchanged" if target_vcpus is not None else "skipped"),
        "memoryStatus": "applied" if mem_changing else ("unchanged" if target_mem_kib is not None else "skipped"),
        "appliedScope": "persistent",
        "effectiveOnNextBoot": eff_next_boot,
        "vcpus": desired_vcpus_cur,
        "vcpusMax": desired_vcpus_max,
        "memoryMiB": desired_mem_cur_kib // 1024,
        "memoryMaxMiB": desired_mem_max_kib // 1024,
        "previousFingerprint": result["previousFingerprint"],
        "configFingerprint": result["newFingerprint"],
    }


def _preflight_live_hardware(
    uri: str,
    dom: Any,
    *,
    normalized: str,
    target_vcpus: int | None,
    target_mem_kib: int | None,
    expected_live_fp: str,
    host_limits: dict[str, int | None],
) -> dict[str, Any]:
    """Validate running state, live fingerprint, ceilings, ballooning, topology, and host limits."""
    state = _domain_state_name(dom)
    if state != "running":
        raise BackendError(
            "INVALID_STATE",
            f"Live hardware changes require a running VM (current state: {state}).",
            details={"uuid": normalized, "state": state},
        )
    try:
        runtime_id = int(dom.ID())
    except Exception as exc:
        raise BackendError(
            "INVALID_STATE",
            f"Unable to read running VM runtime ID: {exc}",
            details={"uuid": normalized},
        ) from exc
    if runtime_id < 0:
        raise BackendError(
            "INVALID_STATE",
            "Live hardware changes require an active running VM with a valid runtime ID.",
            details={"uuid": normalized, "state": state},
        )

    live_xml = dom.XMLDesc(0)
    live_fp = compute_config_fingerprint(normalized, live_xml)
    if live_fp != expected_live_fp:
        raise BackendError(
            "CONFIG_CHANGED",
            "Running VM hardware configuration changed externally since it was loaded. Refresh and retry.",
            details={"uuid": normalized, "scope": "live"},
        )

    live_root, _ns = parse_domain_xml(live_xml)
    live_hw = extract_hardware_config(live_root)
    topo = _inspect_topology_constraints(live_root, live_hw["vcpusMax"])

    if topo["hasNuma"]:
        raise BackendError(
            "UNSUPPORTED_TOPOLOGY",
            "VM defines explicit NUMA cell topology; edit hardware in virt-manager.",
            details={"uuid": normalized, "scope": "live"},
        )

    vcpu_changing = target_vcpus is not None and target_vcpus != live_hw["vcpusCurrent"]
    mem_changing = target_mem_kib is not None and target_mem_kib != live_hw["memoryCurrentKiB"]

    if target_vcpus is not None:
        if vcpu_changing and topo["hasVcpusList"]:
            raise BackendError(
                "UNSUPPORTED_TOPOLOGY",
                "VM defines explicit per-vCPU layout; edit vCPUs in virt-manager.",
                details={"uuid": normalized, "scope": "live"},
            )
        if target_vcpus > live_hw["vcpusMax"]:
            raise BackendError(
                "LIVE_CEILING_EXCEEDED",
                (
                    f"Requested live vCPUs ({target_vcpus}) exceeds the running VM's maximum "
                    f"vCPU ceiling ({live_hw['vcpusMax']}). Use 'Persistent' scope to raise the "
                    "maximum for next boot."
                ),
                details={
                    "uuid": normalized,
                    "field": "vcpus",
                    "requested": target_vcpus,
                    "liveMax": live_hw["vcpusMax"],
                },
            )
        if vcpu_changing and target_vcpus < live_hw["vcpusCurrent"]:
            if topo["cputuneError"]:
                raise BackendError(
                    "UNSUPPORTED_TOPOLOGY",
                    topo["cputuneError"],
                    details={"uuid": normalized, "scope": "live"},
                )
            max_pin_idx = topo["cputuneMaxVcpuIndex"]
            if max_pin_idx is not None and max_pin_idx >= target_vcpus:
                raise BackendError(
                    "UNSUPPORTED_TOPOLOGY",
                    (
                        f"Reducing live vCPUs to {target_vcpus} conflicts with <cputune> assignment "
                        f"for vCPU {max_pin_idx}; edit CPU tuning in virt-manager."
                    ),
                    details={"uuid": normalized, "maxPinnedVcpuIndex": max_pin_idx},
                )

    if target_mem_kib is not None:
        has_balloon, _model, balloon_reason = _inspect_memballoon(live_root, uri)
        if mem_changing and not has_balloon:
            raise BackendError(
                "BALLOON_UNSUPPORTED",
                balloon_reason or "Live RAM resizing requires a virtio memballoon device.",
                details={"uuid": normalized, "field": "memoryMiB"},
            )
        if target_mem_kib > live_hw["memoryMaxKiB"]:
            raise BackendError(
                "LIVE_CEILING_EXCEEDED",
                (
                    f"Requested live RAM ({target_mem_kib // 1024} MiB) exceeds the running VM's "
                    f"maximum memory ceiling ({live_hw['memoryMaxMiB']} MiB). Use 'Persistent' scope "
                    "to raise the maximum for next boot."
                ),
                details={
                    "uuid": normalized,
                    "field": "memoryMiB",
                    "requestedMiB": target_mem_kib // 1024,
                    "liveMaxMiB": live_hw["memoryMaxMiB"],
                },
            )

    _enforce_host_bounds(
        host_cpus=host_limits["hostMaxVcpus"],
        host_mem=host_limits["hostTotalMemoryMiB"],
        vcpu_changing=vcpu_changing,
        cur_vcpus_cur=live_hw["vcpusCurrent"],
        cur_vcpus_max=live_hw["vcpusMax"],
        desired_vcpus_cur=target_vcpus if target_vcpus is not None else live_hw["vcpusCurrent"],
        desired_vcpus_max=live_hw["vcpusMax"],
        mem_changing=mem_changing,
        cur_mem_cur_mib=live_hw["memoryCurrentMiB"],
        cur_mem_max_mib=live_hw["memoryMaxMiB"],
        desired_mem_cur_mib=(target_mem_kib // 1024) if target_mem_kib is not None else live_hw["memoryCurrentMiB"],
        desired_mem_max_mib=live_hw["memoryMaxMiB"],
    )

    return {
        "liveHw": live_hw,
        "liveXml": live_xml,
        "liveFingerprint": live_fp,
        "runtimeId": runtime_id,
        "vcpuChanging": vcpu_changing,
        "memChanging": mem_changing,
    }


def _canonical_without_vcpu(xml_text: str) -> tuple[Any, ...] | None:
    """Return canonical domain XML structure excluding top-level ``<vcpu>`` for post-vCPU drift checks."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    filtered_children = tuple(
        _canonicalize_element(child, 1)
        for child in list(root)
        if child.tag != "vcpu"
    )
    return (root.tag, tuple(sorted(root.attrib.items())), filtered_children)


def _fresh_runtime_identity(conn: Any, domain_uuid: str | None, fallback_dom: Any) -> tuple[str, int | None]:
    """Read live state and runtime ID via a fresh UUID lookup so restarts are never masked by a stale handle."""
    target_dom = fallback_dom
    if conn is not None and domain_uuid:
        target_dom = conn.lookupByUUIDString(domain_uuid)
    cur_state = _domain_state_name(target_dom)
    if cur_state != "running":
        return cur_state, None
    rid = int(target_dom.ID())
    return cur_state, (rid if rid >= 0 else None)


def _verify_live_convergence(
    dom: Any,
    *,
    field: str,
    expected_value: int,
    attempts: int = LIVE_VERIFY_ATTEMPTS,
    poll_seconds: float = LIVE_VERIFY_POLL_SECONDS,
    conn: Any = None,
    domain_uuid: str | None = None,
    expected_runtime_id: int | None = None,
) -> tuple[str, int | None, str | None]:
    """Poll live XML within a bounded window while verifying the same running VM instance persists.

    Returns ``(status, observed_value, error_detail)`` where status is:
    - ``"applied"``: same running instance persisted before & after XML read and matched ``expected_value``.
    - ``"pending"``: reads succeeded for the same running instance, but allocation has not converged yet.
    - ``"state_lost"``: domain stopped or restarted (runtime ID changed); inactive/restarted XML is never accepted.
    - ``"unverified"``: every verification read failed (mutation was accepted by libvirt).
    """
    last_observed: int | None = None
    last_read_error: str | None = None
    any_read_succeeded = False

    max_tries = max(1, int(attempts))
    for idx in range(max_tries):
        try:
            cur_state = _domain_state_name(dom)
            if cur_state != "running":
                return (
                    "state_lost",
                    None,
                    f"VM left running state during live verification (state: {cur_state}).",
                )
            if expected_runtime_id is not None:
                f_state, f_id = _fresh_runtime_identity(conn, domain_uuid, dom)
                if f_state != "running" or f_id != expected_runtime_id:
                    return (
                        "state_lost",
                        None,
                        (
                            f"VM stopped or restarted during live verification "
                            f"(state: {f_state}, runtime ID: {f_id}, expected: {expected_runtime_id})."
                        ),
                    )

            xml_text = dom.XMLDesc(0)

            # Re-verify running state + runtime ID AFTER XMLDesc(0) so a shutdown or restart between
            # the first state check and XMLDesc(0) can never validate inactive or restarted XML as live!
            post_state = _domain_state_name(dom)
            if post_state != "running":
                return (
                    "state_lost",
                    None,
                    f"VM left running state while reading live XML (state: {post_state}).",
                )
            if expected_runtime_id is not None:
                f_state2, f_id2 = _fresh_runtime_identity(conn, domain_uuid, dom)
                if f_state2 != "running" or f_id2 != expected_runtime_id:
                    return (
                        "state_lost",
                        None,
                        (
                            f"VM stopped or restarted while reading live XML "
                            f"(state: {f_state2}, runtime ID: {f_id2}, expected: {expected_runtime_id})."
                        ),
                    )

            hw = extract_hardware_config(ET.fromstring(xml_text))
            observed = int(hw[field])
            any_read_succeeded = True
            last_observed = observed
            if observed == expected_value:
                return "applied", observed, None
        except Exception as exc:
            last_read_error = str(exc)

        if idx + 1 < max_tries and poll_seconds > 0:
            time.sleep(poll_seconds)

    if not any_read_succeeded:
        return "unverified", None, last_read_error or "Unable to read live domain XML."
    return "pending", last_observed, None


def _read_actual_allocations(
    dom: Any,
    libvirt: Any,
    normalized: str,
    *,
    conn: Any = None,
) -> tuple[dict[str, Any], bool]:
    """Re-read actual persistent and live allocations after mutation (never raises)."""
    read_failed = False
    actual_persistent: dict[str, Any] | None = None
    actual_live: dict[str, Any] | None = None
    new_cfg_fp: str | None = None
    new_live_fp: str | None = None
    is_persistent: bool | None = None
    runtime_id: int | None = None
    live_state: str | None = None

    try:
        is_persistent = bool(dom.isPersistent())
    except Exception:
        is_persistent = None
        read_failed = True

    if is_persistent:
        try:
            pxml, sec = read_inactive_domain_xml_with_meta(dom, libvirt, require_secure=False)
            phw = extract_hardware_config(ET.fromstring(pxml))
            actual_persistent = {
                "vcpusCurrent": phw["vcpusCurrent"],
                "vcpusMax": phw["vcpusMax"],
                "memoryCurrentKiB": phw["memoryCurrentKiB"],
                "memoryMaxKiB": phw["memoryMaxKiB"],
                "memoryCurrentMiB": phw["memoryCurrentMiB"],
                "memoryMaxMiB": phw["memoryMaxMiB"],
            }
            if sec:
                new_cfg_fp = compute_config_fingerprint(normalized, pxml)
        except Exception:
            read_failed = True

    try:
        st_before, rid_before = _fresh_runtime_identity(conn, normalized, dom)
        dom_st_before = _domain_state_name(dom)
        live_state = st_before if dom_st_before == "running" else dom_st_before
        if dom_st_before == "running" and st_before == "running" and rid_before is not None:
            lxml = dom.XMLDesc(0)
            st_after, rid_after = _fresh_runtime_identity(conn, normalized, dom)
            dom_st_after = _domain_state_name(dom)
            if dom_st_after == "running" and st_after == "running" and rid_after == rid_before:
                lhw = extract_hardware_config(ET.fromstring(lxml))
                actual_live = {
                    "vcpusCurrent": lhw["vcpusCurrent"],
                    "vcpusMax": lhw["vcpusMax"],
                    "memoryCurrentKiB": lhw["memoryCurrentKiB"],
                    "memoryMaxKiB": lhw["memoryMaxKiB"],
                    "memoryCurrentMiB": lhw["memoryCurrentMiB"],
                    "memoryMaxMiB": lhw["memoryMaxMiB"],
                }
                new_live_fp = compute_config_fingerprint(normalized, lxml)
                runtime_id = rid_after
            else:
                live_state = st_after if dom_st_after == "running" else dom_st_after
                runtime_id = rid_after
    except Exception:
        read_failed = True

    return (
        {
            "persistent": actual_persistent,
            "live": actual_live,
            "isPersistent": is_persistent,
            "runtimeId": runtime_id,
            "liveState": live_state,
            "configFingerprint": new_cfg_fp,
            "liveFingerprint": new_live_fp,
        },
        read_failed,
    )


def set_hardware_persistent(
    uri: str,
    domain_uuid: str,
    *,
    vcpus: Any = None,
    memory_mib: Any = None,
    expected_fingerprint: Any,
) -> dict[str, Any]:
    """Update persistent (inactive) vCPU and/or RAM configuration safely."""
    return set_hardware(
        uri,
        domain_uuid,
        scope="persistent",
        vcpus=vcpus,
        memory_mib=memory_mib,
        expected_config_fingerprint=expected_fingerprint,
    )


def set_hardware(
    uri: str,
    domain_uuid: str,
    *,
    scope: Any = "persistent",
    vcpus: Any = None,
    memory_mib: Any = None,
    expected_config_fingerprint: Any = None,
    expected_live_fingerprint: Any = None,
) -> dict[str, Any]:
    """Apply persistent, live, or combined hardware changes with independent verification and partial-success reporting."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)

    if not isinstance(scope, str) or scope not in VALID_SCOPES:
        raise BackendError(
            "INVALID_PARAM",
            f"Hardware scope must be one of: {', '.join(sorted(VALID_SCOPES))}.",
            details={"scope": scope},
        )

    if vcpus is None and memory_mib is None:
        raise BackendError(
            "INVALID_PARAM",
            "At least one of 'vcpus' or 'memoryMiB' must be provided.",
        )

    target_vcpus: int | None = (
        _validate_positive_int(vcpus, name="vcpus", minimum=MIN_VCPUS, maximum=MAX_VCPUS_ABS)
        if vcpus is not None
        else None
    )
    target_mem_mib: int | None = (
        _validate_positive_int(
            memory_mib,
            name="memoryMiB",
            minimum=MIN_MEMORY_MIB,
            maximum=MAX_MEMORY_MIB_ABS,
        )
        if memory_mib is not None
        else None
    )
    target_mem_kib: int | None = (target_mem_mib * 1024) if target_mem_mib is not None else None

    want_persistent = scope in ("persistent", "live_and_persistent")
    want_live = scope in ("live", "live_and_persistent")

    cfg_fp = validate_config_fingerprint(expected_config_fingerprint) if want_persistent else None
    live_fp = validate_config_fingerprint(expected_live_fingerprint) if want_live else None

    conn, _conn_state, _err = open_connection(uri, require_write=True)
    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        dom_name = dom.name()
        host_limits = get_host_hardware_limits(conn)

        # Pre-flight live constraints BEFORE touching persistent XML in combined scope so
        # known impossible live requests (e.g., exceeding live max or missing balloon) fail
        # cleanly before modifying anything.
        live_preflight: dict[str, Any] | None = None
        if want_live:
            assert live_fp is not None
            live_preflight = _preflight_live_hardware(
                uri,
                dom,
                normalized=normalized,
                target_vcpus=target_vcpus,
                target_mem_kib=target_mem_kib,
                expected_live_fp=live_fp,
                host_limits=host_limits,
            )

        persistent_res = {"vcpus": "skipped", "memory": "skipped"}
        live_res = {"vcpus": "skipped", "memory": "skipped"}
        errors: list[dict[str, Any]] = []
        persistent_out: dict[str, Any] | None = None

        if want_persistent:
            assert cfg_fp is not None
            persistent_out = _apply_persistent_on_domain(
                conn,
                dom,
                libvirt,
                normalized=normalized,
                target_vcpus=target_vcpus,
                target_mem_kib=target_mem_kib,
                expected_fp=cfg_fp,
                host_limits=host_limits,
            )
            persistent_res["vcpus"] = persistent_out["vcpuStatus"]
            persistent_res["memory"] = persistent_out["memoryStatus"]

        initial_runtime_id: int | None = live_preflight["runtimeId"] if live_preflight is not None else None

        if want_live:
            assert live_fp is not None
            assert live_preflight is not None
            live_flag = int(getattr(libvirt, "VIR_DOMAIN_AFFECT_LIVE", 1))
            baseline_live_xml: str = live_preflight["liveXml"]
            baseline_live_hw: dict[str, Any] = live_preflight["liveHw"]
            baseline_non_vcpu = _canonical_without_vcpu(baseline_live_xml)
            vcpu_mutated_live = False

            def _fail_live_resource(resource: str, code: str, message: str) -> None:
                if resource in live_res:
                    live_res[resource] = "failed"
                errors.append(
                    {
                        "scope": "live",
                        "resource": resource,
                        "code": code,
                        "message": message,
                    }
                )

            # 1. Live vCPU (revalidates running state, runtime ID + exact live fingerprint before mutating;
            #    separates mutation rejection from verification read/convergence).
            if target_vcpus is not None:
                try:
                    cur_state = _domain_state_name(dom)
                    f_state, f_id = _fresh_runtime_identity(conn, normalized, dom)
                except Exception as exc:
                    cur_state = "error"
                    f_state, f_id = "error", None
                    _fail_live_resource("vcpus", "LIBVIRT_ERROR", f"Unable to check VM state before live vCPU update: {exc}")

                if live_res["vcpus"] != "failed":
                    if cur_state != "running" or f_state != "running":
                        _fail_live_resource(
                            "vcpus",
                            "INVALID_STATE",
                            f"VM is no longer running before live vCPU update (current state: {cur_state}).",
                        )
                    elif initial_runtime_id is not None and f_id != initial_runtime_id:
                        _fail_live_resource(
                            "vcpus",
                            "LIVE_STATE_LOST",
                            f"VM restarted before live vCPU update (runtime ID changed from {initial_runtime_id} to {f_id}).",
                        )
                    else:
                        fresh_xml: str | None = None
                        try:
                            fresh_xml = dom.XMLDesc(0)
                            if compute_config_fingerprint(normalized, fresh_xml) != live_fp:
                                _fail_live_resource(
                                    "vcpus",
                                    "CONFIG_CHANGED",
                                    "Running VM configuration changed externally before live vCPU update.",
                                )
                            else:
                                cur_live_hw = extract_hardware_config(ET.fromstring(fresh_xml))
                                if cur_live_hw["vcpusCurrent"] == target_vcpus:
                                    live_res["vcpus"] = "unchanged"
                        except Exception as exc:
                            _fail_live_resource(
                                "vcpus",
                                "LIBVIRT_ERROR",
                                f"Unable to read live VM configuration before live vCPU update: {exc}",
                            )

                if live_res["vcpus"] == "skipped":
                    # Only the libvirt mutation call itself counts as LIVE_VCPU_FAILED.
                    vcpu_accepted = False
                    try:
                        dom.setVcpusFlags(target_vcpus, live_flag)
                        vcpu_accepted = True
                        vcpu_mutated_live = True
                    except Exception as exc:
                        _fail_live_resource(
                            "vcpus",
                            "LIVE_VCPU_FAILED",
                            f"Failed to set live vCPUs to {target_vcpus}: {exc}",
                        )

                    if vcpu_accepted:
                        v_status, v_obs, v_err = _verify_live_convergence(
                            dom,
                            field="vcpusCurrent",
                            expected_value=target_vcpus,
                            conn=conn,
                            domain_uuid=normalized,
                            expected_runtime_id=initial_runtime_id,
                        )
                        if v_status == "state_lost":
                            live_res["vcpus"] = "unverified"
                            errors.append(
                                {
                                    "scope": "live",
                                    "resource": "vcpus",
                                    "code": "LIVE_STATE_LOST",
                                    "message": v_err or "VM left running state during live vCPU verification.",
                                }
                            )
                        else:
                            live_res["vcpus"] = v_status
                            if v_status == "unverified":
                                errors.append(
                                    {
                                        "scope": "live",
                                        "resource": "vcpus",
                                        "code": "LIVE_VERIFICATION_UNAVAILABLE",
                                        "message": (
                                            f"Live vCPU update ({target_vcpus}) was accepted by libvirt, "
                                            f"but verification read failed ({v_err}). Reconcile VM state."
                                        ),
                                    }
                                )
                            elif v_status == "pending":
                                errors.append(
                                    {
                                        "scope": "live",
                                        "resource": "vcpus",
                                        "code": "LIVE_CONVERGENCE_PENDING",
                                        "message": (
                                            f"Live vCPU update ({target_vcpus}) was accepted by libvirt, "
                                            f"still observing {v_obs} vCPU. Reconciling VM state."
                                        ),
                                    }
                                )

            # 2. Live memory (revalidates running state, runtime ID + non-vCPU live baseline so concurrent
            #    RAM changes during the vCPU step are NEVER overwritten!).
            if target_mem_kib is not None:
                try:
                    cur_state = _domain_state_name(dom)
                    f_state, f_id = _fresh_runtime_identity(conn, normalized, dom)
                except Exception as exc:
                    cur_state = "error"
                    f_state, f_id = "error", None
                    _fail_live_resource("memory", "LIBVIRT_ERROR", f"Unable to check VM state before live RAM update: {exc}")

                if live_res["memory"] != "failed":
                    if cur_state != "running" or f_state != "running":
                        _fail_live_resource(
                            "memory",
                            "INVALID_STATE",
                            f"VM is no longer running before live RAM update (current state: {cur_state}).",
                        )
                    elif initial_runtime_id is not None and f_id != initial_runtime_id:
                        _fail_live_resource(
                            "memory",
                            "LIVE_STATE_LOST",
                            f"VM restarted before live RAM update (runtime ID changed from {initial_runtime_id} to {f_id}).",
                        )
                    else:
                        try:
                            fresh_xml = dom.XMLDesc(0)
                            cur_live_hw = extract_hardware_config(ET.fromstring(fresh_xml))
                            drifted = False
                            if not vcpu_mutated_live:
                                drifted = compute_config_fingerprint(normalized, fresh_xml) != live_fp
                            else:
                                # Account only for our own vCPU change: RAM & all non-<vcpu> config
                                # MUST still match the preflight live baseline!
                                if (
                                    cur_live_hw["memoryCurrentKiB"] != baseline_live_hw["memoryCurrentKiB"]
                                    or cur_live_hw["memoryMaxKiB"] != baseline_live_hw["memoryMaxKiB"]
                                    or _canonical_without_vcpu(fresh_xml) != baseline_non_vcpu
                                ):
                                    drifted = True

                            if drifted:
                                _fail_live_resource(
                                    "memory",
                                    "CONFIG_CHANGED",
                                    (
                                        "Running VM memory or configuration changed externally during "
                                        "the operation; preserved external live RAM allocation."
                                    ),
                                )
                            elif cur_live_hw["memoryCurrentKiB"] == target_mem_kib:
                                live_res["memory"] = "unchanged"
                        except Exception as exc:
                            _fail_live_resource(
                                "memory",
                                "LIBVIRT_ERROR",
                                f"Unable to read live VM configuration before live RAM update: {exc}",
                            )

                if live_res["memory"] == "skipped":
                    mem_accepted = False
                    try:
                        dom.setMemoryFlags(target_mem_kib, live_flag)
                        mem_accepted = True
                    except Exception as exc:
                        _fail_live_resource(
                            "memory",
                            "LIVE_MEMORY_FAILED",
                            f"Failed to set live RAM to {target_mem_kib // 1024} MiB: {exc}",
                        )

                    if mem_accepted:
                        m_status, m_obs, m_err = _verify_live_convergence(
                            dom,
                            field="memoryCurrentKiB",
                            expected_value=target_mem_kib,
                            conn=conn,
                            domain_uuid=normalized,
                            expected_runtime_id=initial_runtime_id,
                        )
                        if m_status == "state_lost":
                            live_res["memory"] = "unverified"
                            errors.append(
                                {
                                    "scope": "live",
                                    "resource": "memory",
                                    "code": "LIVE_STATE_LOST",
                                    "message": m_err or "VM left running state during live RAM verification.",
                                }
                            )
                        else:
                            live_res["memory"] = m_status
                            if m_status == "unverified":
                                errors.append(
                                    {
                                        "scope": "live",
                                        "resource": "memory",
                                        "code": "LIVE_VERIFICATION_UNAVAILABLE",
                                        "message": (
                                            f"Live RAM update ({target_mem_kib // 1024} MiB) was accepted by libvirt, "
                                            f"but verification read failed ({m_err}). Reconcile VM state."
                                        ),
                                    }
                                )
                            elif m_status == "pending":
                                obs_mib = (m_obs // 1024) if m_obs is not None else None
                                errors.append(
                                    {
                                        "scope": "live",
                                        "resource": "memory",
                                        "code": "LIVE_CONVERGENCE_PENDING",
                                        "message": (
                                            f"Live RAM update ({target_mem_kib // 1024} MiB) was accepted by libvirt, "
                                            f"still observing {obs_mib} MiB. Reconciling VM state."
                                        ),
                                    }
                                )

        # Re-read actual allocations safely and reconcile EVERY requested resource
        # (including previously "applied" resources) using exact KiB for RAM and fresh runtime ID
        # verification so outcome NEVER contradicts final observed state or masks restarts/undefine.
        actual_info, read_failed = _read_actual_allocations(dom, libvirt, normalized, conn=conn)
        actual_live = actual_info["live"]
        actual_persistent = actual_info["persistent"]

        def _has_error(scope_name: str, resource_name: str) -> bool:
            return any(
                e.get("scope") == scope_name and e.get("resource") == resource_name
                for e in errors
            )

        def _has_error_code(scope_name: str, resource_name: str, code_name: str) -> bool:
            return any(
                e.get("scope") == scope_name
                and e.get("resource") == resource_name
                and e.get("code") == code_name
                for e in errors
            )

        runtime_id_changed = (
            initial_runtime_id is not None
            and actual_info["runtimeId"] != initial_runtime_id
        )

        if want_live:
            if actual_live is None or runtime_id_changed:
                # VM stopped, restarted (runtime ID changed), or live XML unreadable:
                # any previously applied live change can no longer be reported as applied!
                for res_key, target_val in (("vcpus", target_vcpus), ("memory", target_mem_kib)):
                    if target_val is not None and live_res[res_key] in ("applied", "unchanged", "pending", "unverified"):
                        live_res[res_key] = "unverified"
                        if not _has_error("live", res_key):
                            errors.append(
                                {
                                    "scope": "live",
                                    "resource": res_key,
                                    "code": "LIVE_STATE_LOST",
                                    "message": (
                                        (
                                            f"Live {res_key} could not be confirmed on original VM instance "
                                            f"(runtime ID changed from {initial_runtime_id} to {actual_info['runtimeId']})."
                                        )
                                        if runtime_id_changed
                                        else (
                                            f"Live {res_key} state could not be confirmed on final read "
                                            "(VM stopped or live XML unavailable)."
                                        )
                                    ),
                                }
                            )
            else:
                if target_vcpus is not None:
                    obs_v = actual_live["vcpusCurrent"]
                    if (
                        live_res["vcpus"] in ("pending", "unverified")
                        and obs_v == target_vcpus
                        and not _has_error_code("live", "vcpus", "LIVE_STATE_LOST")
                    ):
                        live_res["vcpus"] = "applied"
                        errors = [
                            e
                            for e in errors
                            if not (
                                e.get("scope") == "live"
                                and e.get("resource") == "vcpus"
                                and e.get("code") in ("LIVE_CONVERGENCE_PENDING", "LIVE_VERIFICATION_UNAVAILABLE")
                            )
                        ]
                    elif live_res["vcpus"] in ("applied", "unchanged") and obs_v != target_vcpus:
                        live_res["vcpus"] = "drifted"
                        errors.append(
                            {
                                "scope": "live",
                                "resource": "vcpus",
                                "code": "CONFIG_CHANGED",
                                "message": (
                                    f"Live vCPUs drifted after update "
                                    f"(requested {target_vcpus}, final observed {obs_v})."
                                ),
                            }
                        )

                if target_mem_kib is not None:
                    obs_kib = actual_live["memoryCurrentKiB"]
                    if (
                        live_res["memory"] in ("pending", "unverified")
                        and obs_kib == target_mem_kib
                        and not _has_error_code("live", "memory", "LIVE_STATE_LOST")
                    ):
                        live_res["memory"] = "applied"
                        errors = [
                            e
                            for e in errors
                            if not (
                                e.get("scope") == "live"
                                and e.get("resource") == "memory"
                                and e.get("code") in ("LIVE_CONVERGENCE_PENDING", "LIVE_VERIFICATION_UNAVAILABLE")
                            )
                        ]
                    elif live_res["memory"] in ("applied", "unchanged") and obs_kib != target_mem_kib:
                        live_res["memory"] = "drifted"
                        errors.append(
                            {
                                "scope": "live",
                                "resource": "memory",
                                "code": "CONFIG_CHANGED",
                                "message": (
                                    f"Live RAM drifted after update "
                                    f"(requested {target_mem_kib} KiB, final observed {obs_kib} KiB)."
                                ),
                            }
                        )

        persistent_lost = False
        if want_persistent:
            if actual_persistent is None:
                # Domain was concurrently undefined (became transient) or inactive XML could not be re-read!
                persistent_lost = actual_info["isPersistent"] is False
                err_code_p = "PERSISTENT_STATE_LOST" if persistent_lost else "PERSISTENT_VERIFICATION_UNAVAILABLE"
                err_msg_p = (
                    "VM lost its persistent definition during the hardware update."
                    if persistent_lost
                    else "Unable to re-read persistent hardware configuration after update."
                )
                for res_key, target_val in (("vcpus", target_vcpus), ("memory", target_mem_kib)):
                    if target_val is not None and persistent_res[res_key] in ("applied", "unchanged"):
                        persistent_res[res_key] = "unverified"
                        if not _has_error("persistent", res_key):
                            errors.append(
                                {
                                    "scope": "persistent",
                                    "resource": res_key,
                                    "code": err_code_p,
                                    "message": err_msg_p,
                                }
                            )
            else:
                if target_vcpus is not None and persistent_res["vcpus"] in ("applied", "unchanged"):
                    if actual_persistent["vcpusCurrent"] != target_vcpus:
                        persistent_res["vcpus"] = "drifted"
                        errors.append(
                            {
                                "scope": "persistent",
                                "resource": "vcpus",
                                "code": "CONFIG_CHANGED",
                                "message": (
                                    f"Persistent vCPUs drifted after update "
                                    f"(requested {target_vcpus}, final observed {actual_persistent['vcpusCurrent']})."
                                ),
                            }
                        )
                if target_mem_kib is not None and persistent_res["memory"] in ("applied", "unchanged"):
                    if actual_persistent["memoryCurrentKiB"] != target_mem_kib:
                        persistent_res["memory"] = "drifted"
                        errors.append(
                            {
                                "scope": "persistent",
                                "resource": "memory",
                                "code": "CONFIG_CHANGED",
                                "message": (
                                    f"Persistent RAM drifted after update "
                                    f"(requested {target_mem_kib} KiB, final observed {actual_persistent['memoryCurrentKiB']} KiB)."
                                ),
                            }
                        )

        statuses = [
            persistent_res["vcpus"],
            persistent_res["memory"],
            live_res["vcpus"],
            live_res["memory"],
        ]
        applied_count = sum(1 for s in statuses if s == "applied")
        failed_count = sum(1 for s in statuses if s == "failed")
        unresolved_count = sum(1 for s in statuses if s in ("pending", "unverified", "drifted"))

        # If nothing was applied or accepted and at least one operation failed, raise a structured error.
        if failed_count > 0 and applied_count == 0 and unresolved_count == 0:
            first_err = errors[0] if errors else {"code": "LIBVIRT_ERROR", "message": "Hardware update failed."}
            raise BackendError(
                first_err["code"],
                first_err["message"],
                details={
                    "uuid": normalized,
                    "scope": scope,
                    "persistent": persistent_res,
                    "live": live_res,
                    "errors": errors,
                    "actual": {
                        "persistent": actual_info["persistent"],
                        "live": actual_info["live"],
                    },
                    "reconciliationRequired": True,
                },
            )

        if failed_count > 0 or (unresolved_count > 0 and applied_count > 0):
            outcome = "partial"
            reconciliation_required = True
        elif unresolved_count > 0:
            outcome = "unverified"
            reconciliation_required = True
        elif applied_count > 0:
            outcome = "applied"
            reconciliation_required = read_failed
        else:
            outcome = "unchanged"
            reconciliation_required = read_failed

        effective_vcpus = (
            (actual_info["live"]["vcpusCurrent"] if scope == "live" and actual_info["live"] else None)
            or (persistent_out["vcpus"] if persistent_out is not None else None)
            or (actual_info["persistent"]["vcpusCurrent"] if actual_info["persistent"] else None)
            or target_vcpus
        )
        effective_mem_mib = (
            (actual_info["live"]["memoryCurrentMiB"] if scope == "live" and actual_info["live"] else None)
            or (persistent_out["memoryMiB"] if persistent_out is not None else None)
            or (actual_info["persistent"]["memoryCurrentMiB"] if actual_info["persistent"] else None)
            or target_mem_mib
        )

        try:
            eff_next_boot = scope == "persistent" and _domain_state_name(dom) != "shutoff"
        except Exception:
            eff_next_boot = scope == "persistent"

        return {
            "uuid": normalized,
            "name": dom_name,
            "outcome": outcome,
            "changed": (applied_count > 0 or unresolved_count > 0),
            "appliedScope": scope,
            "effectiveOnNextBoot": eff_next_boot,
            "requestedResources": {
                "vcpus": target_vcpus,
                "memoryMiB": target_mem_mib,
            },
            "persistent": persistent_res,
            "live": live_res,
            "errors": errors,
            "reconciliationRequired": reconciliation_required,
            "actual": {
                "persistent": actual_info["persistent"],
                "live": actual_info["live"],
            },
            "vcpus": effective_vcpus,
            "vcpusMax": (
                persistent_out["vcpusMax"]
                if persistent_out is not None
                else (actual_info["live"]["vcpusMax"] if actual_info["live"] else effective_vcpus)
            ),
            "memoryMiB": effective_mem_mib,
            "memoryMaxMiB": (
                persistent_out["memoryMaxMiB"]
                if persistent_out is not None
                else (actual_info["live"]["memoryMaxMiB"] if actual_info["live"] else effective_mem_mib)
            ),
            "configFingerprint": (
                None
                if (want_persistent and (persistent_lost or actual_persistent is None))
                else (
                    actual_info["configFingerprint"]
                    or (persistent_out["configFingerprint"] if persistent_out is not None else None)
                )
            ),
            "liveFingerprint": None if runtime_id_changed else actual_info["liveFingerprint"],
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
