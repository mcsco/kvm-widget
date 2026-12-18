"""Phase 2 on-demand VM details, guest IPs, live statistics, and autostart management."""

from __future__ import annotations

import os
import xml.etree.ElementTree as ET
from typing import Any

from backend.domains import (
    ACTIVE_STATES,
    _domain_state_name,
    _import_libvirt,
    _lookup_domain_by_uuid,
    extract_domain_xml_metadata,
    open_connection,
)
from backend.hardware import (
    build_live_hardware_summary,
    build_persistent_hardware_summary,
)
from backend.networking import build_domain_network_summary
from backend.validation import BackendError, validate_uuid


def _format_bytes(num_bytes: int | None) -> str:
    if num_bytes is None or num_bytes < 0:
        return "—"
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} TiB"


def _parse_details_xml(xml_text: str) -> dict[str, Any]:
    """Parse read-only hardware, TPM, disk, and interface metadata from domain XML."""
    meta = extract_domain_xml_metadata(xml_text)
    arch: str | None = None
    machine: str | None = None
    tpm: dict[str, Any] = {"present": False, "model": None, "backendType": None, "version": None}
    disks: list[dict[str, Any]] = []
    interfaces: list[dict[str, Any]] = []

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {
            "meta": meta,
            "arch": arch,
            "machine": machine,
            "tpm": tpm,
            "disks": disks,
            "interfaces": interfaces,
        }

    os_type = root.find("./os/type")
    if os_type is not None:
        arch = os_type.attrib.get("arch") or None
        machine = os_type.attrib.get("machine") or None

    devices = root.find("devices")
    if devices is not None:
        tpm_el = devices.find("tpm")
        if tpm_el is not None:
            backend_el = tpm_el.find("backend")
            tpm = {
                "present": True,
                "model": tpm_el.attrib.get("model") or None,
                "backendType": backend_el.attrib.get("type") if backend_el is not None else None,
                "version": backend_el.attrib.get("version") if backend_el is not None else None,
            }

        for disk in devices.findall("disk"):
            device = disk.attrib.get("device", "disk")
            disk_type = disk.attrib.get("type", "")
            driver_el = disk.find("driver")
            driver_type = driver_el.attrib.get("type") if driver_el is not None else None
            target_el = disk.find("target")
            target_dev = target_el.attrib.get("dev") if target_el is not None else ""
            bus = target_el.attrib.get("bus") if target_el is not None else ""
            source_el = disk.find("source")
            source_desc = ""
            if source_el is not None:
                if "file" in source_el.attrib:
                    source_desc = source_el.attrib["file"]
                elif "dev" in source_el.attrib:
                    source_desc = source_el.attrib["dev"]
                elif "pool" in source_el.attrib and "volume" in source_el.attrib:
                    source_desc = f"{source_el.attrib['pool']}/{source_el.attrib['volume']}"

            is_readonly = disk.find("readonly") is not None
            source_exists = (os.path.exists(source_desc) if (disk_type == "file" and source_desc) else None)
            disks.append(
                {
                    "target": target_dev,
                    "bus": bus,
                    "device": device,
                    "type": disk_type,
                    "driverType": driver_type,
                    "source": source_desc,
                    "sourceExists": source_exists,
                    "relinkable": (device == "disk" and not is_readonly and disk_type == "file"),
                    "readonly": is_readonly,
                    "allocationBytes": None,
                    "capacityBytes": None,
                    "physicalBytes": None,
                }
            )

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
            model_el = iface.find("model")
            target_el = iface.find("target")
            interfaces.append(
                {
                    "type": iface_type,
                    "source": source_name,
                    "mac": mac_el.attrib.get("address") if mac_el is not None else None,
                    "model": model_el.attrib.get("type") if model_el is not None else None,
                    "target": target_el.attrib.get("dev") if target_el is not None else None,
                }
            )

    return {
        "meta": meta,
        "arch": arch,
        "machine": machine,
        "tpm": tpm,
        "disks": disks,
        "interfaces": interfaces,
    }


def _discover_guest_ips(dom: Any, libvirt_mod: Any, state: str) -> tuple[str, list[dict[str, Any]]]:
    """Query guest IPs gracefully via lease, arp, and agent sources.

    Missing guest agent, missing DHCP lease, or unsupported driver yields
    ``("unavailable", [])`` without failing the surrounding domain query.
    """
    if state not in ACTIVE_STATES:
        return "inactive", []

    sources = [
        ("lease", getattr(libvirt_mod, "VIR_DOMAIN_INTERFACE_ADDRESSES_SRC_LEASE", 0)),
        ("arp", getattr(libvirt_mod, "VIR_DOMAIN_INTERFACE_ADDRESSES_SRC_ARP", 2)),
        ("agent", getattr(libvirt_mod, "VIR_DOMAIN_INTERFACE_ADDRESSES_SRC_AGENT", 1)),
    ]

    seen: set[tuple[str, int]] = set()
    results: list[dict[str, Any]] = []

    for label, src_flag in sources:
        try:
            raw_ifaces = dom.interfaceAddresses(src_flag, 0)
        except Exception:
            continue
        if not isinstance(raw_ifaces, dict):
            continue
        for iface_name, info in raw_ifaces.items():
            if not isinstance(info, dict):
                continue
            mac = info.get("hwaddr")
            addrs = info.get("addrs") or []
            for addr in addrs:
                if not isinstance(addr, dict):
                    continue
                ip = str(addr.get("addr") or "").strip()
                if not ip or ip in ("127.0.0.1", "::1") or ip.startswith("fe80:"):
                    continue
                prefix = int(addr.get("prefix") or 0)
                key = (ip, prefix)
                if key in seen:
                    continue
                seen.add(key)
                ip_type_code = addr.get("type")
                ip_type = "ipv6" if ip_type_code == 1 or ":" in ip else "ipv4"
                results.append(
                    {
                        "ip": ip,
                        "prefix": prefix,
                        "type": ip_type,
                        "source": label,
                        "interface": str(iface_name),
                        "mac": str(mac) if mac else None,
                    }
                )

    if results:
        return "available", results
    return "unavailable", []


def get_domain_details(uri: str, domain_uuid: str) -> dict[str, Any]:
    """Return full on-expand inspection metadata for a single domain."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    conn, _conn_state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        state = _domain_state_name(dom)
        info = dom.info()
        max_mem_mib = max(0, int(info[1]) // 1024) if len(info) > 1 else 0
        cur_mem_mib = max(0, int(info[2]) // 1024) if len(info) > 2 else 0
        vcpus = int(info[3]) if len(info) > 3 else 0

        title = ""
        try:
            title = dom.metadata(libvirt.VIR_DOMAIN_METADATA_TITLE, None, 0) or ""
        except Exception:
            title = ""

        autostart = False
        try:
            autostart = bool(dom.autostart())
        except Exception:
            autostart = False

        xml_text = dom.XMLDesc(0)
        parsed = _parse_details_xml(xml_text)

        # Populate per-disk allocation/capacity gracefully via dom.blockInfo()
        for disk in parsed["disks"]:
            target = disk.get("target")
            if not target:
                continue
            try:
                capacity, allocation, physical = dom.blockInfo(target, 0)
                disk["capacityBytes"] = int(capacity)
                disk["allocationBytes"] = int(allocation)
                disk["physicalBytes"] = int(physical)
            except Exception:
                pass

        ip_status, ip_addresses = _discover_guest_ips(dom, libvirt, state)
        persistent_hw = build_persistent_hardware_summary(conn, dom, libvirt)
        live_hw = build_live_hardware_summary(uri, conn, dom, libvirt)
        try:
            network_cfg = build_domain_network_summary(conn, dom, libvirt)
        except Exception:
            network_cfg = None

        return {
            "uuid": normalized,
            "name": dom.name(),
            "title": title,
            "state": state,
            "persistent": bool(dom.isPersistent()),
            "autostart": autostart,
            "vcpus": vcpus,
            "currentMemoryMiB": cur_mem_mib,
            "maxMemoryMiB": max_mem_mib,
            "firmware": parsed["meta"]["firmware"],
            "nvramPath": parsed["meta"]["nvramPath"],
            "osName": parsed["meta"]["osName"],
            "arch": parsed["arch"],
            "machine": parsed["machine"],
            "tpm": parsed["tpm"],
            "disks": parsed["disks"],
            "interfaces": parsed["interfaces"],
            "ipStatus": ip_status,
            "ipAddresses": ip_addresses,
            "persistentHardware": persistent_hw,
            "liveHardware": live_hw,
            "networkConfig": network_cfg,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def get_domain_stats(uri: str, domain_uuid: str) -> dict[str, Any]:
    """Return lightweight CPU, memory, and block/network statistics for an expanded VM."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    conn, _conn_state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        state = _domain_state_name(dom)
        info = dom.info()  # [state, maxMemKiB, memKiB, vcpus, cpuTimeNs]
        max_mem_kib = int(info[1]) if len(info) > 1 else 0
        cur_mem_kib = int(info[2]) if len(info) > 2 else 0
        vcpus = int(info[3]) if len(info) > 3 else 0
        cpu_time_ns = int(info[4]) if len(info) > 4 else 0

        raw_stats: dict[str, Any] = {}
        try:
            stat_flags = 0
            for attr in (
                "VIR_DOMAIN_STATS_CPU_TOTAL",
                "VIR_DOMAIN_STATS_BALLOON",
                "VIR_DOMAIN_STATS_VCPU",
                "VIR_DOMAIN_STATS_BLOCK",
                "VIR_DOMAIN_STATS_INTERFACE",
            ):
                stat_flags |= int(getattr(libvirt, attr, 0))
            entries = conn.domainListGetStats([dom], stat_flags, 0)
            if entries and isinstance(entries[0], tuple) and isinstance(entries[0][1], dict):
                raw_stats = entries[0][1]
        except Exception:
            raw_stats = {}

        cpu_total_ns = int(raw_stats.get("cpu.time", cpu_time_ns))
        cpu_seconds = cpu_total_ns / 1_000_000_000.0
        balloon_cur_kib = int(raw_stats.get("balloon.current", cur_mem_kib))
        balloon_max_kib = int(raw_stats.get("balloon.maximum", max_mem_kib))
        balloon_rss_kib = raw_stats.get("balloon.rss")

        lines: list[str] = [
            f"state={state}  vcpu={vcpus}  cpu.time={cpu_seconds:.2f}s",
            f"mem.current={balloon_cur_kib // 1024} MiB  mem.max={balloon_max_kib // 1024} MiB"
            + (f"  rss={int(balloon_rss_kib) // 1024} MiB" if balloon_rss_kib is not None else ""),
        ]

        # Summarize block I/O if present
        blk_count = int(raw_stats.get("block.count", 0))
        for idx in range(blk_count):
            name = raw_stats.get(f"block.{idx}.name")
            if not name:
                continue
            rd = raw_stats.get(f"block.{idx}.rd.bytes")
            wr = raw_stats.get(f"block.{idx}.wr.bytes")
            alloc = raw_stats.get(f"block.{idx}.allocation")
            cap = raw_stats.get(f"block.{idx}.capacity")
            parts = [f"blk.{name}:"]
            if alloc is not None and cap is not None:
                parts.append(f"{_format_bytes(int(alloc))}/{_format_bytes(int(cap))}")
            if rd is not None or wr is not None:
                parts.append(f"rd={_format_bytes(int(rd or 0))} wr={_format_bytes(int(wr or 0))}")
            lines.append(" ".join(parts))

        # Summarize network I/O if present
        net_count = int(raw_stats.get("net.count", 0))
        for idx in range(net_count):
            name = raw_stats.get(f"net.{idx}.name")
            if not name:
                continue
            rx = raw_stats.get(f"net.{idx}.rx.bytes")
            tx = raw_stats.get(f"net.{idx}.tx.bytes")
            lines.append(f"net.{name}: rx={_format_bytes(int(rx or 0))} tx={_format_bytes(int(tx or 0))}")

        return {
            "uuid": normalized,
            "state": state,
            "vcpus": vcpus,
            "cpuTimeNs": cpu_total_ns,
            "memoryCurrentMiB": balloon_cur_kib // 1024,
            "memoryMaxMiB": balloon_max_kib // 1024,
            "memoryRssMiB": (int(balloon_rss_kib) // 1024) if balloon_rss_kib is not None else None,
            "lines": lines,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def set_domain_autostart(uri: str, domain_uuid: str, enabled: bool) -> dict[str, Any]:
    """Enable or disable autostart on a persistent domain."""
    if not isinstance(enabled, bool):
        raise BackendError("INVALID_PARAM", "Parameter 'enabled' must be a boolean.")
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    conn, _state, _err = open_connection(uri, require_write=True)
    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        name = dom.name()
        if not dom.isPersistent():
            raise BackendError(
                "INVALID_STATE",
                f"Autostart is only supported for persistent domains ('{name}' is transient).",
                details={"uuid": normalized},
            )
        try:
            dom.setAutostart(1 if enabled else 0)
            actual = bool(dom.autostart())
        except libvirt.libvirtError as exc:
            raise BackendError(
                "LIBVIRT_ERROR",
                f"Failed to set autostart for '{name}': {exc}",
                details={"uuid": normalized},
            ) from exc

        return {
            "uuid": normalized,
            "name": name,
            "autostart": actual,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
