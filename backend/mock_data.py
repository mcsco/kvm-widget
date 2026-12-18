"""Deterministic mock VM datasets for UI development and scale testing."""

from __future__ import annotations

import uuid
from typing import Any

MOCK_COUNTS = (0, 1, 5, 20, 50)

_NAMESPACE = uuid.UUID("c4d0f1d2-5a70-4b28-9f11-8e0c9d17b2a4")

_STATES = (
    "running",
    "shutoff",
    "paused",
    "running",
    "shutoff",
    "blocked",
    "shutdown",
    "crashed",
    "pmsuspended",
)

_PROFILES = (
    ("arch-dev", "Arch Linux Dev", 4, 4096, "uefi", True, "Arch Linux"),
    ("debian-lab", "Debian Lab", 2, 2048, "bios", True, "Debian 12"),
    ("fedora-qa", "Fedora QA", 4, 8192, "uefi", True, "Fedora 41"),
    ("alpine-edge", "Alpine Minimal", 1, 512, "bios", True, None),
    ("win11-test", "Windows 11 Evaluation", 4, 8192, "uefi", True, "Windows 11"),
    # Edge-case entries exercising PlainText rendering and non-standard names via UUID
    ("legacy (qa) <b>bold</b>", "Title with <i>markup</i> & symbols", 2, 2048, "bios", False, None),
)


def generate_mock_domains(count: int) -> list[dict[str, Any]]:
    """Generate a deterministic list of ``count`` mock VM domain records."""
    if not isinstance(count, int) or count < 0 or count > 200:
        raise ValueError("count must be an integer between 0 and 200")

    domains: list[dict[str, Any]] = []
    for idx in range(count):
        base_name, title, vcpus, memory_mib, firmware, persistent, os_name = _PROFILES[
            idx % len(_PROFILES)
        ]
        name = base_name if idx < len(_PROFILES) else f"{base_name}-{idx + 1:02d}"
        state = _STATES[idx % len(_STATES)]
        dom_uuid = str(uuid.uuid5(_NAMESPACE, f"mock-domain-{idx}-{name}"))
        domains.append(
            {
                "uuid": dom_uuid,
                "name": name,
                "title": title,
                "state": state,
                "vcpus": vcpus,
                "memoryMiB": memory_mib,
                "persistent": persistent,
                "autostart": (idx % 3 == 0),
                "firmware": firmware,
                "osName": os_name,
                "hasGraphics": (idx % 5 != 3),
                "snapshotCount": idx % 4,
            }
        )
    return domains


def build_mock_snapshot(count: int) -> dict[str, Any]:
    """Build a complete mock health + domains payload for UI development."""
    domains = generate_mock_domains(count)
    running = sum(1 for d in domains if d["state"] == "running")
    return {
        "mock": True,
        "inventoryValid": True,
        "count": count,
        "connection": {
            "uri": "test:///default",
            "state": "rw",
            "canRead": True,
            "canWrite": True,
            "libvirtVersion": "mock",
            "error": None,
        },
        "primaryNetwork": {
            "name": "default",
            "bridge": "virbr0",
            "active": True,
        },
        "summary": {
            "total": len(domains),
            "running": running,
        },
        "domains": domains,
    }


def _resolve_mock_profile(domain_uuid: str, name: str, state: str) -> dict[str, Any]:
    """Match a mock domain UUID or name to its deterministic profile so details match the VM card."""
    for dom in generate_mock_domains(50):
        if dom["uuid"] == domain_uuid:
            return dom
    for base_name, title, vcpus, memory_mib, firmware, persistent, os_name in _PROFILES:
        if name == base_name or name.startswith(f"{base_name}-"):
            return {
                "uuid": domain_uuid,
                "name": name,
                "title": title,
                "state": state,
                "vcpus": vcpus,
                "memoryMiB": memory_mib,
                "persistent": persistent,
                "autostart": True,
                "firmware": firmware,
                "osName": os_name,
            }
    return {
        "uuid": domain_uuid,
        "name": name,
        "title": "Arch Linux Dev",
        "state": state,
        "vcpus": 4,
        "memoryMiB": 4096,
        "persistent": True,
        "autostart": True,
        "firmware": "uefi",
        "osName": "Arch Linux",
    }


def _mock_disk_slug(name: str) -> str:
    safe = "".join(ch if (ch.isalnum() or ch in "._-") else "-" for ch in str(name or "vm")).strip("-")
    return safe or "vm"


def build_mock_domain_details(domain_uuid: str, name: str = "arch-dev", state: str = "running") -> dict[str, Any]:
    """Deterministic mock details, stats, and snapshots matching the selected mock domain profile."""
    profile = _resolve_mock_profile(domain_uuid, name, state)
    eff_name = str(name or profile["name"])
    eff_state = str(state or profile["state"])
    eff_title = profile.get("title")
    eff_vcpus = int(profile.get("vcpus", 4))
    eff_mem = int(profile.get("memoryMiB", 4096))
    eff_fw = str(profile.get("firmware", "uefi"))
    eff_persistent = bool(profile.get("persistent", True))
    eff_autostart = bool(profile.get("autostart", True)) if eff_persistent else False
    eff_os = profile.get("osName")
    slug = _mock_disk_slug(eff_name)
    is_running = eff_state == "running"
    is_shutoff = eff_state == "shutoff"
    is_uefi = eff_fw == "uefi"
    rss_mib = int(eff_mem * 0.58) if is_running else 0
    return {
        "details": {
            "uuid": domain_uuid,
            "name": eff_name,
            "title": eff_title,
            "state": eff_state,
            "persistent": eff_persistent,
            "autostart": eff_autostart,
            "vcpus": eff_vcpus,
            "currentMemoryMiB": eff_mem,
            "maxMemoryMiB": eff_mem,
            "firmware": eff_fw,
            "nvramPath": f"/var/lib/libvirt/qemu/nvram/{slug}_VARS.fd" if is_uefi else None,
            "osName": eff_os,
            "arch": "x86_64",
            "machine": "pc-q35-9.1" if is_uefi else "pc-i440fx-9.1",
            "tpm": (
                {"present": True, "model": "tpm-crb", "backendType": "emulator", "version": "2.0"}
                if is_uefi
                else {"present": False, "model": None, "backendType": None, "version": None}
            ),
            "disks": [
                {
                    "target": "vda",
                    "bus": "virtio",
                    "device": "disk",
                    "type": "file",
                    "driverType": "qcow2",
                    "source": f"/var/lib/libvirt/images/{slug}.qcow2",
                    "sourceExists": True,
                    "relinkable": True,
                    "readonly": False,
                    "allocationBytes": 12_884_901_888,
                    "capacityBytes": 42_949_672_960,
                    "physicalBytes": 12_884_901_888,
                }
            ],
            "interfaces": [
                {
                    "type": "network",
                    "source": "default",
                    "mac": "52:54:00:12:34:56",
                    "model": "virtio",
                    "target": "vnet0",
                }
            ],
            "ipStatus": "available" if is_running else "inactive",
            "ipAddresses": (
                [
                    {
                        "ip": "192.168.122.42",
                        "prefix": 24,
                        "type": "ipv4",
                        "source": "lease",
                        "interface": "vnet0",
                        "mac": "52:54:00:12:34:56",
                    }
                ]
                if is_running
                else []
            ),
            "persistentHardware": {
                "configFingerprint": ("a" * 64) if eff_persistent else None,
                "secureXmlAvailable": eff_persistent,
                "canEditPersistent": eff_persistent,
                "editBlockedReason": None if eff_persistent else "Transient VMs cannot persist hardware edits.",
                "vcpusMax": eff_vcpus,
                "vcpusCurrent": eff_vcpus,
                "memoryMaxMiB": eff_mem,
                "memoryCurrentMiB": eff_mem,
                "hasSplitVcpus": False,
                "hasSplitMemory": False,
                "hostMaxVcpus": 16,
                "hostTotalMemoryMiB": 32768,
                "maxMemoryCeilingMiB": None,
                "hasCustomTopology": False,
                "hasVcpusList": False,
                "topologySummary": None,
                "minVcpusPinned": None,
                "hints": {
                    "cpuMode": "host-passthrough",
                    "diskBuses": ["virtio"],
                    "nicModels": ["virtio"],
                    "hasVirtioDisk": True,
                    "hasVirtioNic": True,
                    "isHostPassthrough": True,
                },
            },
            "liveHardware": {
                "isActive": is_running,
                "liveFingerprint": ("b" * 64) if is_running else None,
                "canEditLive": is_running,
                "liveBlockedReason": None if is_running else "Start the VM to apply live hardware changes.",
                "canEditLiveVcpus": is_running,
                "liveVcpusBlockedReason": None if is_running else "Start the VM to apply live hardware changes.",
                "canEditLiveMemory": is_running,
                "liveMemoryBlockedReason": None if is_running else "Start the VM to apply live hardware changes.",
                "vcpusLiveCurrent": eff_vcpus if is_running else 0,
                "vcpusLiveMax": eff_vcpus if is_running else 0,
                "memoryLiveCurrentKiB": (eff_mem * 1024) if is_running else 0,
                "memoryLiveMaxKiB": (eff_mem * 1024) if is_running else 0,
                "memoryLiveCurrentMiB": eff_mem if is_running else 0,
                "memoryLiveMaxMiB": eff_mem if is_running else 0,
                "hasBalloon": is_running,
                "balloonModel": "virtio" if is_running else None,
                "hasVcpusList": False,
                "minVcpusPinned": None,
                "hostMaxVcpus": 16,
                "hostTotalMemoryMiB": 32768,
            },
            "networkConfig": {
                "options": {
                    "networks": [
                        {
                            "name": "default",
                            "active": True,
                            "autostart": True,
                            "persistent": True,
                            "bridge": "virbr0",
                            "forwardMode": "nat",
                        },
                        {
                            "name": "lab-isolated",
                            "active": False,
                            "autostart": False,
                            "persistent": True,
                            "bridge": "virbr1",
                            "forwardMode": "isolated",
                        },
                    ],
                    "bridges": [
                        {"name": "br0", "operstate": "up", "up": True},
                    ],
                    "libvirtManagedBridges": ["virbr0", "virbr1"],
                },
                "persistent": eff_persistent,
                "state": eff_state,
                "hasManagedSave": False,
                "managedSaveError": None,
                "configFingerprint": ("a" * 64) if eff_persistent else None,
                "liveFingerprint": ("b" * 64) if is_running else None,
                "canEditPersistent": eff_persistent,
                "canEditLive": is_running,
                "interfaces": [
                    {
                        "mac": "52:54:00:12:34:56",
                        "type": "network",
                        "source": "default",
                        "model": "virtio",
                        "target": "vnet0",
                        "editable": True,
                        "unsupportedReason": None,
                        "persistentType": "network" if eff_persistent else None,
                        "persistentSource": "default" if eff_persistent else None,
                        "persistentEditable": eff_persistent,
                        "persistentUnsupportedReason": None if eff_persistent else "Transient VM",
                        "liveType": "network" if is_running else None,
                        "liveSource": "default" if is_running else None,
                        "liveEditable": is_running,
                        "liveUnsupportedReason": None if is_running else "Interface is not present on the running VM.",
                        "pendingNextBoot": False,
                    }
                ],
            },
        },
        "stats": {
            "uuid": domain_uuid,
            "state": eff_state,
            "vcpus": eff_vcpus,
            "cpuTimeNs": 42_500_000_000,
            "memoryCurrentMiB": eff_mem,
            "memoryMaxMiB": eff_mem,
            "memoryRssMiB": rss_mib,
            "lines": [
                f"state={eff_state}  vcpu={eff_vcpus}  cpu.time=42.50s",
                f"mem.current={eff_mem} MiB  mem.max={eff_mem} MiB  rss={rss_mib} MiB",
                "blk.vda: 12.0 GiB/40.0 GiB rd=1.4 GiB wr=620.0 MiB",
                "net.vnet0: rx=148.2 MiB tx=31.5 MiB",
            ],
        },
        "snapshots": {
            "uuid": domain_uuid,
            "name": eff_name,
            "supported": True,
            "canCreate": is_shutoff,
            "createBlockedReason": (
                None
                if is_shutoff
                else "Shut down the VM first. Only offline internal snapshots are supported here."
            ),
            "snapshots": [
                {
                    "name": "post-upgrade",
                    "fingerprint": "a" * 64,
                    "metadataReadable": True,
                    "description": "Before kernel update",
                    "creationTime": 1765980000,
                    "state": "shutoff",
                    "parent": "clean-install",
                    "isCurrent": True,
                    "childrenCount": 0,
                    "isExternal": False,
                    "canRevert": is_shutoff,
                    "revertBlockedReason": (
                        None if is_shutoff else "Shut down the VM before reverting a snapshot."
                    ),
                    "canDelete": is_shutoff,
                    "deleteBlockedReason": (
                        None if is_shutoff else "Shut down the VM before deleting a snapshot."
                    ),
                },
                {
                    "name": "clean-install",
                    "fingerprint": "b" * 64,
                    "metadataReadable": True,
                    "description": "Fresh OS setup",
                    "creationTime": 1765900000,
                    "state": "shutoff",
                    "parent": None,
                    "isCurrent": False,
                    "childrenCount": 1,
                    "isExternal": False,
                    "canRevert": is_shutoff,
                    "revertBlockedReason": (
                        None if is_shutoff else "Shut down the VM before reverting a snapshot."
                    ),
                    "canDelete": False,
                    "deleteBlockedReason": (
                        "Delete dependent child snapshot(s) first (1 child)."
                        if is_shutoff
                        else "Shut down the VM before deleting a snapshot."
                    ),
                },
            ],
        },
    }


def build_mock_host_networks() -> dict[str, Any]:
    """Deterministic mock host networks, DHCP leases, and Linux bridges for UI preview."""
    default_uuid = str(uuid.uuid5(_NAMESPACE, "mock-net-default"))
    lab_uuid = str(uuid.uuid5(_NAMESPACE, "mock-net-lab"))
    default_net = {
        "uuid": default_uuid,
        "name": "default",
        "active": True,
        "autostart": True,
        "persistent": True,
        "bridge": "virbr0",
        "forwardMode": "nat",
        "ipRanges": [
            {
                "family": "ipv4",
                "address": "192.168.122.1",
                "netmask": "255.255.255.0",
                "prefix": None,
                "dhcpRanges": [{"start": "192.168.122.2", "end": "192.168.122.254"}],
            }
        ],
        "leases": [
            {
                "ip": "192.168.122.42",
                "prefix": 24,
                "mac": "52:54:00:12:34:56",
                "hostname": "arch-dev",
                "expiryTime": 1766000000,
                "iface": "virbr0",
                "clientId": None,
            },
            {
                "ip": "192.168.122.88",
                "prefix": 24,
                "mac": "52:54:00:aa:bb:cc",
                "hostname": "alpine-edge",
                "expiryTime": 1766003600,
                "iface": "virbr0",
                "clientId": None,
            },
        ],
        "leasesSupported": True,
        "attachedDomains": [
            {
                "uuid": str(uuid.uuid5(_NAMESPACE, "mock-domain-0-arch-dev")),
                "name": "arch-dev",
                "state": "running",
                "running": True,
                "persistent": True,
                "inActiveXml": True,
                "inInactiveXml": True,
            },
            {
                "uuid": str(uuid.uuid5(_NAMESPACE, "mock-domain-3-alpine-edge")),
                "name": "alpine-edge",
                "state": "running",
                "running": True,
                "persistent": True,
                "inActiveXml": True,
                "inInactiveXml": True,
            },
        ],
        "runningDomainCount": 2,
        "canStart": False,
        "canStop": True,
        "canToggleAutostart": True,
        "stopRequiresConfirmation": True,
    }
    lab_net = {
        "uuid": lab_uuid,
        "name": "isolated-lab",
        "active": False,
        "autostart": False,
        "persistent": True,
        "bridge": "virbr1",
        "forwardMode": "isolated",
        "ipRanges": [
            {
                "family": "ipv4",
                "address": "10.88.0.1",
                "netmask": "255.255.255.0",
                "prefix": None,
                "dhcpRanges": [{"start": "10.88.0.10", "end": "10.88.0.200"}],
            }
        ],
        "leases": [],
        "leasesSupported": True,
        "attachedDomains": [],
        "runningDomainCount": 0,
        "canStart": True,
        "canStop": False,
        "canToggleAutostart": True,
        "stopRequiresConfirmation": False,
    }
    return {
        "connectionState": "rw",
        "networks": [default_net, lab_net],
        "bridges": [
            {
                "name": "br0",
                "operstate": "up",
                "up": True,
                "attachedDomains": [],
                "runningDomainCount": 0,
            }
        ],
        "libvirtManagedBridges": ["virbr0", "virbr1"],
        "primaryNetwork": default_net,
    }


def build_mock_storage_pools() -> dict[str, Any]:
    """Deterministic mock storage pools, QEMU identity, and diagnostics for UI preview."""
    default_uuid = str(uuid.uuid5(_NAMESPACE, "mock-pool-default"))
    nvme_uuid = str(uuid.uuid5(_NAMESPACE, "mock-pool-nvme"))
    default_pool = {
        "uuid": default_uuid,
        "name": "default",
        "type": "dir",
        "targetPath": "/var/lib/libvirt/images",
        "active": True,
        "state": "running",
        "autostart": True,
        "persistent": True,
        "capacityBytes": 512 * 1024**3,
        "allocationBytes": 94 * 1024**3,
        "availableBytes": 418 * 1024**3,
        "volumeCount": 3,
        "isPreferred": True,
        "diagnostics": {
            "path": "/var/lib/libvirt/images",
            "canonicalPath": "/var/lib/libvirt/images",
            "exists": True,
            "isDirectory": True,
            "writableByCurrentUser": False,
            "accessibleByQemu": True,
            "traversalBlockedAt": [],
            "isHomePath": False,
            "qemuUser": "libvirt-qemu",
            "qemuGroup": "kvm",
            "severity": "ok",
            "issues": [],
            "recommendations": [],
        },
        "canStart": False,
        "canStop": True,
        "canRefresh": True,
        "canToggleAutostart": True,
    }
    nvme_pool = {
        "uuid": nvme_uuid,
        "name": "fast-vms",
        "type": "dir",
        "targetPath": "/srv/libvirt/vms",
        "active": True,
        "state": "running",
        "autostart": True,
        "persistent": True,
        "capacityBytes": 1000 * 1024**3,
        "allocationBytes": 120 * 1024**3,
        "availableBytes": 880 * 1024**3,
        "volumeCount": 2,
        "isPreferred": False,
        "diagnostics": {
            "path": "/srv/libvirt/vms",
            "canonicalPath": "/srv/libvirt/vms",
            "exists": True,
            "isDirectory": True,
            "writableByCurrentUser": True,
            "accessibleByQemu": True,
            "traversalBlockedAt": [],
            "isHomePath": False,
            "qemuUser": "libvirt-qemu",
            "qemuGroup": "kvm",
            "severity": "ok",
            "issues": [],
            "recommendations": [],
        },
        "canStart": False,
        "canStop": True,
        "canRefresh": True,
        "canToggleAutostart": True,
    }
    return {
        "connectionState": "rw",
        "qemuIdentity": {
            "user": "libvirt-qemu",
            "uid": 960,
            "group": "kvm",
            "gid": 992,
            "gids": [960, 992],
            "source": "system-default",
            "setfaclAvailable": True,
        },
        "pools": [default_pool, nvme_pool],
        "preferredPool": default_pool,
    }


def build_mock_pool_volumes(pool_uuid: str) -> dict[str, Any]:
    return {
        "uuid": pool_uuid,
        "name": "default",
        "active": True,
        "volumes": [
            {
                "name": "arch-dev.qcow2",
                "path": "/var/lib/libvirt/images/arch-dev.qcow2",
                "key": "/var/lib/libvirt/images/arch-dev.qcow2",
                "type": "file",
                "format": "qcow2",
                "capacityBytes": 40 * 1024**3,
                "allocationBytes": 12 * 1024**3,
            },
            {
                "name": "debian-lab.qcow2",
                "path": "/var/lib/libvirt/images/debian-lab.qcow2",
                "key": "/var/lib/libvirt/images/debian-lab.qcow2",
                "type": "file",
                "format": "qcow2",
                "capacityBytes": 20 * 1024**3,
                "allocationBytes": 6 * 1024**3,
            },
        ],
    }


def build_mock_wizard_capabilities() -> dict[str, Any]:
    """Deterministic mock New VM Wizard capabilities for UI preview."""
    pools_data = build_mock_storage_pools()
    nets_data = build_mock_host_networks()
    pools = []
    for p in pools_data["pools"]:
        entry = dict(p)
        entry["usableForCreation"] = bool(entry["active"] and entry["type"] == "dir")
        pools.append(entry)
    usable = pools[0] if pools else None
    return {
        "connectionState": "rw",
        "virtInstallAvailable": True,
        "osinfoAvailable": True,
        "uefiAvailable": True,
        "uefiFirmwarePath": "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
        "swtpmAvailable": True,
        "hostMaxVcpus": 16,
        "hostTotalMemoryMiB": 32768,
        "existingDomainNames": ["arch-dev", "debian-lab", "fedora-qa", "alpine-edge", "win11-test"],
        "pools": pools,
        "preferredPool": usable,
        "usableCreationPool": usable,
        "networks": nets_data["networks"],
        "bridges": nets_data["bridges"],
        "osVariants": [
            {"shortId": "archlinux", "name": "Arch Linux", "family": "linux"},
            {"shortId": "debian12", "name": "Debian 12", "family": "linux"},
            {"shortId": "fedora41", "name": "Fedora 41", "family": "linux"},
            {"shortId": "ubuntu24.04", "name": "Ubuntu 24.04 LTS", "family": "linux"},
            {"shortId": "win11", "name": "Microsoft Windows 11", "family": "winnt"},
            {"shortId": "generic", "name": "Generic / Other OS", "family": "other"},
        ],
        "qemuIdentity": pools_data["qemuIdentity"],
    }
