"""Phase 1 domain discovery, lifecycle, console, and disposable-domain undefine tests."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

import libvirt  # type: ignore[import-not-found]

import backend.domains as domains_mod
from backend.main import handle_request
from backend.validation import TEST_URI, BackendError, validate_uuid


class _NonClosingConnProxy:
    """Keeps a shared test:///default libvirt connection open across sequential calls."""

    def __init__(self, real_conn: libvirt.virConnect) -> None:
        self._real = real_conn

    def close(self) -> int:
        return 0

    def __getattr__(self, name: str):
        return getattr(self._real, name)


def _disposable_domain_xml(
    name: str,
    dom_uuid: str,
    disk_path: Path,
    *,
    iso_path: Path | None = None,
    with_graphics: bool = True,
) -> str:
    cdrom_xml = ""
    if iso_path is not None:
        cdrom_xml = f"""
    <disk type='file' device='cdrom'>
      <source file='{iso_path}'/>
      <target dev='sda' bus='sata'/>
      <readonly/>
    </disk>"""
    gfx_xml = "<graphics type='spice' port='5905' listen='127.0.0.1'/>" if with_graphics else ""
    return f"""<domain type='test'>
  <name>{name}</name>
  <uuid>{dom_uuid}</uuid>
  <memory unit='MiB'>512</memory>
  <vcpu>2</vcpu>
  <os>
    <type arch='x86_64'>hvm</type>
    <loader type='pflash'>/usr/share/edk2/x64/OVMF_CODE.fd</loader>
  </os>
  <devices>
    <disk type='file' device='disk'>
      <source file='{disk_path}'/>
      <target dev='vda' bus='virtio'/>
    </disk>{cdrom_xml}
    {gfx_xml}
  </devices>
</domain>"""


class DomainXmlMetadataTests(unittest.TestCase):
    def test_extracts_uefi_osinfo_and_graphics_without_hvm_os_name(self) -> None:
        xml = """<domain type='kvm'>
  <name>demo</name>
  <metadata>
    <libosinfo:libosinfo xmlns:libosinfo='http://libosinfo.org/xmlns/libvirt/domain/1.0'>
      <libosinfo:os id='http://archlinux.org/archlinux/rolling'/>
    </libosinfo:libosinfo>
  </metadata>
  <os firmware='efi'><type>hvm</type></os>
  <devices>
    <graphics type='spice' port='5901' listen='0.0.0.0'/>
  </devices>
</domain>"""
        meta = domains_mod.extract_domain_xml_metadata(xml)
        self.assertEqual(meta["firmware"], "uefi")
        self.assertEqual(meta["osName"], "archlinux rolling")
        self.assertTrue(meta["hasGraphics"])
        self.assertEqual(meta["graphicsUri"], "spice://127.0.0.1:5901")

    def test_bios_without_metadata_returns_none_os_name(self) -> None:
        xml = "<domain type='kvm'><os><type>hvm</type></os><devices/></domain>"
        meta = domains_mod.extract_domain_xml_metadata(xml)
        self.assertEqual(meta["firmware"], "bios")
        self.assertIsNone(meta["osName"])
        self.assertFalse(meta["hasGraphics"])
        self.assertIsNone(meta["graphicsUri"])


class DomainDiscoveryAndLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        libvirt.registerErrorHandler(lambda _c, _e: None, None)
        self.conn = libvirt.open(TEST_URI)
        try:
            default_dom = self.conn.lookupByName("test")
            if not default_dom.isActive():
                default_dom.create()
        except libvirt.libvirtError:
            pass
        self._created_uuids: list[str] = []
        self.proxy = _NonClosingConnProxy(self.conn)
        self.open_patch = mock.patch.object(
            domains_mod,
            "open_connection",
            side_effect=lambda uri, require_write=False: (self.proxy, "rw", None),
        )
        self.open_patch.start()

    def tearDown(self) -> None:
        for dom_uuid in self._created_uuids:
            try:
                dom = self.conn.lookupByUUIDString(dom_uuid)
                if dom.isActive():
                    dom.destroy()
                if dom.isPersistent():
                    dom.undefine()
            except libvirt.libvirtError:
                pass
        self.open_patch.stop()
        self.conn.close()

    def test_list_domains_returns_structured_inventory_and_primary_network(self) -> None:
        resp = handle_request(
            {"id": "list-1", "action": "list_domains", "params": {"uri": TEST_URI}},
            allow_test_uri=True,
        )
        self.assertTrue(resp["ok"])
        data = resp["data"]
        self.assertTrue(data["inventoryValid"])
        self.assertEqual(data["connection"]["state"], "rw")
        self.assertEqual(data["summary"]["total"], 1)
        self.assertEqual(data["summary"]["running"], 1)
        dom = data["domains"][0]
        self.assertEqual(dom["name"], "test")
        self.assertEqual(validate_uuid(dom["uuid"]), dom["uuid"])
        self.assertEqual(dom["state"], "running")
        self.assertNotEqual(dom.get("osName"), "hvm")
        self.assertIsNotNone(data["primaryNetwork"])
        self.assertEqual(data["primaryNetwork"]["name"], "default")

    def test_lifecycle_transitions_and_invalid_state_guards(self) -> None:
        dom = self.conn.lookupByName("test")
        dom_uuid = dom.UUIDString().lower()

        # Starting an already running domain returns INVALID_STATE
        bad_start = handle_request(
            {"action": "domain_start", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
            allow_test_uri=True,
        )
        self.assertFalse(bad_start["ok"])
        self.assertEqual(bad_start["error"]["code"], "INVALID_STATE")

        # Suspend -> paused
        susp = handle_request(
            {"action": "domain_suspend", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
            allow_test_uri=True,
        )
        self.assertTrue(susp["ok"])
        self.assertEqual(susp["data"]["state"], "paused")

        # Resume -> running
        resumed = handle_request(
            {"action": "domain_resume", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
            allow_test_uri=True,
        )
        self.assertTrue(resumed["ok"])
        self.assertEqual(resumed["data"]["state"], "running")

        # Reboot -> asynchronous=True
        reb = handle_request(
            {"action": "domain_reboot", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
            allow_test_uri=True,
        )
        self.assertTrue(reb["ok"])
        self.assertTrue(reb["data"]["asynchronous"])

        # Shutdown -> asynchronous=True
        shut = handle_request(
            {"action": "domain_shutdown", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
            allow_test_uri=True,
        )
        self.assertTrue(shut["ok"])
        self.assertTrue(shut["data"]["asynchronous"])

        # Start again (test driver transitions shutdown -> shutoff synchronously)
        started = handle_request(
            {"action": "domain_start", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
            allow_test_uri=True,
        )
        self.assertTrue(started["ok"])
        self.assertEqual(started["data"]["state"], "running")

        # Force off (destroy) -> shutoff while preserving persistent definition
        forced = handle_request(
            {"action": "domain_force_off", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
            allow_test_uri=True,
        )
        self.assertTrue(forced["ok"])
        self.assertEqual(forced["data"]["state"], "shutoff")
        self.assertIsNotNone(self.conn.lookupByUUIDString(dom_uuid))

    def test_console_command_fallback_chain_and_headless_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "console-vm.qcow2"
            disk.write_bytes(b"fake-disk")
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.defineXML(_disposable_domain_xml("console-vm", dom_uuid, disk, with_graphics=True))
            self.conn.lookupByUUIDString(dom_uuid).create()

            # 1. Prefers virt-viewer when available
            with mock.patch.object(shutil, "which", side_effect=lambda b: f"/usr/bin/{b}" if b == "virt-viewer" else None):
                r1 = handle_request(
                    {"action": "domain_console_command", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                    allow_test_uri=True,
                )
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["data"]["viewer"], "virt-viewer")
            self.assertEqual(r1["data"]["argv"], ["virt-viewer", "--connect", TEST_URI, "--uuid", "--", dom_uuid])

            # 2. Falls back to remote-viewer when graphics port is known
            with mock.patch.object(shutil, "which", side_effect=lambda b: f"/usr/bin/{b}" if b == "remote-viewer" else None):
                r2 = handle_request(
                    {"action": "domain_console_command", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                    allow_test_uri=True,
                )
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["data"]["viewer"], "remote-viewer")
            self.assertEqual(r2["data"]["argv"], ["remote-viewer", "spice://127.0.0.1:5905"])

            # 3. Falls back to virt-manager --show-domain-console
            with mock.patch.object(shutil, "which", side_effect=lambda b: f"/usr/bin/{b}" if b == "virt-manager" else None):
                r3 = handle_request(
                    {"action": "domain_console_command", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                    allow_test_uri=True,
                )
            self.assertTrue(r3["ok"])
            self.assertEqual(r3["data"]["viewer"], "virt-manager")
            self.assertEqual(r3["data"]["argv"], ["virt-manager", "--connect", TEST_URI, "--show-domain-console", dom_uuid])

            # 4. Headless domain returns NO_GRAPHICS
            headless_uuid = str(uuid.uuid4())
            self._created_uuids.append(headless_uuid)
            self.conn.defineXML(_disposable_domain_xml("headless-vm", headless_uuid, disk, with_graphics=False))
            self.conn.lookupByUUIDString(headless_uuid).create()
            r4 = handle_request(
                {"action": "domain_console_command", "params": {"uri": TEST_URI, "uuid": headless_uuid}},
                allow_test_uri=True,
            )
            self.assertFalse(r4["ok"])
            self.assertEqual(r4["error"]["code"], "NO_GRAPHICS")

    def test_disposable_domain_undefine_preserves_backing_disk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "keep-me.qcow2"
            disk.write_bytes(b"precious-disk-bytes")
            dom_uuid = str(uuid.uuid4())
            self.conn.defineXML(_disposable_domain_xml("disposable-keep", dom_uuid, disk))

            resp = handle_request(
                {"action": "domain_undefine", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            self.assertTrue(resp["ok"], msg=resp)
            self.assertEqual(resp["data"]["action"], "undefine")
            self.assertEqual(resp["data"]["removedStorage"], [])
            self.assertEqual(resp["data"]["preservedStorage"], [str(disk)])
            # Domain definition is gone, backing disk image is preserved
            with self.assertRaises(libvirt.libvirtError):
                self.conn.lookupByUUIDString(dom_uuid)
            self.assertTrue(disk.exists())
            self.assertEqual(disk.read_bytes(), b"precious-disk-bytes")

    def test_undefine_with_storage_ipc_action_is_temporarily_disabled(self) -> None:
        dom = self.conn.lookupByName("test")
        dom_uuid = dom.UUIDString().lower()
        resp = handle_request(
            {"action": "domain_undefine_with_storage", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
            allow_test_uri=True,
        )
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["error"]["code"], "FEATURE_DISABLED")

    def test_disposable_domain_undefine_with_storage_deletes_disk_and_skips_cdrom(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "delete-me.qcow2"
            iso = Path(td) / "installer.iso"
            disk.write_bytes(b"disposable-disk-bytes")
            iso.write_bytes(b"readonly-iso-bytes")
            dom_uuid = str(uuid.uuid4())
            self.conn.defineXML(_disposable_domain_xml("disposable-wipe", dom_uuid, disk, iso_path=iso))

            data = domains_mod.domain_undefine(TEST_URI, dom_uuid, delete_storage=True)
            self.assertEqual(data["action"], "undefine_with_storage")
            self.assertEqual(data["removedStorage"], [str(disk)])
            self.assertEqual(data["failedStorage"], [])
            self.assertTrue(any(s["target"] == "sda" for s in data["skippedStorage"]))

            # Domain definition and writable disk are removed; readonly CDROM ISO is untouched
            with self.assertRaises(libvirt.libvirtError):
                self.conn.lookupByUUIDString(dom_uuid)
            self.assertFalse(disk.exists())
            self.assertTrue(iso.exists())

    def test_undefine_rejects_running_domain_and_leaves_disk_intact(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "running-disk.qcow2"
            disk.write_bytes(b"active-disk")
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.defineXML(_disposable_domain_xml("active-vm", dom_uuid, disk))
            self.conn.lookupByUUIDString(dom_uuid).create()

            resp = handle_request(
                {"action": "domain_undefine", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            self.assertFalse(resp["ok"])
            self.assertEqual(resp["error"]["code"], "INVALID_STATE")
            self.assertTrue(disk.exists())

            with self.assertRaises(BackendError) as ctx:
                domains_mod.domain_undefine(TEST_URI, dom_uuid, delete_storage=True)
            self.assertEqual(ctx.exception.code, "INVALID_STATE")
            self.assertTrue(disk.exists())

    def test_shared_disk_deletion_refused_across_domains(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            shared = Path(td) / "shared.qcow2"
            subprocess.run(["qemu-img", "create", "-f", "qcow2", str(shared), "1M"], check=True, capture_output=True)
            uuid_a = str(uuid.uuid4())
            uuid_b = str(uuid.uuid4())
            self._created_uuids.extend([uuid_a, uuid_b])
            self.conn.defineXML(_disposable_domain_xml("vm-shared-a", uuid_a, shared))
            self.conn.defineXML(_disposable_domain_xml("vm-shared-b", uuid_b, shared))

            # Pre-confirmation plan must disclose blocker and forbid proceeding
            plan_resp = handle_request(
                {"action": "domain_undefine_plan", "params": {"uri": TEST_URI, "uuid": uuid_a, "deleteStorage": True}},
                allow_test_uri=True,
            )
            self.assertTrue(plan_resp["ok"])
            self.assertFalse(plan_resp["data"]["canProceed"])
            self.assertEqual(plan_resp["data"]["blockers"][0]["code"], "STORAGE_NOT_EXCLUSIVE")

            # Retained internal implementation must refuse and leave both VM A and shared.qcow2 intact
            with self.assertRaises(BackendError) as ctx:
                domains_mod.domain_undefine(TEST_URI, uuid_a, delete_storage=True)
            self.assertEqual(ctx.exception.code, "STORAGE_NOT_EXCLUSIVE")
            self.assertTrue(shared.exists())
            self.assertIsNotNone(self.conn.lookupByUUIDString(uuid_a))
            self.assertIsNotNone(self.conn.lookupByUUIDString(uuid_b))

    def test_backing_chain_overlay_dependency_refuses_base_disk_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td) / "base.qcow2"
            overlay = Path(td) / "overlay.qcow2"
            subprocess.run(["qemu-img", "create", "-f", "qcow2", str(base), "1M"], check=True, capture_output=True)
            subprocess.run(
                ["qemu-img", "create", "-f", "qcow2", "-b", str(base), "-F", "qcow2", str(overlay)],
                check=True,
                capture_output=True,
            )
            uuid_base = str(uuid.uuid4())
            uuid_ovl = str(uuid.uuid4())
            self._created_uuids.extend([uuid_base, uuid_ovl])
            self.conn.defineXML(_disposable_domain_xml("vm-base", uuid_base, base))
            self.conn.defineXML(_disposable_domain_xml("vm-overlay", uuid_ovl, overlay))

            with self.assertRaises(BackendError) as ctx:
                domains_mod.domain_undefine(TEST_URI, uuid_base, delete_storage=True)
            self.assertEqual(ctx.exception.code, "STORAGE_NOT_EXCLUSIVE")
            self.assertTrue(base.exists())
            self.assertTrue(overlay.exists())

    def test_concurrent_vm_start_during_undefine_aborts_storage_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "race-disk.qcow2"
            subprocess.run(["qemu-img", "create", "-f", "qcow2", str(disk), "1M"], check=True, capture_output=True)
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.defineXML(_disposable_domain_xml("vm-race", dom_uuid, disk))

            real_undefine = domains_mod._undefine_domain_object

            def racing_undefine(dom, libvirt_mod, *, delete_nvram, has_nvram):
                dom.create()
                real_undefine(dom, libvirt_mod, delete_nvram=delete_nvram, has_nvram=has_nvram)

            with mock.patch.object(domains_mod, "_undefine_domain_object", side_effect=racing_undefine):
                with self.assertRaises(BackendError) as ctx:
                    domains_mod.domain_undefine(TEST_URI, dom_uuid, delete_storage=True)

            self.assertEqual(ctx.exception.code, "CONCURRENT_ACTIVATION")
            still_running = self.conn.lookupByUUIDString(dom_uuid)
            self.assertTrue(still_running.isActive())
            self.assertFalse(still_running.isPersistent())
            self.assertTrue(disk.exists())

    def test_plain_undefine_preserves_nvram_and_refuses_managed_save_and_snapshots(self) -> None:
        # 1. Verify _undefine_domain_object flags for UEFI NVRAM preservation vs deletion
        fake_dom = mock.MagicMock()
        domains_mod._undefine_domain_object(fake_dom, libvirt, delete_nvram=False, has_nvram=True)
        fake_dom.undefineFlags.assert_called_once_with(libvirt.VIR_DOMAIN_UNDEFINE_KEEP_NVRAM)

        fake_dom2 = mock.MagicMock()
        domains_mod._undefine_domain_object(fake_dom2, libvirt, delete_nvram=True, has_nvram=True)
        fake_dom2.undefineFlags.assert_called_once_with(libvirt.VIR_DOMAIN_UNDEFINE_NVRAM)

        # 2. Verify managed-save and snapshot dependencies block undefine without touching disk
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "deps-disk.qcow2"
            subprocess.run(["qemu-img", "create", "-f", "qcow2", str(disk), "1M"], check=True, capture_output=True)
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.defineXML(_disposable_domain_xml("vm-deps", dom_uuid, disk))

            with mock.patch.object(
                domains_mod,
                "_check_domain_undefine_dependencies",
                return_value={"hasManagedSave": True, "snapshotCount": 0, "hasNvram": True, "nvramPath": None, "firmware": "uefi"},
            ):
                ms_resp = handle_request(
                    {"action": "domain_undefine", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                    allow_test_uri=True,
                )
            self.assertFalse(ms_resp["ok"])
            self.assertEqual(ms_resp["error"]["code"], "HAS_MANAGED_SAVE")
            self.assertTrue(disk.exists())

            with mock.patch.object(
                domains_mod,
                "_check_domain_undefine_dependencies",
                return_value={"hasManagedSave": False, "snapshotCount": 2, "hasNvram": True, "nvramPath": None, "firmware": "uefi"},
            ):
                snap_resp = handle_request(
                    {"action": "domain_undefine", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                    allow_test_uri=True,
                )
            self.assertFalse(snap_resp["ok"])
            self.assertEqual(snap_resp["error"]["code"], "HAS_SNAPSHOTS")
            self.assertTrue(disk.exists())

    def test_transient_domain_force_off_reports_non_persistent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "transient.qcow2"
            disk.write_bytes(b"transient-disk")
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.createXML(_disposable_domain_xml("vm-transient", dom_uuid, disk), 0)

            resp = handle_request(
                {"action": "domain_force_off", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            self.assertTrue(resp["ok"])
            self.assertFalse(resp["data"]["persistent"])
            with self.assertRaises(libvirt.libvirtError):
                self.conn.lookupByUUIDString(dom_uuid)
            self.assertTrue(disk.exists())


if __name__ == "__main__":
    unittest.main()
