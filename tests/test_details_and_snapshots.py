"""Phase 2 tests: domain details, graceful IPs, stats, autostart, and snapshots."""

from __future__ import annotations

import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

import libvirt  # type: ignore[import-not-found]

import backend.details as details_mod
import backend.domains as domains_mod
import backend.snapshots as snapshots_mod
from backend.main import handle_request
from backend.validation import BackendError, PRODUCTION_URI, TEST_URI


class _NonClosingConnProxy:
    def __init__(self, real_conn: libvirt.virConnect) -> None:
        self._real = real_conn

    def close(self) -> int:
        return 0

    def __getattr__(self, name: str):
        return getattr(self._real, name)


def _rich_domain_xml(
    name: str,
    dom_uuid: str,
    disk_path: Path,
    *,
    uefi: bool = False,
    driver_type: str = "qcow2",
) -> str:
    os_block = (
        """  <os firmware='efi'>
    <type arch='x86_64' machine='pc-q35-9.1'>hvm</type>
    <loader type='pflash'>/usr/share/edk2/x64/OVMF_CODE.fd</loader>
    <nvram>/var/lib/libvirt/qemu/nvram/demo_VARS.fd</nvram>
  </os>"""
        if uefi
        else """  <os>
    <type arch='x86_64' machine='pc-q35-9.1'>hvm</type>
  </os>"""
    )
    return f"""<domain type='test'>
  <name>{name}</name>
  <uuid>{dom_uuid}</uuid>
  <memory unit='MiB'>1024</memory>
  <vcpu>2</vcpu>
  <metadata>
    <libosinfo:libosinfo xmlns:libosinfo='http://libosinfo.org/xmlns/libvirt/domain/1.0'>
      <libosinfo:os id='http://archlinux.org/archlinux/rolling'/>
    </libosinfo:libosinfo>
  </metadata>
{os_block}
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='{driver_type}'/>
      <source file='{disk_path}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:aa:bb:cc'/>
      <source network='default'/>
      <model type='virtio'/>
    </interface>
    <tpm model='tpm-crb'>
      <backend type='emulator' version='2.0'/>
    </tpm>
    <graphics type='spice' port='5906' listen='127.0.0.1'/>
  </devices>
</domain>"""


class DetailsStatsAutostartTests(unittest.TestCase):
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
        self.p1 = mock.patch.object(
            details_mod,
            "open_connection",
            side_effect=lambda uri, require_write=False: (self.proxy, "rw", None),
        )
        self.p2 = mock.patch.object(
            snapshots_mod,
            "open_connection",
            side_effect=lambda uri, require_write=False: (self.proxy, "rw", None),
        )
        self.p3 = mock.patch.object(
            domains_mod,
            "open_connection",
            side_effect=lambda uri, require_write=False: (self.proxy, "rw", None),
        )
        self.p1.start()
        self.p2.start()
        self.p3.start()

    def tearDown(self) -> None:
        for dom_uuid in self._created_uuids:
            try:
                dom = self.conn.lookupByUUIDString(dom_uuid)
                try:
                    for snap in dom.listAllSnapshots(0):
                        try:
                            snap.delete(libvirt.VIR_DOMAIN_SNAPSHOT_DELETE_CHILDREN)
                        except libvirt.libvirtError:
                            pass
                except libvirt.libvirtError:
                    pass
                if dom.isActive():
                    dom.destroy()
                if dom.isPersistent():
                    dom.undefine()
            except libvirt.libvirtError:
                pass
        self.p1.stop()
        self.p2.stop()
        self.p3.stop()
        self.conn.close()

    def test_domain_details_includes_tpm_disks_interfaces_and_graceful_ip_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "detail.qcow2"
            disk.write_bytes(b"disk")
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.defineXML(_rich_domain_xml("detail-vm", dom_uuid, disk, uefi=True))
            self.conn.lookupByUUIDString(dom_uuid).create()

            resp = handle_request(
                {"action": "domain_details", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            self.assertTrue(resp["ok"], msg=resp)
            data = resp["data"]
            self.assertEqual(data["firmware"], "uefi")
            self.assertEqual(data["osName"], "archlinux rolling")
            self.assertTrue(data["tpm"]["present"])
            self.assertEqual(data["tpm"]["model"], "tpm-crb")
            self.assertEqual(data["tpm"]["version"], "2.0")
            self.assertEqual(len(data["disks"]), 1)
            self.assertEqual(data["disks"][0]["target"], "vda")
            self.assertEqual(data["disks"][0]["driverType"], "qcow2")
            self.assertEqual(len(data["interfaces"]), 1)
            self.assertEqual(data["interfaces"][0]["source"], "default")
            self.assertEqual(data["interfaces"][0]["mac"], "52:54:00:aa:bb:cc")
            # test:///default synthesizes an interface address; verify it parses cleanly
            self.assertEqual(data["ipStatus"], "available")
            self.assertGreaterEqual(len(data["ipAddresses"]), 1)

            # Simulate unavailable guest agent / lease / ARP: must degrade gracefully without failing details
            with mock.patch.object(
                details_mod,
                "_discover_guest_ips",
                wraps=details_mod._discover_guest_ips,
            ):
                fake_dom = self.conn.lookupByUUIDString(dom_uuid)
                with mock.patch.object(
                    details_mod,
                    "_lookup_domain_by_uuid",
                    return_value=mock.MagicMock(
                        wraps=fake_dom,
                        interfaceAddresses=mock.MagicMock(
                            side_effect=libvirt.libvirtError("Guest agent is not connected")
                        ),
                    ),
                ):
                    degraded = handle_request(
                        {"action": "domain_details", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                        allow_test_uri=True,
                    )
            self.assertTrue(degraded["ok"], msg=degraded)
            self.assertEqual(degraded["data"]["ipStatus"], "unavailable")
            self.assertEqual(degraded["data"]["ipAddresses"], [])

    def test_domain_stats_returns_compact_lines(self) -> None:
        dom = self.conn.lookupByName("test")
        dom_uuid = dom.UUIDString().lower()
        resp = handle_request(
            {"action": "domain_stats", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
            allow_test_uri=True,
        )
        self.assertTrue(resp["ok"], msg=resp)
        data = resp["data"]
        self.assertEqual(data["uuid"], dom_uuid)
        self.assertGreaterEqual(len(data["lines"]), 2)
        self.assertIn("vcpu=", data["lines"][0])
        self.assertIn("mem.current=", data["lines"][1])

    def test_autostart_toggle_persists_and_rejects_transient(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "auto.qcow2"
            disk.write_bytes(b"disk")
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.defineXML(_rich_domain_xml("auto-vm", dom_uuid, disk))

            on_resp = handle_request(
                {"action": "domain_set_autostart", "params": {"uri": TEST_URI, "uuid": dom_uuid, "enabled": True}},
                allow_test_uri=True,
            )
            self.assertTrue(on_resp["ok"])
            self.assertTrue(on_resp["data"]["autostart"])
            self.assertTrue(bool(self.conn.lookupByUUIDString(dom_uuid).autostart()))

            off_resp = handle_request(
                {"action": "domain_set_autostart", "params": {"uri": TEST_URI, "uuid": dom_uuid, "enabled": False}},
                allow_test_uri=True,
            )
            self.assertTrue(off_resp["ok"])
            self.assertFalse(off_resp["data"]["autostart"])

            # Transient domain rejects autostart
            tr_uuid = str(uuid.uuid4())
            self._created_uuids.append(tr_uuid)
            self.conn.createXML(_rich_domain_xml("transient-auto", tr_uuid, disk), 0)
            tr_resp = handle_request(
                {"action": "domain_set_autostart", "params": {"uri": TEST_URI, "uuid": tr_uuid, "enabled": True}},
                allow_test_uri=True,
            )
            self.assertFalse(tr_resp["ok"])
            self.assertEqual(tr_resp["error"]["code"], "INVALID_STATE")

    def test_snapshot_crud_and_parent_child_protection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "snap.qcow2"
            disk.write_bytes(b"disk")
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.defineXML(_rich_domain_xml("snap-vm", dom_uuid, disk))

            # Create first snapshot (offline)
            c1 = handle_request(
                {
                    "action": "snapshot_create",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "base-snap", "description": "Initial"},
                },
                allow_test_uri=True,
            )
            self.assertTrue(c1["ok"], msg=c1)
            self.assertEqual(c1["data"]["snapshot"]["name"], "base-snap")

            # Duplicate name rejected
            dup = handle_request(
                {"action": "snapshot_create", "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "base-snap"}},
                allow_test_uri=True,
            )
            self.assertFalse(dup["ok"])
            self.assertEqual(dup["error"]["code"], "SNAPSHOT_EXISTS")

            # Invalid snapshot name rejected
            bad = handle_request(
                {"action": "snapshot_create", "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "../bad"}},
                allow_test_uri=True,
            )
            self.assertFalse(bad["ok"])
            self.assertEqual(bad["error"]["code"], "INVALID_NAME")

            # Create child snapshot
            c2 = handle_request(
                {"action": "snapshot_create", "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "child-snap"}},
                allow_test_uri=True,
            )
            self.assertTrue(c2["ok"], msg=c2)

            # List snapshots: parent has childrenCount=1 & canDelete=False; child has canDelete=True & valid fingerprint
            listed = handle_request(
                {"action": "snapshot_list", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            self.assertTrue(listed["ok"])
            by_name = {s["name"]: s for s in listed["data"]["snapshots"]}
            self.assertEqual(by_name["base-snap"]["childrenCount"], 1)
            self.assertFalse(by_name["base-snap"]["canDelete"])
            self.assertTrue(by_name["child-snap"]["canDelete"])
            base_fp = by_name["base-snap"]["fingerprint"]
            child_fp = by_name["child-snap"]["fingerprint"]
            self.assertEqual(len(base_fp), 64)
            self.assertEqual(len(child_fp), 64)

            # Deleting parent with child is refused cleanly
            del_parent = handle_request(
                {
                    "action": "snapshot_delete",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "base-snap", "fingerprint": base_fp},
                },
                allow_test_uri=True,
            )
            self.assertFalse(del_parent["ok"])
            self.assertEqual(del_parent["error"]["code"], "SNAPSHOT_HAS_CHILDREN")

            # Revert to offline base-snap succeeds while VM is shutoff
            rev = handle_request(
                {
                    "action": "snapshot_revert",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "base-snap", "fingerprint": base_fp},
                },
                allow_test_uri=True,
            )
            self.assertTrue(rev["ok"], msg=rev)
            self.assertEqual(rev["data"]["state"], "shutoff")

            # Delete leaf child, then re-fetch parent fingerprint (parent XML may update) and delete parent
            del_child = handle_request(
                {
                    "action": "snapshot_delete",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "child-snap", "fingerprint": child_fp},
                },
                allow_test_uri=True,
            )
            self.assertTrue(del_child["ok"], msg=del_child)

            listed2 = handle_request(
                {"action": "snapshot_list", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            parent_fp2 = listed2["data"]["snapshots"][0]["fingerprint"]
            del_parent_ok = handle_request(
                {
                    "action": "snapshot_delete",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "base-snap", "fingerprint": parent_fp2},
                },
                allow_test_uri=True,
            )
            self.assertTrue(del_parent_ok["ok"], msg=del_parent_ok)

    def test_snapshot_revert_rejects_running_vm_running_snapshot_and_managed_save(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "revert-guard.qcow2"
            disk.write_bytes(b"disk")
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.defineXML(_rich_domain_xml("revert-guard-vm", dom_uuid, disk))

            # Create offline snapshot while shutoff
            c_off = handle_request(
                {"action": "snapshot_create", "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "off-snap"}},
                allow_test_uri=True,
            )
            self.assertTrue(c_off["ok"], msg=c_off)
            off_fp = c_off["data"]["snapshot"]["fingerprint"]

            # 1. Start VM -> revert of shutoff snapshot must be blocked (must not stop running VM!)
            dom = self.conn.lookupByUUIDString(dom_uuid)
            dom.create()
            listed_run = handle_request(
                {"action": "snapshot_list", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            self.assertFalse(listed_run["data"]["snapshots"][0]["canRevert"])
            rev_while_running = handle_request(
                {
                    "action": "snapshot_revert",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "off-snap", "fingerprint": off_fp},
                },
                allow_test_uri=True,
            )
            self.assertFalse(rev_while_running["ok"])
            self.assertEqual(rev_while_running["error"]["code"], "INVALID_STATE")
            self.assertTrue(dom.isActive())

            # 2. Create a running-state snapshot directly via libvirt, stop VM -> revert must be blocked (must not start shutoff VM!)
            dom.snapshotCreateXML("<domainsnapshot><name>live-snap</name></domainsnapshot>", 0)
            dom.destroy()
            listed_off = handle_request(
                {"action": "snapshot_list", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            by_name = {s["name"]: s for s in listed_off["data"]["snapshots"]}
            self.assertEqual(by_name["live-snap"]["state"], "running")
            self.assertFalse(by_name["live-snap"]["canRevert"])
            rev_live_snap = handle_request(
                {
                    "action": "snapshot_revert",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "name": "live-snap",
                        "fingerprint": by_name["live-snap"]["fingerprint"],
                    },
                },
                allow_test_uri=True,
            )
            self.assertFalse(rev_live_snap["ok"])
            self.assertEqual(rev_live_snap["error"]["code"], "SNAPSHOT_UNSUPPORTED")
            self.assertFalse(dom.isActive())

            # 3. Managed-save conflict blocks revert
            with mock.patch.object(snapshots_mod, "_check_managed_save", return_value=(True, None)):
                rev_ms = handle_request(
                    {
                        "action": "snapshot_revert",
                        "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "off-snap", "fingerprint": off_fp},
                    },
                    allow_test_uri=True,
                )
            self.assertFalse(rev_ms["ok"])
            self.assertEqual(rev_ms["error"]["code"], "HAS_MANAGED_SAVE")

    def test_snapshot_dependency_and_metadata_failures_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "failclosed.qcow2"
            disk.write_bytes(b"disk")
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.defineXML(_rich_domain_xml("failclosed-vm", dom_uuid, disk))
            c1 = handle_request(
                {"action": "snapshot_create", "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "parent-snap"}},
                allow_test_uri=True,
            )
            parent_fp = c1["data"]["snapshot"]["fingerprint"]
            handle_request(
                {"action": "snapshot_create", "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "child-snap"}},
                allow_test_uri=True,
            )

            # Injected numChildren() failure must fail closed and preserve parent snapshot
            real_dom = self.conn.lookupByUUIDString(dom_uuid)
            real_snap = real_dom.snapshotLookupByName("parent-snap", 0)
            broken_children_snap = mock.MagicMock(
                wraps=real_snap,
                getName=mock.MagicMock(return_value="parent-snap"),
                getXMLDesc=mock.MagicMock(side_effect=real_snap.getXMLDesc),
                numChildren=mock.MagicMock(side_effect=libvirt.libvirtError("numChildren failed")),
            )
            broken_dom = mock.MagicMock(
                wraps=real_dom,
                name=mock.MagicMock(return_value="failclosed-vm"),
                state=mock.MagicMock(return_value=(5, 0)),
                isPersistent=mock.MagicMock(return_value=True),
                snapshotLookupByName=mock.MagicMock(return_value=broken_children_snap),
            )
            with mock.patch.object(snapshots_mod, "_lookup_domain_by_uuid", return_value=broken_dom):
                del_resp = handle_request(
                    {
                        "action": "snapshot_delete",
                        "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "parent-snap", "fingerprint": parent_fp},
                    },
                    allow_test_uri=True,
                )
            self.assertFalse(del_resp["ok"])
            self.assertEqual(del_resp["error"]["code"], "DEPENDENCY_CHECK_FAILED")
            self.assertIsNotNone(real_dom.snapshotLookupByName("parent-snap", 0))

            # Injected getXMLDesc() failure marks metadataReadable=False and disables both revert & delete
            broken_xml_snap = mock.MagicMock(
                getName=mock.MagicMock(return_value="parent-snap"),
                getXMLDesc=mock.MagicMock(side_effect=libvirt.libvirtError("XML unreadable")),
                numChildren=mock.MagicMock(return_value=0),
                isCurrent=mock.MagicMock(return_value=False),
            )
            serialized = snapshots_mod._serialize_snapshot(
                broken_xml_snap,
                domain_uuid=dom_uuid,
                persistent=True,
                domain_state="shutoff",
            )
            self.assertFalse(serialized["metadataReadable"])
            self.assertIsNone(serialized["fingerprint"])
            self.assertFalse(serialized["canRevert"])
            self.assertFalse(serialized["canDelete"])

    def test_snapshot_confirmation_fingerprint_rejects_replacement_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "replace-snap.qcow2"
            disk.write_bytes(b"disk")
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.defineXML(_rich_domain_xml("replace-vm", dom_uuid, disk))

            # 1. Create original snapshot 'base' and capture its confirmation fingerprint
            c1 = handle_request(
                {
                    "action": "snapshot_create",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "base", "description": "original"},
                },
                allow_test_uri=True,
            )
            orig_fp = c1["data"]["snapshot"]["fingerprint"]

            # 2. Another client deletes 'base' and creates a DIFFERENT snapshot named 'base' within the same second
            dom = self.conn.lookupByUUIDString(dom_uuid)
            dom.snapshotLookupByName("base", 0).delete(0)
            c2 = handle_request(
                {
                    "action": "snapshot_create",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "base", "description": "replacement"},
                },
                allow_test_uri=True,
            )
            self.assertTrue(c2["ok"])
            self.assertNotEqual(orig_fp, c2["data"]["snapshot"]["fingerprint"])

            # 3. Submitting the original confirmation fingerprint must return SNAPSHOT_CHANGED and preserve replacement
            for action in ("snapshot_delete", "snapshot_revert"):
                with self.subTest(action=action):
                    resp = handle_request(
                        {
                            "action": action,
                            "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "base", "fingerprint": orig_fp},
                        },
                        allow_test_uri=True,
                    )
                    self.assertFalse(resp["ok"])
                    self.assertEqual(resp["error"]["code"], "SNAPSHOT_CHANGED")
            self.assertIsNotNone(dom.snapshotLookupByName("base", 0))

    def test_snapshot_support_matrix_blocks_running_raw_uefi_external_and_disk_policies(self) -> None:
        fake_dom = mock.MagicMock()
        fake_dom.isPersistent.return_value = True
        fake_dom.hasManagedSaveImage.return_value = False

        # Running guest blocked with INVALID_STATE
        ok_run, code_run, reason_run, _, _ = snapshots_mod._evaluate_create_support(
            PRODUCTION_URI, fake_dom, "<domain><os><type>hvm</type></os></domain>", "running", libvirt
        )
        self.assertFalse(ok_run)
        self.assertEqual(code_run, "INVALID_STATE")
        self.assertIn("Shut down", reason_run)

        # Managed-save blocked with HAS_MANAGED_SAVE
        fake_dom.hasManagedSaveImage.return_value = True
        ok_ms, code_ms, _, _, _ = snapshots_mod._evaluate_create_support(
            PRODUCTION_URI, fake_dom, "<domain><os><type>hvm</type></os></domain>", "shutoff", libvirt
        )
        self.assertFalse(ok_ms)
        self.assertEqual(code_ms, "HAS_MANAGED_SAVE")
        fake_dom.hasManagedSaveImage.return_value = False

        # Production UEFI guest blocked with explanation
        uefi_xml = "<domain><os firmware='efi'><type>hvm</type></os><devices/></domain>"
        ok_uefi, code_uefi, reason_uefi, _, _ = snapshots_mod._evaluate_create_support(
            PRODUCTION_URI, fake_dom, uefi_xml, "shutoff", libvirt
        )
        self.assertFalse(ok_uefi)
        self.assertEqual(code_uefi, "SNAPSHOT_UNSUPPORTED")
        self.assertIn("UEFI", reason_uefi)

        # Production raw disk blocked with explanation
        raw_xml = (
            "<domain><os><type>hvm</type></os><devices>"
            "<disk type='file' device='disk'><driver name='qemu' type='raw'/>"
            "<source file='/tmp/a.img'/><target dev='vda' bus='virtio'/></disk></devices></domain>"
        )
        ok_raw, code_raw, reason_raw, _, _ = snapshots_mod._evaluate_create_support(
            PRODUCTION_URI, fake_dom, raw_xml, "shutoff", libvirt
        )
        self.assertFalse(ok_raw)
        self.assertEqual(code_raw, "SNAPSHOT_UNSUPPORTED")
        self.assertIn("qcow2", reason_raw)

        # Writable qcow2 with snapshot="external" must be rejected
        ext_disk_xml = (
            "<domain><os><type>hvm</type></os><devices>"
            "<disk type='file' device='disk' snapshot='external'><driver name='qemu' type='qcow2'/>"
            "<source file='/tmp/a.qcow2'/><target dev='vda' bus='virtio'/></disk></devices></domain>"
        )
        ok_ext_disk, _, reason_ext_disk, _, _ = snapshots_mod._evaluate_create_support(
            PRODUCTION_URI, fake_dom, ext_disk_xml, "shutoff", libvirt
        )
        self.assertFalse(ok_ext_disk)
        self.assertIn("external", reason_ext_disk)

        # Two writable qcow2 disks where second has snapshot="no" must be rejected
        partial_disk_xml = (
            "<domain><os><type>hvm</type></os><devices>"
            "<disk type='file' device='disk'><driver name='qemu' type='qcow2'/>"
            "<source file='/tmp/a.qcow2'/><target dev='vda' bus='virtio'/></disk>"
            "<disk type='file' device='disk' snapshot='no'><driver name='qemu' type='qcow2'/>"
            "<source file='/tmp/b.qcow2'/><target dev='vdb' bus='virtio'/></disk>"
            "</devices></domain>"
        )
        ok_part, _, reason_part, _, _ = snapshots_mod._evaluate_create_support(
            PRODUCTION_URI, fake_dom, partial_disk_xml, "shutoff", libvirt
        )
        self.assertFalse(ok_part)
        self.assertIn("vdb", reason_part)

        # External snapshot XML disables revert & delete
        ext_snap = mock.MagicMock()
        ext_snap.getName.return_value = "ext-1"
        ext_snap.getXMLDesc.return_value = (
            "<domainsnapshot><state>disk-snapshot</state>"
            "<disks><disk name='vda' snapshot='external'/></disks></domainsnapshot>"
        )
        ext_snap.isCurrent.return_value = False
        ext_snap.numChildren.return_value = 0
        serialized = snapshots_mod._serialize_snapshot(
            ext_snap,
            domain_uuid="550e8400-e29b-41d4-a716-446655440000",
            persistent=True,
            domain_state="shutoff",
        )
        self.assertTrue(serialized["isExternal"])
        self.assertFalse(serialized["canRevert"])
        self.assertFalse(serialized["canDelete"])

    def test_writable_lun_and_floppy_block_snapshot_create_and_revert(self) -> None:
        for device, kind, attr, target, bus in (
            ("lun", "block", "dev", "sda", "scsi"),
            ("floppy", "file", "file", "fda", "fdc"),
        ):
            with self.subTest(device=device), tempfile.TemporaryDirectory() as td:
                dom_uuid = str(uuid.uuid4())
                self._created_uuids.append(dom_uuid)
                base = _rich_domain_xml(f"mixed-{device}", dom_uuid, Path(td) / "a.qcow2")
                extra = (
                    f"<disk type='{kind}' device='{device}' snapshot='no'>"
                    f"<driver name='qemu' type='raw'/><source {attr}='{td}/media'/>"
                    f"<target dev='{target}' bus='{bus}'/></disk>"
                )
                dom = self.conn.defineXML(base.replace("</devices>", extra + "</devices>"))
                dom.snapshotCreateXML("<domainsnapshot><name>partial</name></domainsnapshot>", 0)
                listed = snapshots_mod.list_snapshots(TEST_URI, dom_uuid)
                self.assertFalse(listed["canCreate"])
                self.assertIn(target, listed["createBlockedReason"])
                with self.assertRaisesRegex(BackendError, target) as blocked:
                    snapshots_mod.create_snapshot(TEST_URI, dom_uuid, "unsafe")
                self.assertEqual(blocked.exception.code, "SNAPSHOT_UNSUPPORTED")
                self.assertEqual(dom.snapshotNum(0), 1)

                # The embedded domain must still block revert after the media is detached.
                for attached in (True, False):
                    if not attached:
                        self.conn.defineXML(base)
                    info = snapshots_mod.list_snapshots(TEST_URI, dom_uuid)["snapshots"][0]
                    self.assertFalse(info["canRevert"])
                    self.assertIn(target, info["revertBlockedReason"])
                    self.assertTrue(info["canDelete"])
                    with self.assertRaisesRegex(BackendError, target) as blocked:
                        snapshots_mod.revert_snapshot(TEST_URI, dom_uuid, "partial", info["fingerprint"])
                    self.assertEqual(blocked.exception.code, "SNAPSHOT_UNSUPPORTED")
                snapshots_mod.delete_snapshot(TEST_URI, dom_uuid, "partial", info["fingerprint"])

    def test_readonly_media_allowed_until_it_becomes_writable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            base = _rich_domain_xml("readonly-media", dom_uuid, Path(td) / "a.qcow2")
            media = (
                "<disk type='file' device='floppy' snapshot='no'><readonly/>"
                f"<source file='{td}/media'/><target dev='fda' bus='fdc'/></disk>"
            )
            dom = self.conn.defineXML(base.replace("</devices>", media + "</devices>"))
            info = snapshots_mod.create_snapshot(TEST_URI, dom_uuid, "safe")["snapshot"]
            self.assertTrue(info["canRevert"], msg=info)
            original = dom.XMLDesc(libvirt.VIR_DOMAIN_XML_INACTIVE)
            writable = original.replace("<readonly/>", "")
            self.assertNotEqual(writable, original)
            for action in ("create", "revert"):
                with self.subTest(action=action):
                    proxy = mock.MagicMock(wraps=dom)
                    proxy.XMLDesc.side_effect = [original, writable]
                    with mock.patch.object(snapshots_mod, "_lookup_domain_by_uuid", return_value=proxy):
                        with self.assertRaises(BackendError) as blocked:
                            if action == "create":
                                snapshots_mod.create_snapshot(TEST_URI, dom_uuid, "changed")
                            else:
                                snapshots_mod.revert_snapshot(TEST_URI, dom_uuid, "safe", info["fingerprint"])
                    expected = "CONFIG_CHANGED" if action == "create" else "SNAPSHOT_UNSUPPORTED"
                    self.assertEqual(blocked.exception.code, expected)
                    proxy.snapshotCreateXML.assert_not_called()
                    proxy.revertToSnapshot.assert_not_called()

            # A change inside snapshotCreateXML is visible only in the returned metadata.
            proxy = mock.MagicMock(wraps=dom)
            created_xml = dom.snapshotLookupByName("safe", 0).getXMLDesc(0)
            created = mock.MagicMock()
            created.getXMLDesc.return_value = created_xml.replace("<readonly/>", "")
            proxy.snapshotCreateXML.return_value = created
            with mock.patch.object(snapshots_mod, "_lookup_domain_by_uuid", return_value=proxy):
                with self.assertRaisesRegex(BackendError, "fda") as failed:
                    snapshots_mod.create_snapshot(TEST_URI, dom_uuid, "changed")
            self.assertEqual(failed.exception.code, "SNAPSHOT_VERIFICATION_FAILED")

    def test_concurrent_activation_and_replacement_during_numchildren_aborted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "race-snap.qcow2"
            disk.write_bytes(b"disk")
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.defineXML(_rich_domain_xml("race-snap-vm", dom_uuid, disk))

            c1 = handle_request(
                {
                    "action": "snapshot_create",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "s1", "description": "orig"},
                },
                allow_test_uri=True,
            )
            self.assertTrue(c1["ok"], msg=c1)
            fp1 = c1["data"]["snapshot"]["fingerprint"]

            # Scenario A: VM starts concurrently DURING numChildren() verification before Revert
            real_dom = self.conn.lookupByUUIDString(dom_uuid)
            real_snap = real_dom.snapshotLookupByName("s1", 0)
            started_during_check = False

            def start_vm_on_num_children(_flags: int = 0) -> int:
                nonlocal started_during_check
                if not started_during_check:
                    started_during_check = True
                    real_dom.create()
                return real_snap.numChildren(0)

            racing_snap_a = mock.MagicMock(
                wraps=real_snap,
                getName=mock.MagicMock(return_value="s1"),
                getXMLDesc=mock.MagicMock(side_effect=real_snap.getXMLDesc),
                numChildren=mock.MagicMock(side_effect=start_vm_on_num_children),
                isCurrent=mock.MagicMock(return_value=True),
            )
            orig_lookup = real_dom.snapshotLookupByName
            lookup_calls = {"n": 0}

            def lookup_a(name: str, flags: int = 0):
                lookup_calls["n"] += 1
                return racing_snap_a if lookup_calls["n"] == 1 else orig_lookup(name, flags)

            proxy_dom_a = mock.MagicMock(
                wraps=real_dom,
                name=mock.MagicMock(return_value="race-snap-vm"),
                state=mock.MagicMock(side_effect=real_dom.state),
                isPersistent=mock.MagicMock(side_effect=real_dom.isPersistent),
                XMLDesc=mock.MagicMock(side_effect=real_dom.XMLDesc),
                snapshotLookupByName=mock.MagicMock(side_effect=lookup_a),
            )
            with mock.patch.object(snapshots_mod, "_lookup_domain_by_uuid", return_value=proxy_dom_a):
                rev_resp = handle_request(
                    {
                        "action": "snapshot_revert",
                        "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "s1", "fingerprint": fp1},
                    },
                    allow_test_uri=True,
                )
            self.assertFalse(rev_resp["ok"])
            self.assertEqual(rev_resp["error"]["code"], "INVALID_STATE")
            self.assertTrue(real_dom.isActive())

            # Stop VM again for Scenario B: snapshot replaced DURING numChildren() verification before Delete
            real_dom.destroy()
            replaced_during_check = False

            def replace_snap_on_num_children(_flags: int = 0) -> int:
                nonlocal replaced_during_check
                if not replaced_during_check:
                    replaced_during_check = True
                    real_dom.snapshotLookupByName("s1", 0).delete(0)
                    real_dom.snapshotCreateXML(
                        "<domainsnapshot><name>s1</name><description>replaced</description>"
                        "<memory snapshot='no'/><disks><disk name='vda' snapshot='internal'/></disks></domainsnapshot>",
                        0,
                    )
                return 0

            fresh_real_snap = real_dom.snapshotLookupByName("s1", 0)
            racing_snap_b = mock.MagicMock(
                wraps=fresh_real_snap,
                getName=mock.MagicMock(return_value="s1"),
                getXMLDesc=mock.MagicMock(return_value=fresh_real_snap.getXMLDesc(0)),
                numChildren=mock.MagicMock(side_effect=replace_snap_on_num_children),
                isCurrent=mock.MagicMock(return_value=True),
            )
            lookup_calls_b = {"n": 0}

            def lookup_b(name: str, flags: int = 0):
                lookup_calls_b["n"] += 1
                return racing_snap_b if lookup_calls_b["n"] == 1 else orig_lookup(name, flags)

            proxy_dom_b = mock.MagicMock(
                wraps=real_dom,
                name=mock.MagicMock(return_value="race-snap-vm"),
                state=mock.MagicMock(side_effect=real_dom.state),
                isPersistent=mock.MagicMock(side_effect=real_dom.isPersistent),
                XMLDesc=mock.MagicMock(side_effect=real_dom.XMLDesc),
                snapshotLookupByName=mock.MagicMock(side_effect=lookup_b),
            )
            with mock.patch.object(snapshots_mod, "_lookup_domain_by_uuid", return_value=proxy_dom_b):
                del_resp = handle_request(
                    {
                        "action": "snapshot_delete",
                        "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "s1", "fingerprint": fp1},
                    },
                    allow_test_uri=True,
                )
            self.assertFalse(del_resp["ok"])
            self.assertEqual(del_resp["error"]["code"], "SNAPSHOT_CHANGED")
            # Replacement snapshot must still exist!
            self.assertIn("replaced", real_dom.snapshotLookupByName("s1", 0).getXMLDesc(0))

    def test_incomplete_two_disk_snapshot_blocks_revert_and_missing_disk_fails_post_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk_a = Path(td) / "a.qcow2"
            disk_b = Path(td) / "b.qcow2"
            disk_a.write_bytes(b"a")
            disk_b.write_bytes(b"b")
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            two_disk_xml = f"""<domain type='test'>
  <name>two-disk-vm</name>
  <uuid>{dom_uuid}</uuid>
  <memory unit='MiB'>512</memory>
  <vcpu>2</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{disk_a}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <disk type='file' device='disk' snapshot='no'>
      <driver name='qemu' type='qcow2'/>
      <source file='{disk_b}'/>
      <target dev='vdb' bus='virtio'/>
    </disk>
  </devices>
</domain>"""
            self.conn.defineXML(two_disk_xml)
            dom = self.conn.lookupByUUIDString(dom_uuid)

            # 1. Existing snapshot created directly via libvirt on domain where vdb has snapshot='no'
            dom.snapshotCreateXML("<domainsnapshot><name>partial</name></domainsnapshot>", 0)
            listed = handle_request(
                {"action": "snapshot_list", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            snap_info = listed["data"]["snapshots"][0]
            self.assertFalse(snap_info["canRevert"])
            self.assertIn("vdb", snap_info["revertBlockedReason"])
            # Safe offline leaf snapshot remains deletable
            self.assertTrue(snap_info["canDelete"])

            rev_resp = handle_request(
                {
                    "action": "snapshot_revert",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "name": "partial",
                        "fingerprint": snap_info["fingerprint"],
                    },
                },
                allow_test_uri=True,
            )
            self.assertFalse(rev_resp["ok"])
            self.assertEqual(rev_resp["error"]["code"], "SNAPSHOT_UNSUPPORTED")

            del_resp = handle_request(
                {
                    "action": "snapshot_delete",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "name": "partial",
                        "fingerprint": snap_info["fingerprint"],
                    },
                },
                allow_test_uri=True,
            )
            self.assertTrue(del_resp["ok"], msg=del_resp)

            # 2. Post-creation XML missing vdb entirely on a normal two-disk domain must fail verification
            clean_two_disk_xml = two_disk_xml.replace(" snapshot='no'", "")
            self.conn.defineXML(clean_two_disk_xml)
            dom = self.conn.lookupByUUIDString(dom_uuid)
            fake_created = mock.MagicMock()
            fake_created.getName.return_value = "missing-vdb"
            fake_created.getXMLDesc.return_value = (
                "<domainsnapshot><name>missing-vdb</name><state>shutoff</state>"
                "<disks><disk name='vda' snapshot='internal'/></disks></domainsnapshot>"
            )
            proxy_dom = mock.MagicMock(
                wraps=dom,
                name=mock.MagicMock(return_value="two-disk-vm"),
                state=mock.MagicMock(return_value=(5, 0)),
                isPersistent=mock.MagicMock(return_value=True),
                XMLDesc=mock.MagicMock(side_effect=dom.XMLDesc),
                snapshotLookupByName=mock.MagicMock(side_effect=libvirt.libvirtError("not found")),
                snapshotCreateXML=mock.MagicMock(return_value=fake_created),
            )
            with mock.patch.object(snapshots_mod, "_lookup_domain_by_uuid", return_value=proxy_dom):
                bad_create = handle_request(
                    {"action": "snapshot_create", "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "missing-vdb"}},
                    allow_test_uri=True,
                )
            self.assertFalse(bad_create["ok"])
            self.assertEqual(bad_create["error"]["code"], "SNAPSHOT_VERIFICATION_FAILED")

    def test_snapshot_delete_enforces_offline_support_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "del-offline.qcow2"
            disk.write_bytes(b"disk")
            dom_uuid = str(uuid.uuid4())
            self._created_uuids.append(dom_uuid)
            self.conn.defineXML(_rich_domain_xml("del-offline-vm", dom_uuid, disk))

            c_off = handle_request(
                {"action": "snapshot_create", "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "off-del"}},
                allow_test_uri=True,
            )
            off_fp = c_off["data"]["snapshot"]["fingerprint"]
            dom = self.conn.lookupByUUIDString(dom_uuid)

            # 1. Running VM cannot delete snapshots
            dom.create()
            listed_run = handle_request(
                {"action": "snapshot_list", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            self.assertFalse(listed_run["data"]["snapshots"][0]["canDelete"])
            del_run = handle_request(
                {
                    "action": "snapshot_delete",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "off-del", "fingerprint": off_fp},
                },
                allow_test_uri=True,
            )
            self.assertFalse(del_run["ok"])
            self.assertEqual(del_run["error"]["code"], "INVALID_STATE")

            # 2. Running-state snapshot cannot be deleted even after VM stops
            dom.snapshotCreateXML("<domainsnapshot><name>live-del</name></domainsnapshot>", 0)
            dom.destroy()
            listed_off = handle_request(
                {"action": "snapshot_list", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            by_name = {s["name"]: s for s in listed_off["data"]["snapshots"]}
            self.assertFalse(by_name["live-del"]["canDelete"])
            del_live_snap = handle_request(
                {
                    "action": "snapshot_delete",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "name": "live-del",
                        "fingerprint": by_name["live-del"]["fingerprint"],
                    },
                },
                allow_test_uri=True,
            )
            self.assertFalse(del_live_snap["ok"])
            self.assertEqual(del_live_snap["error"]["code"], "SNAPSHOT_UNSUPPORTED")

            # 3. Managed-save conflict blocks delete with HAS_MANAGED_SAVE
            with mock.patch.object(snapshots_mod, "_check_managed_save", return_value=(True, None)):
                del_ms = handle_request(
                    {
                        "action": "snapshot_delete",
                        "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "off-del", "fingerprint": off_fp},
                    },
                    allow_test_uri=True,
                )
            self.assertFalse(del_ms["ok"])
            self.assertEqual(del_ms["error"]["code"], "HAS_MANAGED_SAVE")


if __name__ == "__main__":
    unittest.main()
