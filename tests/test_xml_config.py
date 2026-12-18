"""Phase 3.0 XML mutation foundation, rollback, fixture preservation & snapshot-disk drift tests."""

from __future__ import annotations

import tempfile
import unittest
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

import libvirt  # type: ignore[import-not-found]

import backend.snapshots as snapshots_mod
import backend.xml_config as xml_mod
from backend.main import handle_request
from backend.mock_data import build_mock_domain_details
from backend.validation import TEST_URI, BackendError

XML_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures" / "xml"


class _NonClosingConnProxy:
    def __init__(self, real_conn: libvirt.virConnect) -> None:
        self._real = real_conn

    def close(self) -> int:
        return 0

    def __getattr__(self, name: str):
        return getattr(self._real, name)


class XmlFixturesPreservationTests(unittest.TestCase):
    def test_uefi_tpm_and_qemu_namespaces_preserved_across_mutation(self) -> None:
        xml_text = (XML_FIXTURES_DIR / "uefi_tpm_q35.xml").read_text(encoding="utf-8")
        root, namespaces = xml_mod.parse_domain_xml(xml_text)
        self.assertIn("qemu", namespaces)
        self.assertIn("libosinfo", namespaces)

        # Mutate vcpu only; unrelated XML, namespaces, UEFI, TPM, and qemu:commandline must survive
        vcpu_el = root.find("vcpu")
        self.assertIsNotNone(vcpu_el)
        vcpu_el.text = "6"
        out_xml = xml_mod.serialize_domain_xml(root, namespaces)

        self.assertIn("xmlns:qemu=", out_xml)
        self.assertIn("<qemu:commandline>", out_xml)
        self.assertIn("<qemu:arg", out_xml)
        self.assertIn("libosinfo:os", out_xml)

        reparsed = ET.fromstring(out_xml)
        self.assertEqual(reparsed.findtext("vcpu"), "6")
        self.assertEqual(reparsed.find("os").attrib.get("firmware"), "efi")
        self.assertEqual(reparsed.find("./os/loader").attrib.get("type"), "pflash")
        self.assertIn("uefi-tpm-demo_VARS.fd", reparsed.findtext("./os/nvram") or "")
        self.assertEqual(reparsed.find("./devices/tpm").attrib.get("model"), "tpm-crb")

    def test_pci_passthrough_hostdev_and_iommu_preserved(self) -> None:
        xml_text = (XML_FIXTURES_DIR / "pci_passthrough.xml").read_text(encoding="utf-8")
        root, namespaces = xml_mod.parse_domain_xml(xml_text)

        mem_el = root.find("memory")
        mem_el.text = "16384"
        out_xml = xml_mod.serialize_domain_xml(root, namespaces)
        reparsed = ET.fromstring(out_xml)

        hostdevs = reparsed.findall("./devices/hostdev")
        self.assertEqual(len(hostdevs), 2)
        self.assertEqual(reparsed.find("cpu").attrib.get("mode"), "host-passthrough")
        self.assertEqual(reparsed.find("./features/kvm/hidden").attrib.get("state"), "on")
        self.assertEqual(reparsed.find("./devices/iommu").attrib.get("model"), "intel")

    def test_multi_disk_and_multi_nic_exact_targeting_never_assumes_vda(self) -> None:
        xml_text = (XML_FIXTURES_DIR / "multi_disk_mixed.xml").read_text(encoding="utf-8")
        root, namespaces = xml_mod.parse_domain_xml(xml_text)

        disks = xml_mod.extract_disks_config(root)
        self.assertEqual([d["target"] for d in disks], ["vda", "sda", "sdb", "sdc"])
        self.assertEqual(disks[2]["sourceKind"], "volume")
        self.assertEqual(disks[2]["pool"], "vms")
        self.assertEqual(disks[2]["volume"], "extra-scsi.qcow2")
        self.assertFalse(disks[3]["writable"])

        # Relink ONLY SATA disk 'sda', verifying vda, volume sdb, and cdrom sdc remain untouched
        sda_el = xml_mod.find_disk_element(root, "sda")
        sda_el.find("source").set("file", "/mnt/data/new-sata.img")

        # Update ONLY NIC #2 by exact MAC address
        nic2 = xml_mod.find_interface_element(root, "52:54:00:AA:00:02")
        nic2.find("source").set("bridge", "br1")

        out_xml = xml_mod.serialize_domain_xml(root, namespaces)
        reparsed, _ = xml_mod.parse_domain_xml(out_xml)
        after_disks = {d["target"]: d for d in xml_mod.extract_disks_config(reparsed)}
        self.assertEqual(after_disks["vda"]["source"], "/var/lib/libvirt/images/root.qcow2")
        self.assertEqual(after_disks["sda"]["source"], "/mnt/data/new-sata.img")
        self.assertEqual(after_disks["sdb"]["source"], "vms/extra-scsi.qcow2")
        self.assertEqual(after_disks["sdc"]["source"], "/var/lib/libvirt/images/installer.iso")

        after_nics = {n["mac"]: n for n in xml_mod.extract_interfaces_config(reparsed)}
        self.assertEqual(after_nics["52:54:00:aa:00:01"]["source"], "default")
        self.assertEqual(after_nics["52:54:00:aa:00:02"]["source"], "br1")

        # Missing targets raise DEVICE_NOT_FOUND
        with self.assertRaises(BackendError) as ctx1:
            xml_mod.find_disk_element(reparsed, "vdz")
        self.assertEqual(ctx1.exception.code, "DEVICE_NOT_FOUND")
        with self.assertRaises(BackendError) as ctx2:
            xml_mod.find_interface_element(reparsed, "52:54:00:ff:ff:ff")
        self.assertEqual(ctx2.exception.code, "DEVICE_NOT_FOUND")


class XmlMutationPipelineAndSnapshotDriftTests(unittest.TestCase):
    def setUp(self) -> None:
        libvirt.registerErrorHandler(lambda _c, _e: None, None)
        self.conn = libvirt.open(TEST_URI)
        self._created_uuids: list[str] = []
        self.proxy = _NonClosingConnProxy(self.conn)
        self.p1 = mock.patch.object(
            xml_mod,
            "open_connection",
            side_effect=lambda uri, require_write=False: (self.proxy, "rw", None),
        )
        self.p2 = mock.patch.object(
            snapshots_mod,
            "open_connection",
            side_effect=lambda uri, require_write=False: (self.proxy, "rw", None),
        )
        self.p1.start()
        self.p2.start()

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
        self.conn.close()

    def _define_test_domain(self, name: str, disks_xml: str) -> tuple[str, libvirt.virDomain]:
        dom_uuid = str(uuid.uuid4())
        self._created_uuids.append(dom_uuid)
        xml = f"""<domain type='test'>
  <name>{name}</name>
  <uuid>{dom_uuid}</uuid>
  <memory unit='MiB'>1024</memory>
  <vcpu>2</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    {disks_xml}
    <interface type='network'>
      <mac address='52:54:00:cc:dd:ee'/>
      <source network='default'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>"""
        self.conn.defineXML(xml)
        return dom_uuid, self.conn.lookupByUUIDString(dom_uuid)

    def test_domain_config_inspect_and_safe_mutation_with_fingerprint_and_verify(self) -> None:
        dom_uuid, dom = self._define_test_domain(
            "cfg-vm",
            "<disk type='file' device='disk'><driver name='qemu' type='qcow2'/>"
            "<source file='/tmp/cfg-a.qcow2'/><target dev='vda' bus='virtio'/></disk>",
        )

        insp = handle_request(
            {"action": "domain_config_inspect", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
            allow_test_uri=True,
        )
        self.assertTrue(insp["ok"], msg=insp)
        fp = insp["data"]["configFingerprint"]
        self.assertEqual(len(fp), 64)
        self.assertEqual(insp["data"]["hardware"]["vcpusMax"], 2)
        self.assertEqual(insp["data"]["disks"][0]["target"], "vda")

        # Valid mutation updates vcpu -> 4 and passes verification
        def set_vcpu_4(root: ET.Element) -> None:
            root.find("vcpu").text = "4"

        def verify_vcpu_4(defined_xml: str) -> str | None:
            r = ET.fromstring(defined_xml)
            return None if r.findtext("vcpu") == "4" else "vcpu was not updated"

        res = xml_mod.mutate_inactive_domain_xml(
            self.proxy,
            dom,
            libvirt,
            expected_fingerprint=fp,
            mutator_fn=set_vcpu_4,
            verify_fn=verify_vcpu_4,
        )
        self.assertNotEqual(res["newFingerprint"], fp)
        self.assertEqual(ET.fromstring(dom.XMLDesc(libvirt.VIR_DOMAIN_XML_INACTIVE)).findtext("vcpu"), "4")

        # Reusing stale fingerprint must fail with CONFIG_CHANGED
        with self.assertRaises(BackendError) as ctx:
            xml_mod.mutate_inactive_domain_xml(
                self.proxy,
                dom,
                libvirt,
                expected_fingerprint=fp,
                mutator_fn=lambda r: setattr(r.find("vcpu"), "text", "8"),
                verify_fn=lambda _x: None,
            )
        self.assertEqual(ctx.exception.code, "CONFIG_CHANGED")
        self.assertEqual(ET.fromstring(dom.XMLDesc(libvirt.VIR_DOMAIN_XML_INACTIVE)).findtext("vcpu"), "4")

    def test_failed_verification_rolls_back_cleanly_and_skips_if_externally_modified(self) -> None:
        dom_uuid, dom = self._define_test_domain(
            "rollback-vm",
            "<disk type='file' device='disk'><driver name='qemu' type='qcow2'/>"
            "<source file='/tmp/rb.qcow2'/><target dev='vda' bus='virtio'/></disk>",
        )
        orig_xml = xml_mod.read_inactive_domain_xml(dom, libvirt)
        orig_fp = xml_mod.compute_config_fingerprint(dom_uuid, orig_xml)

        # Case 1: verify_fn fails with no external changes -> rolls back to vcpu=2
        with self.assertRaises(BackendError) as ctx1:
            xml_mod.mutate_inactive_domain_xml(
                self.proxy,
                dom,
                libvirt,
                expected_fingerprint=orig_fp,
                mutator_fn=lambda r: setattr(r.find("vcpu"), "text", "6"),
                verify_fn=lambda _x: "simulated verification failure",
            )
        self.assertEqual(ctx1.exception.code, "VERIFICATION_FAILED_ROLLED_BACK")
        restored_xml = xml_mod.read_inactive_domain_xml(dom, libvirt)
        self.assertEqual(ET.fromstring(restored_xml).findtext("vcpu"), "2")
        self.assertEqual(xml_mod.compute_config_fingerprint(dom_uuid, restored_xml), orig_fp)

        # Case 2: Another client modifies XML (vcpu=10) while verify_fn runs ->
        # rollback MUST skip and NEVER overwrite the newer external config!
        def verify_with_external_edit(defined_xml: str) -> str | None:
            ext_root, ext_ns = xml_mod.parse_domain_xml(defined_xml)
            ext_root.find("vcpu").text = "10"
            self.conn.defineXML(xml_mod.serialize_domain_xml(ext_root, ext_ns))
            return "verification failed after external edit"

        with self.assertRaises(BackendError) as ctx2:
            xml_mod.mutate_inactive_domain_xml(
                self.proxy,
                dom,
                libvirt,
                expected_fingerprint=orig_fp,
                mutator_fn=lambda r: setattr(r.find("vcpu"), "text", "6"),
                verify_fn=verify_with_external_edit,
            )
        self.assertEqual(ctx2.exception.code, "ROLLBACK_SKIPPED_EXTERNAL_CHANGE")
        # External client's vcpu=10 MUST be preserved!
        after_xml = xml_mod.read_inactive_domain_xml(dom, libvirt)
        self.assertEqual(ET.fromstring(after_xml).findtext("vcpu"), "10")

    def test_snapshot_disk_conflict_blocks_disk_mutation(self) -> None:
        dom_uuid, dom = self._define_test_domain(
            "snap-conflict-vm",
            "<disk type='file' device='disk'><driver name='qemu' type='qcow2'/>"
            "<source file='/tmp/sc-a.qcow2'/><target dev='vda' bus='virtio'/></disk>",
        )
        c1 = handle_request(
            {"action": "snapshot_create", "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "snap-1"}},
            allow_test_uri=True,
        )
        self.assertTrue(c1["ok"], msg=c1)
        fp = xml_mod.compute_config_fingerprint(dom_uuid, xml_mod.read_inactive_domain_xml(dom, libvirt))

        with self.assertRaises(BackendError) as ctx:
            xml_mod.mutate_inactive_domain_xml(
                self.proxy,
                dom,
                libvirt,
                expected_fingerprint=fp,
                precheck_fn=lambda d, _r, _x: xml_mod.check_snapshot_disk_conflict(d, libvirt, "vda"),
                mutator_fn=lambda r: xml_mod.find_disk_element(r, "vda").find("source").set("file", "/tmp/sc-b.qcow2"),
                verify_fn=lambda _x: None,
            )
        self.assertEqual(ctx.exception.code, "SNAPSHOT_CONFLICT")

    def test_detaching_excluded_disk_cannot_make_incomplete_snapshot_revertible(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk_a = Path(td) / "a.qcow2"
            disk_b = Path(td) / "b.qcow2"
            disk_a.write_bytes(b"a")
            disk_b.write_bytes(b"b")
            dom_uuid, dom = self._define_test_domain(
                "detach-vdb-vm",
                f"<disk type='file' device='disk'><driver name='qemu' type='qcow2'/>"
                f"<source file='{disk_a}'/><target dev='vda' bus='virtio'/></disk>"
                f"<disk type='file' device='disk' snapshot='no'><driver name='qemu' type='qcow2'/>"
                f"<source file='{disk_b}'/><target dev='vdb' bus='virtio'/></disk>",
            )
            # 1. Create partial snapshot excluding vdb
            dom.snapshotCreateXML("<domainsnapshot><name>partial-vdb</name></domainsnapshot>", 0)

            # 2. Detach vdb from current persistent domain XML
            root, ns = xml_mod.parse_domain_xml(xml_mod.read_inactive_domain_xml(dom, libvirt))
            vdb_el = xml_mod.find_disk_element(root, "vdb")
            root.find("devices").remove(vdb_el)
            self.conn.defineXML(xml_mod.serialize_domain_xml(root, ns))

            # 3. Refresh snapshots: Revert MUST STILL be blocked (must not reattach vdb!)
            listed = handle_request(
                {"action": "snapshot_list", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            snap_info = listed["data"]["snapshots"][0]
            self.assertFalse(snap_info["canRevert"])
            self.assertIn("vdb", snap_info["revertBlockedReason"])

            rev = handle_request(
                {
                    "action": "snapshot_revert",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "name": "partial-vdb",
                        "fingerprint": snap_info["fingerprint"],
                    },
                },
                allow_test_uri=True,
            )
            self.assertFalse(rev["ok"])
            # vdb must NOT have been reattached!
            after_disks = [d["target"] for d in xml_mod.extract_disks_config(ET.fromstring(dom.XMLDesc(0)))]
            self.assertEqual(after_disks, ["vda"])

    def test_relinked_disk_source_blocks_snapshot_revert_with_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk_orig = Path(td) / "orig.qcow2"
            disk_new = Path(td) / "relinked.qcow2"
            disk_orig.write_bytes(b"orig")
            disk_new.write_bytes(b"new")
            dom_uuid, dom = self._define_test_domain(
                "relink-snap-vm",
                f"<disk type='file' device='disk'><driver name='qemu' type='qcow2'/>"
                f"<source file='{disk_orig}'/><target dev='vda' bus='virtio'/></disk>",
            )
            c1 = handle_request(
                {"action": "snapshot_create", "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "before-relink"}},
                allow_test_uri=True,
            )
            self.assertTrue(c1["ok"], msg=c1)
            snap_fp = c1["data"]["snapshot"]["fingerprint"]

            # Externally relink vda to a different disk file
            root, ns = xml_mod.parse_domain_xml(xml_mod.read_inactive_domain_xml(dom, libvirt))
            xml_mod.find_disk_element(root, "vda").find("source").set("file", str(disk_new))
            self.conn.defineXML(xml_mod.serialize_domain_xml(root, ns))

            # Snapshot list & revert MUST detect source mismatch and block revert
            listed = handle_request(
                {"action": "snapshot_list", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            snap_info = listed["data"]["snapshots"][0]
            self.assertFalse(snap_info["canRevert"])
            self.assertEqual(snap_info["revertBlockedCode"], "SNAPSHOT_DISK_MISMATCH")

            rev = handle_request(
                {
                    "action": "snapshot_revert",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "name": "before-relink",
                        "fingerprint": snap_fp,
                    },
                },
                allow_test_uri=True,
            )
            self.assertFalse(rev["ok"])
            self.assertEqual(rev["error"]["code"], "SNAPSHOT_DISK_MISMATCH")
            # Current disk source must still be disk_new (revert did NOT silently restore disk_orig)
            cur_vda = xml_mod.find_disk_element(ET.fromstring(dom.XMLDesc(0)), "vda")
            self.assertEqual(cur_vda.find("source").attrib.get("file"), str(disk_new))

    def test_mock_paused_vm_disables_offline_snapshot_operations(self) -> None:
        paused = build_mock_domain_details("550e8400-e29b-41d4-a716-446655440000", "fedora-qa", "paused")
        self.assertFalse(paused["snapshots"]["canCreate"])
        for snap in paused["snapshots"]["snapshots"]:
            self.assertFalse(snap["canRevert"])
            self.assertFalse(snap["canDelete"])

    def test_require_secure_xml_refuses_redacted_fallback_on_operation_denied(self) -> None:
        class _FakeLibvirtError(Exception):
            def __init__(self, code: int) -> None:
                super().__init__("operation denied")
                self._code = code

            def get_error_code(self) -> int:
                return self._code

        class _FakeLibvirt:
            libvirtError = _FakeLibvirtError
            VIR_DOMAIN_XML_INACTIVE = 2
            VIR_DOMAIN_XML_SECURE = 1
            VIR_ERR_NO_SUPPORT = 3
            VIR_ERR_OPERATION_DENIED = 41
            VIR_ERR_AUTH_FAILED = 45

        class _FakeDom:
            def isPersistent(self) -> int:
                return 1

            def name(self) -> str:
                return "secure-vm"

            def UUIDString(self) -> str:
                return "550e8400-e29b-41d4-a716-446655440000"

            def XMLDesc(self, flags: int) -> str:
                if flags & _FakeLibvirt.VIR_DOMAIN_XML_SECURE:
                    raise _FakeLibvirtError(_FakeLibvirt.VIR_ERR_OPERATION_DENIED)
                return "<domain><name>secure-vm</name></domain>"

        # Read-only inspection allows redacted fallback and reports secureXmlAvailable=False
        xml_ro, secure_used = xml_mod.read_inactive_domain_xml_with_meta(
            _FakeDom(), _FakeLibvirt, require_secure=False
        )
        self.assertFalse(secure_used)
        self.assertIn("secure-vm", xml_ro)

        # Mutation path MUST refuse redacted fallback on BOTH OPERATION_DENIED and VIR_ERR_NO_SUPPORT
        with self.assertRaises(BackendError) as ctx:
            xml_mod.read_inactive_domain_xml(_FakeDom(), _FakeLibvirt, require_secure=True)
        self.assertEqual(ctx.exception.code, "XML_SECURE_REQUIRED")

        class _NoSupportDom(_FakeDom):
            def XMLDesc(self, flags: int) -> str:
                if flags & _FakeLibvirt.VIR_DOMAIN_XML_SECURE:
                    raise _FakeLibvirtError(_FakeLibvirt.VIR_ERR_NO_SUPPORT)
                return "<domain><name>secure-vm</name><devices><graphics type='vnc'/></devices></domain>"

        xml_ro_ns, secure_used_ns = xml_mod.read_inactive_domain_xml_with_meta(
            _NoSupportDom(), _FakeLibvirt, require_secure=False
        )
        self.assertFalse(secure_used_ns)
        self.assertIn("secure-vm", xml_ro_ns)

        with self.assertRaises(BackendError) as ctx_ns:
            xml_mod.read_inactive_domain_xml(_NoSupportDom(), _FakeLibvirt, require_secure=True)
        self.assertEqual(ctx_ns.exception.code, "XML_SECURE_REQUIRED")

    def test_external_edit_before_first_readback_skips_rollback_and_preserves_external_vcpu(self) -> None:
        dom_uuid, dom = self._define_test_domain(
            "pre-readback-race-vm",
            "<disk type='file' device='disk'><driver name='qemu' type='qcow2'/>"
            "<source file='/tmp/pr-race.qcow2'/><target dev='vda' bus='virtio'/></disk>",
        )
        orig_fp = xml_mod.compute_config_fingerprint(dom_uuid, xml_mod.read_inactive_domain_xml(dom, libvirt))

        # Wrap conn so immediately after plugin defines vcpu=4, an external client defines vcpu=10
        # BEFORE mutate_inactive_domain_xml's very first post-define read-back!
        real_conn = self.conn

        class _RacingConn:
            def __init__(self) -> None:
                self.raced = False

            def defineXMLFlags(self, xml_text: str, flags: int) -> Any:
                d = real_conn.defineXMLFlags(xml_text, flags)
                if not self.raced:
                    self.raced = True
                    ext_root, ext_ns = xml_mod.parse_domain_xml(xml_text)
                    ext_root.find("vcpu").text = "10"
                    real_conn.defineXML(xml_mod.serialize_domain_xml(ext_root, ext_ns))
                return d

            def defineXML(self, xml_text: str) -> Any:
                return real_conn.defineXML(xml_text)

        with self.assertRaises(BackendError) as ctx:
            xml_mod.mutate_inactive_domain_xml(
                _RacingConn(),
                dom,
                libvirt,
                expected_fingerprint=orig_fp,
                mutator_fn=lambda r: setattr(r.find("vcpu"), "text", "4"),
                verify_fn=lambda x: None if ET.fromstring(x).findtext("vcpu") == "4" else "expected vcpu 4",
            )
        self.assertEqual(ctx.exception.code, "ROLLBACK_SKIPPED_EXTERNAL_CHANGE")
        # External client's vcpu=10 MUST NOT be rolled back to 2!
        self.assertEqual(ET.fromstring(xml_mod.read_inactive_domain_xml(dom, libvirt)).findtext("vcpu"), "10")

    def test_post_define_read_failure_returns_config_applied_unverified_without_blind_rollback(self) -> None:
        dom_uuid, dom = self._define_test_domain(
            "unverified-read-vm",
            "<disk type='file' device='disk'><driver name='qemu' type='qcow2'/>"
            "<source file='/tmp/unv.qcow2'/><target dev='vda' bus='virtio'/></disk>",
        )
        orig_fp = xml_mod.compute_config_fingerprint(dom_uuid, xml_mod.read_inactive_domain_xml(dom, libvirt))
        real_conn = self.conn

        class _FailingReadDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def isPersistent(self) -> int:
                return self._inner.isPersistent()

            def name(self) -> str:
                return self._inner.name()

            def UUIDString(self) -> str:
                return self._inner.UUIDString()

            def XMLDesc(self, _flags: int) -> str:
                raise RuntimeError("transient connection drop after define")

        class _ConnReturningUnreadableDom:
            def defineXMLFlags(self, xml_text: str, flags: int) -> Any:
                defined = real_conn.defineXMLFlags(xml_text, flags)
                return _FailingReadDom(defined)

            def defineXML(self, xml_text: str) -> Any:
                return real_conn.defineXML(xml_text)

        with self.assertRaises(BackendError) as ctx:
            xml_mod.mutate_inactive_domain_xml(
                _ConnReturningUnreadableDom(),
                dom,
                libvirt,
                expected_fingerprint=orig_fp,
                mutator_fn=lambda r: setattr(r.find("vcpu"), "text", "4"),
                verify_fn=lambda _x: None,
            )
        self.assertEqual(ctx.exception.code, "CONFIG_APPLIED_UNVERIFIED")
        self.assertTrue(ctx.exception.details.get("recoveryRequired"))
        self.assertEqual(ctx.exception.details.get("previousFingerprint"), orig_fp)
        # No blind rollback occurred: defined vcpu=4 remains until operator reconciles
        self.assertEqual(ET.fromstring(xml_mod.read_inactive_domain_xml(dom, libvirt)).findtext("vcpu"), "4")

    def test_network_unix_socket_change_and_ambiguous_network_source_detected(self) -> None:
        dom_uuid, dom = self._define_test_domain(
            "nbd-socket-vm",
            "<disk type='network' device='disk'><driver name='qemu' type='raw'/>"
            "<source protocol='nbd' name='export0'><host transport='unix' socket='/tmp/nbd-a.sock'/></source>"
            "<target dev='vda' bus='virtio'/></disk>",
        )
        c1 = handle_request(
            {"action": "snapshot_create", "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "nbd-snap"}},
            allow_test_uri=True,
        )
        self.assertTrue(c1["ok"], msg=c1)
        snap_fp = c1["data"]["snapshot"]["fingerprint"]

        # Mutate NBD Unix socket path from /tmp/nbd-a.sock -> /tmp/nbd-b.sock
        root, ns = xml_mod.parse_domain_xml(xml_mod.read_inactive_domain_xml(dom, libvirt))
        xml_mod.find_disk_element(root, "vda").find("./source/host").set("socket", "/tmp/nbd-b.sock")
        self.conn.defineXML(xml_mod.serialize_domain_xml(root, ns))

        listed = handle_request(
            {"action": "snapshot_list", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
            allow_test_uri=True,
        )
        snap_info = listed["data"]["snapshots"][0]
        self.assertFalse(snap_info["canRevert"])
        self.assertEqual(snap_info["revertBlockedCode"], "SNAPSHOT_DISK_MISMATCH")

        rev = handle_request(
            {
                "action": "snapshot_revert",
                "params": {
                    "uri": TEST_URI,
                    "uuid": dom_uuid,
                    "name": "nbd-snap",
                    "fingerprint": snap_fp,
                },
            },
            allow_test_uri=True,
        )
        self.assertFalse(rev["ok"])
        self.assertEqual(rev["error"]["code"], "SNAPSHOT_DISK_MISMATCH")
        cur_sock = xml_mod.find_disk_element(ET.fromstring(dom.XMLDesc(0)), "vda").find("./source/host").attrib.get("socket")
        self.assertEqual(cur_sock, "/tmp/nbd-b.sock")

        # Ambiguous network source (unix transport missing socket path) must fail closed
        amb_xml = (
            "<domain><devices><disk type='network' device='disk'>"
            "<source protocol='nbd'><host transport='unix'/></source>"
            "<target dev='vda' bus='virtio'/></disk></devices></domain>"
        )
        mismatches = xml_mod.compare_domain_disks_to_snapshot(amb_xml, amb_xml)
        self.assertTrue(mismatches)
        self.assertIn("ambiguous network source", mismatches[0].lower())

    def test_incomplete_snapshot_metadata_fails_closed_in_disk_conflict_check(self) -> None:
        cases = [
            ("empty-domain", "<domainsnapshot><name>s1</name><domain/></domainsnapshot>"),
            (
                "uuid-only-domain",
                "<domainsnapshot><name>s2</name><domain><uuid>550e8400-e29b-41d4-a716-446655440000</uuid></domain></domainsnapshot>",
            ),
            (
                "disk-missing-target",
                "<domainsnapshot><name>s3</name><domain><devices>"
                "<disk type='file' device='disk'><source file='/tmp/x.qcow2'/></disk>"
                "</devices></domain></domainsnapshot>",
            ),
        ]
        for label, sxml in cases:
            with self.subTest(case=label):
                class _Snap:
                    def getName(self) -> str:
                        return label

                    def getXMLDesc(self, _flags: int) -> str:
                        return sxml

                class _Dom:
                    def listAllSnapshots(self, _flags: int) -> list[Any]:
                        return [_Snap()]

                with self.assertRaises(BackendError) as ctx:
                    xml_mod.check_snapshot_disk_conflict(_Dom(), libvirt, "vda")
                self.assertEqual(ctx.exception.code, "DEPENDENCY_CHECK_FAILED")

    def test_namespace_reserved_prefix_and_attribute_value_only_edge_cases(self) -> None:
        # 1. Reserved prefix xmlns:ns0 must fail cleanly with XML_UNSUPPORTED_NAMESPACE (no ValueError)
        ns0_xml = (
            "<domain type='test' xmlns:ns0='http://example.com/reserved'>"
            "<name>ns0-vm</name><uuid>550e8400-e29b-41d4-a716-446655440099</uuid>"
            "<vcpu>2</vcpu><metadata><ns0:tag>x</ns0:tag></metadata></domain>"
        )
        root_ns0, ns_ns0 = xml_mod.parse_domain_xml(ns0_xml)
        with self.assertRaises(BackendError) as ctx_ns0:
            xml_mod.serialize_domain_xml(root_ns0, ns_ns0)
        self.assertEqual(ctx_ns0.exception.code, "XML_UNSUPPORTED_NAMESPACE")

        # 2. Root-level namespace used ONLY in an attribute value must be preserved across vCPU mutation
        root_attr_xml = (
            "<domain type='test' xmlns:custom='http://example.com/custom'>"
            "<name>attr-ns-vm</name><uuid>550e8400-e29b-41d4-a716-446655440098</uuid>"
            "<vcpu>2</vcpu><metadata><entry ref='custom:profile'/></metadata></domain>"
        )
        root_attr, ns_attr = xml_mod.parse_domain_xml(root_attr_xml)
        root_attr.find("vcpu").text = "4"
        out_attr = xml_mod.serialize_domain_xml(root_attr, ns_attr)
        self.assertIn('xmlns:custom="http://example.com/custom"', out_attr)
        self.assertIn('ref="custom:profile"', out_attr)
        self.assertEqual(ET.fromstring(out_attr).findtext("vcpu"), "4")

        # 3. Nested attribute-value-only namespace that ElementTree drops must be rejected before define
        nested_attr_xml = (
            "<domain type='test'>"
            "<name>nested-attr-ns</name><uuid>550e8400-e29b-41d4-a716-446655440097</uuid>"
            "<vcpu>2</vcpu>"
            "<metadata><entry xmlns:nested='http://example.com/nested' ref='nested:val'/></metadata>"
            "</domain>"
        )
        root_nested, ns_nested = xml_mod.parse_domain_xml(nested_attr_xml)
        with self.assertRaises(BackendError) as ctx_nested:
            xml_mod.serialize_domain_xml(root_nested, ns_nested)
        self.assertEqual(ctx_nested.exception.code, "XML_UNSUPPORTED_NAMESPACE")

    def test_disk_comparison_detects_network_driver_and_missing_embedded_domain(self) -> None:
        cur_xml = (
            "<domain><devices>"
            "<disk type='network' device='disk'><driver name='qemu' type='raw'/>"
            "<source protocol='rbd' name='pool/img-b'><host name='10.0.0.1' port='6789'/></source>"
            "<target dev='vda' bus='virtio'/></disk>"
            "</devices></domain>"
        )
        snap_xml = (
            "<domain><devices>"
            "<disk type='network' device='disk'><driver name='qemu' type='raw'/>"
            "<source protocol='rbd' name='pool/img-a'><host name='10.0.0.1' port='6789'/></source>"
            "<target dev='vda' bus='virtio'/></disk>"
            "</devices></domain>"
        )
        mismatches = xml_mod.compare_domain_disks_to_snapshot(cur_xml, snap_xml)
        self.assertEqual(len(mismatches), 1)
        self.assertIn("source changed", mismatches[0])

        # Missing embedded <domain> in snapshot XML must fail closed for Revert
        from backend import snapshots as snap_mod

        class _NoDomainSnap:
            def getName(self) -> str:
                return "no-dom"

            def getXMLDesc(self, _flags: int) -> str:
                return (
                    "<domainsnapshot><name>no-dom</name><state>shutoff</state>"
                    "<creationTime>1700000000</creationTime>"
                    "<disks><disk name='vda' snapshot='internal'/></disks></domainsnapshot>"
                )

            def isCurrent(self, _flags: int) -> int:
                return 0

            def numChildren(self, _flags: int) -> int:
                return 0

        info = snap_mod._serialize_snapshot(
            _NoDomainSnap(),
            domain_uuid="550e8400-e29b-41d4-a716-446655440000",
            persistent=True,
            domain_state="shutoff",
            current_domain_xml=cur_xml,
            writable_targets=["vda"],
        )
        self.assertFalse(info["canRevert"])
        self.assertEqual(info["revertBlockedCode"], "SNAPSHOT_DISK_MISMATCH")


        shutoff = build_mock_domain_details("550e8400-e29b-41d4-a716-446655440000", "debian-lab", "shutoff")
        self.assertTrue(shutoff["snapshots"]["canCreate"])
        self.assertTrue(shutoff["snapshots"]["snapshots"][0]["canRevert"])
        self.assertTrue(shutoff["snapshots"]["snapshots"][0]["canDelete"])


if __name__ == "__main__":
    unittest.main()
