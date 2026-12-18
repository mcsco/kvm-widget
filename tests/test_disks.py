"""Phase 3.3 multi-disk relinking and Wayland file-picker tests."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
import uuid as uuid_mod
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from unittest import mock

import libvirt  # type: ignore[import-not-found]

from backend import disks as disks_mod
from backend import xml_config as xml_mod
from backend.main import handle_request
from backend.validation import BackendError, TEST_URI
from backend.xml_config import find_disk_element, read_inactive_domain_xml

REPO_ROOT = Path(__file__).resolve().parent.parent


def _create_image(path: Path, fmt: str = "qcow2", size: str = "1M", backing: Path | None = None, backing_fmt: str | None = None) -> Path:
    cmd = ["qemu-img", "create", "-f", fmt]
    if backing is not None:
        cmd.extend(["-b", str(backing)])
        if backing_fmt is not None:
            cmd.extend(["-F", backing_fmt])
    cmd.extend([str(path), size])
    subprocess.run(cmd, check=True, capture_output=True)
    return path


class MultiDiskRelinkTests(unittest.TestCase):
    def setUp(self) -> None:
        libvirt.registerErrorHandler(lambda _ctx, _err: None, None)
        self.conn = libvirt.open(TEST_URI)
        self._created: list[str] = []
        self._restore_default_test_domain()

    def tearDown(self) -> None:
        for name in reversed(self._created):
            try:
                dom = self.conn.lookupByName(name)
                try:
                    for snap in dom.listAllSnapshots(0):
                        snap.delete(0)
                except libvirt.libvirtError:
                    pass
                try:
                    if dom.hasManagedSaveImage(0):
                        dom.managedSaveRemove(0)
                except libvirt.libvirtError:
                    pass
                if dom.isActive():
                    dom.destroy()
                if dom.isPersistent():
                    dom.undefine()
            except libvirt.libvirtError:
                pass
        self._restore_default_test_domain()
        try:
            self.conn.close()
        except Exception:
            pass

    def _restore_default_test_domain(self) -> None:
        try:
            dom = self.conn.lookupByName("test")
            if not dom.isActive():
                dom.create()
        except libvirt.libvirtError:
            pass

    def _define_multi_disk_vm(
        self,
        name: str,
        *,
        vda_path: Path,
        sda_path: Path,
        sdb_path: Path,
        start: bool = False,
    ) -> tuple[str, Any]:
        dom_uuid = str(uuid_mod.uuid4())
        xml = f"""
<domain type='test' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
  <name>{name}</name>
  <uuid>{dom_uuid}</uuid>
  <memory unit='KiB'>1048576</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static'>2</vcpu>
  <os>
    <type arch='x86_64'>hvm</type>
    <boot dev='hd'/>
  </os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{vda_path}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw'/>
      <source file='{sda_path}'/>
      <target dev='sda' bus='sata'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{sdb_path}'/>
      <target dev='sdb' bus='scsi'/>
    </disk>
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <source file='/tmp/installer.iso'/>
      <target dev='sdc' bus='sata'/>
      <readonly/>
    </disk>
    <tpm model='tpm-crb'>
      <backend type='emulator' version='2.0'/>
    </tpm>
  </devices>
</domain>
""".strip()
        dom = self.conn.defineXML(xml)
        self._created.append(name)
        if start:
            dom.create()
        return dom_uuid, dom

    def test_multi_disk_relink_targets_exact_device_preserves_other_disks_and_both_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda_old = _create_image(root / "sda-old.raw", "raw")
            sda_new = _create_image(root / "sda-new.raw", "raw")
            sdb_missing = root / "moved-away-sdb.qcow2"  # intentionally absent!
            sdb_new = _create_image(root / "sdb-new.qcow2", "qcow2")

            sda_old_mode = sda_old.stat().st_mode
            sda_new_mode = sda_new.stat().st_mode

            dom_uuid, dom = self._define_multi_disk_vm(
                "relink-multi-vm",
                vda_path=vda,
                sda_path=sda_old,
                sdb_path=sdb_missing,
            )

            # domain_details reports sourceExists=False for missing sdb and relinkable=False for cdrom sdc
            det = handle_request(
                {"action": "domain_details", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
                allow_test_uri=True,
            )
            self.assertTrue(det["ok"], msg=det)
            by_dev = {d["target"]: d for d in det["data"]["disks"]}
            self.assertTrue(by_dev["vda"]["sourceExists"])
            self.assertTrue(by_dev["vda"]["relinkable"])
            self.assertFalse(by_dev["sdb"]["sourceExists"])
            self.assertTrue(by_dev["sdb"]["relinkable"])
            self.assertFalse(by_dev["sdc"]["relinkable"])

            # 1. Inspect & relink SATA raw disk 'sda' (NOT vda!)
            plan = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sda", "newPath": str(sda_new)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(plan["ok"], msg=plan)
            pdata = plan["data"]
            self.assertTrue(pdata["canProceed"], msg=pdata)
            self.assertEqual(pdata["detectedFormat"], "raw")
            self.assertEqual(pdata["originalSource"], str(sda_old))
            self.assertTrue(pdata["originalExists"])

            applied = handle_request(
                {
                    "action": "domain_disk_relink",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "target": "sda",
                        "newPath": pdata["newPathCanonical"],
                        "expectedOriginalSource": pdata["originalSource"],
                        "configFingerprint": pdata["configFingerprint"],
                        "planFingerprint": pdata["planFingerprint"],
                    },
                },
                allow_test_uri=True,
            )
            self.assertTrue(applied["ok"], msg=applied)

            # Verify ONLY sda changed; vda, sdb, sdc, TPM untouched; both files intact with unchanged perms!
            after_xml = read_inactive_domain_xml(dom, libvirt)
            after_root = ET.fromstring(after_xml)
            self.assertEqual(find_disk_element(after_root, "sda").find("source").attrib["file"], str(sda_new.resolve()))
            self.assertEqual(find_disk_element(after_root, "vda").find("source").attrib["file"], str(vda))
            self.assertEqual(find_disk_element(after_root, "sdb").find("source").attrib["file"], str(sdb_missing))
            self.assertIsNotNone(after_root.find("./devices/tpm"))
            self.assertTrue(sda_old.exists())
            self.assertTrue(sda_new.exists())
            self.assertEqual(sda_old.stat().st_mode, sda_old_mode)
            self.assertEqual(sda_new.stat().st_mode, sda_new_mode)

            # 2. Relink missing SCSI qcow2 disk 'sdb' to recovered sdb_new
            plan2 = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sdb", "newPath": str(sdb_new)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(plan2["ok"], msg=plan2)
            self.assertTrue(plan2["data"]["canProceed"])
            self.assertFalse(plan2["data"]["originalExists"])

            applied2 = handle_request(
                {
                    "action": "domain_disk_relink",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "target": "sdb",
                        "newPath": plan2["data"]["newPathCanonical"],
                        "expectedOriginalSource": plan2["data"]["originalSource"],
                        "configFingerprint": plan2["data"]["configFingerprint"],
                        "planFingerprint": plan2["data"]["planFingerprint"],
                    },
                },
                allow_test_uri=True,
            )
            self.assertTrue(applied2["ok"], msg=applied2)
            after_root2 = ET.fromstring(read_inactive_domain_xml(dom, libvirt))
            self.assertEqual(find_disk_element(after_root2, "sdb").find("source").attrib["file"], str(sdb_new.resolve()))

            # 3. Readonly CDROM 'sdc' rejected with DISK_NOT_RELINKABLE
            bad_cd = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sdc", "newPath": str(sda_new)},
                },
                allow_test_uri=True,
            )
            self.assertFalse(bad_cd["ok"])
            self.assertEqual(bad_cd["error"]["code"], "DISK_NOT_RELINKABLE")

    def test_offline_managed_save_snapshot_and_peer_exclusivity_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            sdb = _create_image(root / "sdb.qcow2", "qcow2")
            repl = _create_image(root / "repl.qcow2", "qcow2")
            peer_disk = _create_image(root / "peer.qcow2", "qcow2")

            # 1. Running VM blocked
            dom_uuid, dom = self._define_multi_disk_vm("relink-guard-vm", vda_path=vda, sda_path=sda, sdb_path=sdb, start=True)
            p_run = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(repl)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_run["ok"])
            self.assertFalse(p_run["data"]["canProceed"])
            self.assertTrue(any("Shut down" in b for b in p_run["data"]["blockers"]))

            # 2. Managed-save VM blocked
            dom.managedSave(0)
            p_ms = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(repl)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_ms["ok"])
            self.assertFalse(p_ms["data"]["canProceed"])
            self.assertTrue(any("managed-save" in b.lower() for b in p_ms["data"]["blockers"]))
            dom.managedSaveRemove(0)

            # 3. Snapshot conflict blocked
            snap_c = handle_request(
                {"action": "snapshot_create", "params": {"uri": TEST_URI, "uuid": dom_uuid, "name": "s1"}},
                allow_test_uri=True,
            )
            self.assertTrue(snap_c["ok"], msg=snap_c)
            p_snap = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(repl)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_snap["ok"])
            self.assertFalse(p_snap["data"]["canProceed"])
            self.assertTrue(any("snapshot" in b.lower() for b in p_snap["data"]["blockers"]))
            dom.snapshotLookupByName("s1", 0).delete(0)

            # 4. Peer domain exclusivity: define peer VM referencing peer_disk -> relinking to peer_disk blocked!
            self._define_multi_disk_vm("relink-peer-vm", vda_path=peer_disk, sda_path=sda, sdb_path=sdb)
            p_peer = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(peer_disk)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_peer["ok"])
            self.assertFalse(p_peer["data"]["canProceed"])
            self.assertTrue(any("already attached" in b.lower() for b in p_peer["data"]["blockers"]))

    def test_image_format_mismatch_backing_chain_plan_changed_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            sdb = _create_image(root / "sdb.qcow2", "qcow2")
            wrong_fmt_raw = _create_image(root / "wrong.raw", "raw")
            vmdk_img = _create_image(root / "unsupported.vmdk", "vmdk")
            base = _create_image(root / "base.qcow2", "qcow2")
            overlay = _create_image(root / "overlay.qcow2", "qcow2", backing=base, backing_fmt="qcow2")

            dom_uuid, dom = self._define_multi_disk_vm("relink-img-vm", vda_path=vda, sda_path=sda, sdb_path=sdb)

            # 1. Format mismatch (raw image for qcow2 disk) blocked
            p_fmt = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(wrong_fmt_raw)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_fmt["ok"])
            self.assertFalse(p_fmt["data"]["canProceed"])
            self.assertTrue(any("format" in b.lower() for b in p_fmt["data"]["blockers"]))

            # 2. Unsupported format (vmdk) blocked
            p_vmdk = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(vmdk_img)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_vmdk["ok"])
            self.assertFalse(p_vmdk["data"]["canProceed"])
            self.assertTrue(any("vmdk" in b.lower() for b in p_vmdk["data"]["blockers"]))

            # 3. Valid local backing chain discloses backing file in plan & warnings
            p_ovl = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(overlay)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_ovl["ok"], msg=p_ovl)
            self.assertTrue(p_ovl["data"]["canProceed"], msg=p_ovl)
            self.assertEqual(p_ovl["data"]["backingChain"], [str(base.resolve())])
            self.assertTrue(any("backing" in w.lower() for w in p_ovl["data"]["warnings"]))

            # 4. Tampered planFingerprint rejected with PLAN_CHANGED
            r_tamper = handle_request(
                {
                    "action": "domain_disk_relink",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "target": "vda",
                        "newPath": p_ovl["data"]["newPathCanonical"],
                        "expectedOriginalSource": p_ovl["data"]["originalSource"],
                        "configFingerprint": p_ovl["data"]["configFingerprint"],
                        "planFingerprint": "f" * 64,
                    },
                },
                allow_test_uri=True,
            )
            self.assertFalse(r_tamper["ok"])
            self.assertEqual(r_tamper["error"]["code"], "PLAN_CHANGED")

            # 5. Missing backing file rejected cleanly
            base.unlink()
            p_broken = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(overlay)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_broken["ok"])
            self.assertFalse(p_broken["data"]["canProceed"])

            # 6. Simulated verification failure triggers safe rollback preserving XML and BOTH files
            good_repl = _create_image(root / "good-repl.qcow2", "qcow2")
            p_good = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(good_repl)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_good["data"]["canProceed"])

            orig_mutate = disks_mod.mutate_inactive_domain_xml

            def _mutate_with_failing_verify(conn: Any, d: Any, lv: Any, **kwargs: Any) -> dict[str, Any]:
                kwargs["verify_fn"] = lambda _x: "simulated post-define disk verify failure"
                return orig_mutate(conn, d, lv, **kwargs)

            with mock.patch.object(disks_mod, "mutate_inactive_domain_xml", side_effect=_mutate_with_failing_verify):
                with self.assertRaises(BackendError) as ctx:
                    disks_mod.relink_domain_disk(
                        TEST_URI,
                        dom_uuid,
                        target_dev="vda",
                        new_path=p_good["data"]["newPathCanonical"],
                        expected_original_source=p_good["data"]["originalSource"],
                        expected_config_fingerprint=p_good["data"]["configFingerprint"],
                        expected_plan_fingerprint=p_good["data"]["planFingerprint"],
                    )
            self.assertEqual(ctx.exception.code, "VERIFICATION_FAILED_ROLLED_BACK")
            # Original XML restored and BOTH image files untouched
            restored = ET.fromstring(read_inactive_domain_xml(dom, libvirt))
            self.assertEqual(find_disk_element(restored, "vda").find("source").attrib["file"], str(vda))
            self.assertTrue(vda.exists())
            self.assertTrue(good_repl.exists())

    def test_qt6_production_vm_details_relink_and_wayland_yielding_focus_wiring(self) -> None:
        # Verify Wayland KeyboardPanel yieldingFocus wiring & argv-only file picker invocation
        panel_src = (REPO_ROOT / "KvmPanel.qml").read_text(encoding="utf-8")
        widget_src = (REPO_ROOT / "BarWidget.qml").read_text(encoding="utf-8")
        self.assertIn("yielding: root.yieldingFocus || root.filePickerActive", panel_src)
        self.assertIn('"zenity",', widget_src)
        self.assertIn('"--file-selection",', widget_src)
        self.assertIn("filePickerActive = true", widget_src)
        self.assertIn("root.filePickerActive = false", widget_src)

        qml6 = shutil.which("qml6")
        if qml6 is None:
            self.skipTest("qml6 is not installed")

        with tempfile.TemporaryDirectory() as td:
            stub_root = Path(td)
            commons_dir = stub_root / "qs" / "Commons"
            ui_dir = stub_root / "qs" / "Ui"
            commons_dir.mkdir(parents=True)
            ui_dir.mkdir(parents=True)

            (commons_dir / "qmldir").write_text("module qs.Commons\nsingleton Style 1.0 Style.qml\n", encoding="utf-8")
            (commons_dir / "Style.qml").write_text(
                """
pragma Singleton
import QtQuick
QtObject {
  readonly property var spacing: ({ xxs: 2, xs: 4, sm: 6, md: 8, lg: 12 })
  readonly property var font: ({ caption: 11, bodySmall: 12, body: 13, title: 15, iconLarge: 20 })
  readonly property int cornerRadius: 4
  readonly property int normalBorderWidth: 1
  readonly property color normalFill: "#222222"
  readonly property color hoverFill: "#333333"
  readonly property color selectedFill: "#444444"
  readonly property color normalBorderColor: "#555555"
  readonly property color hoverBorderColor: "#777777"
  function space(v) { return v }
}
""".strip(),
                encoding="utf-8",
            )
            (ui_dir / "qmldir").write_text("module qs.Ui\nPanelToolTip 1.0 PanelToolTip.qml\n", encoding="utf-8")
            (ui_dir / "PanelToolTip.qml").write_text(
                "import QtQuick\nItem { property string text: '' }\n",
                encoding="utf-8",
            )

            comp_dir = (REPO_ROOT / "components").as_uri()
            driver_path = stub_root / "test_prod_relink.qml"
            driver_path.write_text(
                f"""
import QtQuick
import "{comp_dir}" as Prod

Item {{
  width: 380
  height: 700

  QtObject {{
    id: mockStrings
    function t(k) {{ return k }}
  }}

  Prod.VmDetails {{
    id: prodDetails
    width: 360
    detailsData: null
    statsData: null
    snapshotData: null
    loading: false
    errorText: ""
    strings: mockStrings
    fontFamily: "sans-serif"
    foreground: "#ffffff"
    secondaryColor: "#aaaaaa"
    accentColor: "#55aaff"
    warningColor: "#ffaa00"
    urgentColor: "#ff4444"
    mutationsAllowed: true
    actionBusy: false
    filePickerAvailable: true
    pickedDiskSelection: null
    domainUuid: "550e8400-e29b-41d4-a716-446655440000"
    domainName: "relink-ui-vm"
  }}

  Component.onCompleted: {{
    prodDetails.detailsData = {{
      uuid: prodDetails.domainUuid,
      name: "relink-ui-vm",
      state: "shutoff",
      persistent: true,
      autostart: false,
      vcpus: 2,
      currentMemoryMiB: 2048,
      maxMemoryMiB: 2048,
      firmware: "bios",
      tpm: {{ present: false }},
      disks: [
        {{ target: "vda", bus: "virtio", device: "disk", type: "file", driverType: "qcow2", source: "/var/lib/libvirt/images/a.qcow2", sourceExists: true, relinkable: true, readonly: false }},
        {{ target: "sda", bus: "sata", device: "disk", type: "file", driverType: "raw", source: "/mnt/old/b.raw", sourceExists: false, relinkable: true, readonly: false }},
        {{ target: "sdc", bus: "sata", device: "cdrom", type: "file", driverType: "raw", source: "/tmp/a.iso", sourceExists: true, relinkable: false, readonly: true }}
      ],
      interfaces: [],
      ipStatus: "inactive",
      ipAddresses: [],
      persistentHardware: null,
      liveHardware: null
    }}

    // Simulate Wayland file picker returning a chosen file for 'sda'
    prodDetails.pickedDiskSelection = {{
      uuid: prodDetails.domainUuid,
      name: "relink-ui-vm",
      target: "sda",
      path: "/mnt/new/b.raw",
      seq: 1
    }}

    var targetSet = prodDetails.relinkTarget === "sda"
    console.log("QML_RELINK_PROD:" + JSON.stringify({{ targetSet: targetSet }}))
    Qt.quit()
  }}
}}
""".strip(),
                encoding="utf-8",
            )

            env = os.environ.copy()
            env["QT_QPA_PLATFORM"] = "offscreen"
            env["QT_FORCE_STDERR_LOGGING"] = "1"
            proc = subprocess.run(
                [qml6, "-I", str(stub_root), str(driver_path)],
                capture_output=True,
                text=True,
                timeout=15,
                env=env,
            )

        self.assertEqual(proc.returncode, 0, msg=f"qml6 failed:\n{proc.stderr}")
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        line = next((l for l in combined.splitlines() if "QML_RELINK_PROD:" in l), None)
        self.assertIsNotNone(line, msg=combined)
        res = json.loads(line.split("QML_RELINK_PROD:", 1)[1])
        self.assertTrue(res["targetSet"])

    def test_finding1_exclusivity_blocks_peer_backing_hardlink_ext_datafile_and_pool_volume(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            sdb = _create_image(root / "sdb.qcow2", "qcow2")

            shared_base = _create_image(root / "shared_base.qcow2", "qcow2")
            peer_overlay = _create_image(root / "peer_overlay.qcow2", "qcow2", backing=shared_base, backing_fmt="qcow2")
            peer_raw = _create_image(root / "peer_raw.raw", "raw")
            peer_writable = _create_image(root / "peer_writable.qcow2", "qcow2")
            hardlink_peer = root / "hardlink_to_peer.qcow2"
            os.link(peer_writable, hardlink_peer)

            # Create qcow2 with external data-file
            ext_data_raw = root / "ext_data.raw"
            ext_holder = root / "ext_holder.qcow2"
            subprocess.run(
                ["qemu-img", "create", "-f", "qcow2", "-o", f"data_file={ext_data_raw}", str(ext_holder), "1M"],
                check=True,
                capture_output=True,
            )

            dom_uuid, _dom = self._define_multi_disk_vm("relink-f1-target", vda_path=vda, sda_path=sda, sdb_path=sdb)
            # Peer VM mounts: peer_overlay (backed by shared_base), peer_raw, peer_writable, plus ext_holder
            peer_uuid = str(uuid_mod.uuid4())
            peer_xml = f"""
<domain type='test'>
  <name>relink-f1-peer</name>
  <uuid>{peer_uuid}</uuid>
  <memory unit='MiB'>1024</memory>
  <currentMemory unit='MiB'>1024</currentMemory>
  <vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{peer_overlay}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{peer_writable}'/>
      <target dev='vdb' bus='virtio'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{ext_holder}'/>
      <target dev='vdc' bus='virtio'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw'/>
      <source file='{peer_raw}'/>
      <target dev='sda' bus='sata'/>
    </disk>
  </devices>
</domain>
""".strip()
            self.conn.defineXML(peer_xml)
            self._created.append("relink-f1-peer")

            # (a) Replacement image is the backing file of a peer VM's qcow2 overlay -> blocked
            p_base = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(shared_base)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_base["ok"])
            self.assertFalse(p_base["data"]["canProceed"])
            self.assertTrue(any("backing image" in b.lower() for b in p_base["data"]["blockers"]))

            # (b) Replacement image is a hard link to another VM's writable disk -> blocked
            p_hl = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(hardlink_peer)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_hl["ok"])
            self.assertFalse(p_hl["data"]["canProceed"])
            self.assertTrue(any("already attached" in b.lower() for b in p_hl["data"]["blockers"]))

            # (c) Replacement image itself has an external qcow2 data-file -> rejected
            p_ext_repl = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(ext_holder)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_ext_repl["ok"])
            self.assertFalse(p_ext_repl["data"]["canProceed"])
            self.assertTrue(any("external qcow2 data file" in b.lower() for b in p_ext_repl["data"]["blockers"]))
            with self.assertRaises(BackendError) as ctx_ext:
                disks_mod.inspect_replacement_image(str(ext_holder), expected_driver_type="qcow2")
            self.assertEqual(ctx_ext.exception.code, "UNSUPPORTED_IMAGE_DATA_FILE")

            # (d) Replacement raw image IS a peer VM's qcow2 external data-file -> blocked
            p_ext_peer = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sda", "newPath": str(ext_data_raw)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_ext_peer["ok"])
            self.assertFalse(p_ext_peer["data"]["canProceed"])
            self.assertTrue(any("external qcow2 data file" in b.lower() for b in p_ext_peer["data"]["blockers"]))

            # (e) Pool-backed volume on peer VM resolving to replacement image -> blocked
            vol_disk = _create_image(root / "pool_vol.qcow2", "qcow2")
            vol_peer_uuid = str(uuid_mod.uuid4())
            vol_peer_xml = f"""
<domain type='test'>
  <name>relink-f1-volpeer</name>
  <uuid>{vol_peer_uuid}</uuid>
  <memory unit='MiB'>512</memory>
  <currentMemory unit='MiB'>512</currentMemory>
  <vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <disk type='volume' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source pool='mock-pool' volume='pool_vol.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
  </devices>
</domain>
""".strip()
            self.conn.defineXML(vol_peer_xml)
            self._created.append("relink-f1-volpeer")

            fake_vol = mock.Mock()
            fake_vol.path.return_value = str(vol_disk)
            fake_pool = mock.Mock()
            fake_pool.storageVolLookupByName.return_value = fake_vol

            real_open = disks_mod.open_connection

            def _wrapped_open(uri: str, *, require_write: bool = False):
                c, st, err = real_open(uri, require_write=require_write)
                if c is not None:
                    orig_lookup = c.storagePoolLookupByName

                    class _PoolProxy:
                        def __getattr__(self, item: str) -> Any:
                            return getattr(c, item)

                        def storagePoolLookupByName(self, pname: str) -> Any:
                            if pname == "mock-pool":
                                return fake_pool
                            return orig_lookup(pname)

                    return _PoolProxy(), st, err
                return c, st, err

            with mock.patch.object(disks_mod, "open_connection", side_effect=_wrapped_open):
                p_vol = handle_request(
                    {
                        "action": "domain_disk_relink_inspect",
                        "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(vol_disk)},
                    },
                    allow_test_uri=True,
                )
            self.assertTrue(p_vol["ok"])
            self.assertFalse(p_vol["data"]["canProceed"])
            self.assertTrue(any("already attached" in b.lower() for b in p_vol["data"]["blockers"]))

            # Unresolvable pool volume on peer fails closed (DEPENDENCY_CHECK_FAILED blocker)
            clean_disk = _create_image(root / "unrelated_clean.qcow2", "qcow2")
            p_unres = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(clean_disk)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_unres["ok"])
            self.assertFalse(p_unres["data"]["canProceed"])
            self.assertTrue(any("mock-pool/pool_vol.qcow2" in b for b in p_unres["data"]["blockers"]))

    def test_finding2_explicit_backing_store_xml_rejected_on_inspect_and_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            old_base = _create_image(root / "old-base.qcow2", "qcow2")
            old_ov = _create_image(root / "old-overlay.qcow2", "qcow2", backing=old_base, backing_fmt="qcow2")
            new_base = _create_image(root / "new-base.qcow2", "qcow2")
            new_ov = _create_image(root / "new-overlay.qcow2", "qcow2", backing=new_base, backing_fmt="qcow2")

            dom_uuid = str(uuid_mod.uuid4())
            xml_bs = f"""
<domain type='test'>
  <name>relink-f2-bs</name>
  <uuid>{dom_uuid}</uuid>
  <memory unit='MiB'>1024</memory>
  <currentMemory unit='MiB'>1024</currentMemory>
  <vcpu>2</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{old_ov}'/>
      <backingStore type='file'>
        <format type='qcow2'/>
        <source file='{old_base}'/>
        <backingStore/>
      </backingStore>
      <target dev='vda' bus='virtio'/>
    </disk>
  </devices>
</domain>
""".strip()
            self.conn.defineXML(xml_bs)
            self._created.append("relink-f2-bs")

            resp_insp = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(new_ov)},
                },
                allow_test_uri=True,
            )
            self.assertFalse(resp_insp["ok"])
            self.assertEqual(resp_insp["error"]["code"], "UNSUPPORTED_BACKING_STORE_XML")

            # Direct commit call also rejects explicit <backingStore>
            resp_commit = handle_request(
                {
                    "action": "domain_disk_relink",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "target": "vda",
                        "newPath": str(new_ov),
                        "expectedOriginalSource": str(old_ov),
                        "configFingerprint": "a" * 64,
                        "planFingerprint": "b" * 64,
                    },
                },
                allow_test_uri=True,
            )
            self.assertFalse(resp_commit["ok"])
            self.assertIn(resp_commit["error"]["code"], ("UNSUPPORTED_BACKING_STORE_XML", "CONFIG_CHANGED"))

    def test_finding3_concurrent_start_and_external_vcpu_edit_during_final_inspection_aborted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            sdb = _create_image(root / "sdb.qcow2", "qcow2")
            repl = _create_image(root / "repl.qcow2", "qcow2")

            # (a) VM starts while Step 4a expensive inspection runs -> Step 4c aborts with INVALID_STATE
            dom_uuid_a, dom_a = self._define_multi_disk_vm("relink-f3-start", vda_path=vda, sda_path=sda, sdb_path=sdb)
            plan_a = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid_a, "target": "vda", "newPath": str(repl)},
                },
                allow_test_uri=True,
            )["data"]
            self.assertTrue(plan_a["canProceed"])

            real_excl = disks_mod._check_replacement_exclusivity
            started_once = {"done": False}

            def _start_during_inspect(conn, libvirt_mod, **kwargs):
                real_excl(conn, libvirt_mod, **kwargs)
                if not started_once["done"]:
                    started_once["done"] = True
                    conn.lookupByUUIDString(dom_uuid_a).create()

            with mock.patch.object(disks_mod, "_check_replacement_exclusivity", side_effect=_start_during_inspect):
                res_a = handle_request(
                    {
                        "action": "domain_disk_relink",
                        "params": {
                            "uri": TEST_URI,
                            "uuid": dom_uuid_a,
                            "target": "vda",
                            "newPath": str(repl),
                            "expectedOriginalSource": plan_a["originalSource"],
                            "configFingerprint": plan_a["configFingerprint"],
                            "planFingerprint": plan_a["planFingerprint"],
                        },
                    },
                    allow_test_uri=True,
                )
            self.assertFalse(res_a["ok"])
            self.assertEqual(res_a["error"]["code"], "INVALID_STATE")
            after_a = ET.fromstring(read_inactive_domain_xml(dom_a, libvirt))
            self.assertEqual(find_disk_element(after_a, "vda").find("source").attrib["file"], str(vda))
            dom_a.destroy()

            # (b) External vCPU edit (2 -> 3) occurs during Step 4a image inspection -> Step 4b aborts with CONFIG_CHANGED
            dom_uuid_b, dom_b = self._define_multi_disk_vm("relink-f3-vcpu", vda_path=vda, sda_path=sda, sdb_path=sdb)
            plan_b = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid_b, "target": "vda", "newPath": str(repl)},
                },
                allow_test_uri=True,
            )["data"]
            self.assertTrue(plan_b["canProceed"])

            real_insp = disks_mod.inspect_replacement_image
            call_count = {"n": 0}

            def _edit_vcpu_on_recheck(path_str, **kwargs):
                res = real_insp(path_str, **kwargs)
                call_count["n"] += 1
                if call_count["n"] == 2:
                    # Simulate external client updating vCPUs 2 -> 3 during Step 4a inspection
                    cur_xml = read_inactive_domain_xml(dom_b, libvirt)
                    croot = ET.fromstring(cur_xml)
                    vcpu_el = croot.find("vcpu")
                    assert vcpu_el is not None and vcpu_el.text == "2"
                    vcpu_el.text = "3"
                    updated_xml = ET.tostring(croot, encoding="unicode")
                    assert updated_xml != cur_xml
                    self.conn.defineXML(updated_xml)
                return res

            with mock.patch.object(disks_mod, "inspect_replacement_image", side_effect=_edit_vcpu_on_recheck):
                res_b = handle_request(
                    {
                        "action": "domain_disk_relink",
                        "params": {
                            "uri": TEST_URI,
                            "uuid": dom_uuid_b,
                            "target": "vda",
                            "newPath": str(repl),
                            "expectedOriginalSource": plan_b["originalSource"],
                            "configFingerprint": plan_b["configFingerprint"],
                            "planFingerprint": plan_b["planFingerprint"],
                        },
                    },
                    allow_test_uri=True,
                )
            self.assertEqual(call_count["n"], 2)
            self.assertFalse(res_b["ok"])
            self.assertEqual(res_b["error"]["code"], "CONFIG_CHANGED")
            after_b = ET.fromstring(read_inactive_domain_xml(dom_b, libvirt))
            self.assertEqual(after_b.find("vcpu").text.strip(), "3")
            self.assertEqual(find_disk_element(after_b, "vda").find("source").attrib["file"], str(vda))

    def test_finding4_plan_fingerprint_changes_when_image_replaced_in_place_at_same_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            sdb = _create_image(root / "sdb.qcow2", "qcow2")
            candidate = _create_image(root / "candidate.qcow2", "qcow2", size="1M")
            other_base = _create_image(root / "other_base.qcow2", "qcow2", size="4M")

            dom_uuid, dom = self._define_multi_disk_vm("relink-f4-fp", vda_path=vda, sda_path=sda, sdb_path=sdb)

            plan1 = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(candidate)},
                },
                allow_test_uri=True,
            )["data"]
            self.assertTrue(plan1["canProceed"])
            self.assertEqual(plan1["backingChain"], [])

            # Replace candidate.qcow2 AT THE SAME PATH with a 4 MiB overlay backed by other_base
            candidate.unlink()
            _create_image(candidate, "qcow2", size="4M", backing=other_base, backing_fmt="qcow2")

            plan2 = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(candidate)},
                },
                allow_test_uri=True,
            )["data"]
            self.assertTrue(plan2["canProceed"])
            self.assertEqual(len(plan2["backingChain"]), 1)
            self.assertNotEqual(plan1["planFingerprint"], plan2["planFingerprint"])

            # Submitting original confirmation fingerprint MUST fail with PLAN_CHANGED
            res_stale = handle_request(
                {
                    "action": "domain_disk_relink",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "target": "vda",
                        "newPath": str(candidate),
                        "expectedOriginalSource": plan1["originalSource"],
                        "configFingerprint": plan1["configFingerprint"],
                        "planFingerprint": plan1["planFingerprint"],
                    },
                },
                allow_test_uri=True,
            )
            self.assertFalse(res_stale["ok"])
            self.assertEqual(res_stale["error"]["code"], "PLAN_CHANGED")
            after = ET.fromstring(read_inactive_domain_xml(dom, libvirt))
            self.assertEqual(find_disk_element(after, "vda").find("source").attrib["file"], str(vda))

    def test_finding5_step_by_step_inspection_rejects_non_local_uri_before_following_and_detects_cycles(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            img_a = _create_image(root / "img_a.qcow2", "qcow2")
            img_b = _create_image(root / "img_b.qcow2", "qcow2")

            # (a) Non-local backing URI rejected BEFORE qemu-img is invoked again, and --backing-chain is never used
            invocations: list[list[str]] = []

            def _fake_run_uri(cmd: list[str], **_kwargs: Any) -> Any:
                invocations.append(list(cmd))
                payload = {
                    "filename": str(img_a),
                    "format": "qcow2",
                    "virtual-size": 1048576,
                    "actual-size": 196608,
                    "backing-filename": "http://example.com/remote-base.qcow2",
                    "backing-filename-format": "qcow2",
                }
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")

            with mock.patch.object(disks_mod.subprocess, "run", side_effect=_fake_run_uri):
                with self.assertRaises(BackendError) as ctx_uri:
                    disks_mod.inspect_replacement_image(str(img_a), expected_driver_type="qcow2")
            self.assertEqual(ctx_uri.exception.code, "UNSAFE_BACKING_CHAIN")
            self.assertIn("non-local", ctx_uri.exception.message.lower())
            self.assertEqual(len(invocations), 1)
            self.assertNotIn("--backing-chain", invocations[0])

            # (b) Backing chain cycle (img_a -> img_b -> img_a) rejected with UNSAFE_BACKING_CHAIN
            def _fake_run_cycle(cmd: list[str], **_kwargs: Any) -> Any:
                target = cmd[-1]
                nxt = str(img_b) if target == str(img_a.resolve()) else str(img_a)
                payload = {
                    "filename": target,
                    "format": "qcow2",
                    "virtual-size": 1048576,
                    "actual-size": 196608,
                    "backing-filename": nxt,
                    "backing-filename-format": "qcow2",
                }
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")

            with mock.patch.object(disks_mod.subprocess, "run", side_effect=_fake_run_cycle):
                with self.assertRaises(BackendError) as ctx_cyc:
                    disks_mod.inspect_replacement_image(str(img_a), expected_driver_type="qcow2")
            self.assertEqual(ctx_cyc.exception.code, "UNSAFE_BACKING_CHAIN")
            self.assertIn("cycle", ctx_cyc.exception.message.lower())

            # (c) Corrupt backing layer rejected with CORRUPT_IMAGE
            def _fake_run_corrupt(cmd: list[str], **_kwargs: Any) -> Any:
                target = cmd[-1]
                if target == str(img_a.resolve()):
                    payload = {
                        "filename": target,
                        "format": "qcow2",
                        "virtual-size": 1048576,
                        "actual-size": 196608,
                        "backing-filename": str(img_b),
                        "backing-filename-format": "qcow2",
                    }
                else:
                    payload = {
                        "filename": target,
                        "format": "qcow2",
                        "virtual-size": 1048576,
                        "actual-size": 196608,
                        "format-specific": {"type": "qcow2", "data": {"corrupt": True}},
                    }
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")

            with mock.patch.object(disks_mod.subprocess, "run", side_effect=_fake_run_corrupt):
                with self.assertRaises(BackendError) as ctx_cor:
                    disks_mod.inspect_replacement_image(str(img_a), expected_driver_type="qcow2")
            self.assertEqual(ctx_cor.exception.code, "CORRUPT_IMAGE")

    def test_phase332_peer_snapshot_on_disk_backing_chain_and_incomplete_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            sdb = _create_image(root / "sdb.qcow2", "qcow2")
            snap_base = _create_image(root / "snap_base.qcow2", "qcow2")
            peer_overlay = _create_image(root / "peer_overlay.qcow2", "qcow2", backing=snap_base, backing_fmt="qcow2")
            unrelated = _create_image(root / "unrelated.qcow2", "qcow2")

            dom_uuid, _dom = self._define_multi_disk_vm("relink-332-f1-target", vda_path=vda, sda_path=sda, sdb_path=sdb)
            peer_uuid, peer_dom = self._define_multi_disk_vm("relink-332-f1-peer", vda_path=peer_overlay, sda_path=sda, sdb_path=sdb)

            # 1. Snapshot peer while it uses peer_overlay (backed by snap_base)
            peer_dom.snapshotCreateXML("<domainsnapshot><name>s1</name></domainsnapshot>", 0)

            # 2. Change peer's current persistent disk to unrelated.qcow2 so snap_base is ONLY
            #    reachable through snapshot s1's on-disk backing chain!
            peer_xml = read_inactive_domain_xml(peer_dom, libvirt)
            proot = ET.fromstring(peer_xml)
            find_disk_element(proot, "vda").find("source").set("file", str(unrelated))
            self.conn.defineXML(ET.tostring(proot, encoding="unicode"))

            # 3. Preview & commit targeting snap_base MUST be blocked!
            p_snap_base = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(snap_base)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_snap_base["ok"])
            self.assertFalse(p_snap_base["data"]["canProceed"])
            self.assertTrue(any("backing image" in b.lower() and "snapshot:s1" in b.lower() for b in p_snap_base["data"]["blockers"]))

            # 4. Incomplete peer snapshot metadata (UUID-only <domain>) MUST fail closed with DEPENDENCY_CHECK_FAILED!
            fake_snap = mock.Mock()
            fake_snap.getName.return_value = "legacy-uuid-only"
            fake_snap.getXMLDesc.return_value = f"<domainsnapshot><name>legacy-uuid-only</name><domain><uuid>{peer_uuid}</uuid></domain></domainsnapshot>"
            clean_repl = _create_image(root / "clean_repl.qcow2", "qcow2")

            real_open = disks_mod.open_connection

            def _open_with_incomplete_snap(uri: str, *, require_write: bool = False):
                c, st, err = real_open(uri, require_write=require_write)
                if c is None:
                    return c, st, err

                class _DomWrap:
                    def __init__(self, inner: Any) -> None:
                        self._inner = inner

                    def __getattr__(self, item: str) -> Any:
                        return getattr(self._inner, item)

                    def listAllSnapshots(self, flags: int = 0) -> list[Any]:
                        if self._inner.UUIDString().lower() == peer_uuid:
                            return [fake_snap]
                        return self._inner.listAllSnapshots(flags)

                class _ConnWrap:
                    def __getattr__(self, item: str) -> Any:
                        return getattr(c, item)

                    def listAllDomains(self, flags: int = 0) -> list[Any]:
                        return [_DomWrap(d) for d in c.listAllDomains(flags)]

                return _ConnWrap(), st, err

            with mock.patch.object(disks_mod, "open_connection", side_effect=_open_with_incomplete_snap):
                p_inc = handle_request(
                    {
                        "action": "domain_disk_relink_inspect",
                        "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(clean_repl)},
                    },
                    allow_test_uri=True,
                )
            self.assertTrue(p_inc["ok"])
            self.assertFalse(p_inc["data"]["canProceed"])
            self.assertTrue(any("lacks complete embedded" in b.lower() for b in p_inc["data"]["blockers"]))

    def test_phase332_replacement_replaced_during_final_peer_scan_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            sdb = _create_image(root / "sdb.qcow2", "qcow2")
            peer_disk = _create_image(root / "peer_disk.qcow2", "qcow2")
            cand1 = _create_image(root / "cand1.qcow2", "qcow2", size="1M")
            cand2 = _create_image(root / "cand2.qcow2", "qcow2", size="1M")

            dom_uuid, dom = self._define_multi_disk_vm("relink-332-f2-target", vda_path=vda, sda_path=sda, sdb_path=sdb)
            self._define_multi_disk_vm("relink-332-f2-peer", vda_path=peer_disk, sda_path=sda, sdb_path=sdb)

            # (a) Standalone 1 MiB qcow2 swapped for unreviewed 4 MiB qcow2 DURING final peer scan -> PLAN_CHANGED
            plan1 = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(cand1)},
                },
                allow_test_uri=True,
            )["data"]
            self.assertTrue(plan1["canProceed"])

            real_excl = disks_mod._check_replacement_exclusivity
            swapped1 = {"done": False}

            def _swap_to_4m_during_final_scan(conn, libvirt_mod, **kwargs):
                real_excl(conn, libvirt_mod, **kwargs)
                if not swapped1["done"]:
                    swapped1["done"] = True
                    cand1.unlink()
                    _create_image(cand1, "qcow2", size="4M")

            with mock.patch.object(disks_mod, "_check_replacement_exclusivity", side_effect=_swap_to_4m_during_final_scan):
                res1 = handle_request(
                    {
                        "action": "domain_disk_relink",
                        "params": {
                            "uri": TEST_URI,
                            "uuid": dom_uuid,
                            "target": "vda",
                            "newPath": str(cand1),
                            "expectedOriginalSource": plan1["originalSource"],
                            "configFingerprint": plan1["configFingerprint"],
                            "planFingerprint": plan1["planFingerprint"],
                        },
                    },
                    allow_test_uri=True,
                )
            self.assertFalse(res1["ok"])
            self.assertEqual(res1["error"]["code"], "PLAN_CHANGED")
            after1 = ET.fromstring(read_inactive_domain_xml(dom, libvirt))
            self.assertEqual(find_disk_element(after1, "vda").find("source").attrib["file"], str(vda))

            # (b) Independent qcow2 swapped for HARD LINK to peer VM's writable disk DURING final peer scan -> PLAN_CHANGED
            plan2 = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(cand2)},
                },
                allow_test_uri=True,
            )["data"]
            self.assertTrue(plan2["canProceed"])

            swapped2 = {"n": 0}

            def _swap_to_hardlink_during_final_scan(conn, libvirt_mod, **kwargs):
                real_excl(conn, libvirt_mod, **kwargs)
                swapped2["n"] += 1
                if swapped2["n"] == 2:  # Step 4a final peer scan (after Step 2 precheck)
                    cand2.unlink()
                    os.link(peer_disk, cand2)

            with mock.patch.object(disks_mod, "_check_replacement_exclusivity", side_effect=_swap_to_hardlink_during_final_scan):
                res2 = handle_request(
                    {
                        "action": "domain_disk_relink",
                        "params": {
                            "uri": TEST_URI,
                            "uuid": dom_uuid,
                            "target": "vda",
                            "newPath": str(cand2),
                            "expectedOriginalSource": plan2["originalSource"],
                            "configFingerprint": plan2["configFingerprint"],
                            "planFingerprint": plan2["planFingerprint"],
                        },
                    },
                    allow_test_uri=True,
                )
            self.assertEqual(swapped2["n"], 2)
            self.assertFalse(res2["ok"])
            self.assertEqual(res2["error"]["code"], "PLAN_CHANGED")
            after2 = ET.fromstring(read_inactive_domain_xml(dom, libvirt))
            self.assertEqual(find_disk_element(after2, "vda").find("source").attrib["file"], str(vda))

    def test_phase332_symlink_backing_resolution_matches_qemu_and_trailing_space_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            images_dir = root / "images"
            elsewhere_dir = root / "elsewhere"
            images_dir.mkdir()
            elsewhere_dir.mkdir()

            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            sdb = _create_image(root / "sdb.qcow2", "qcow2")

            # Exact 3-layer chain with intermediate symlink and two distinct base.qcow2 files:
            # QEMU opens images/top.qcow2 -> images/mid.qcow2 (symlink -> elsewhere/mid.qcow2) -> images/base.qcow2!
            img_base = _create_image(images_dir / "base.qcow2", "qcow2", size="1M")
            _elsewhere_base = _create_image(elsewhere_dir / "base.qcow2", "qcow2", size="2M")
            mid_real = elsewhere_dir / "mid.qcow2"
            subprocess.run(
                ["qemu-img", "create", "-f", "qcow2", "-b", "base.qcow2", "-F", "qcow2", "-u", str(mid_real), "1M"],
                check=True,
                capture_output=True,
            )
            mid_link = images_dir / "mid.qcow2"
            os.symlink(mid_real, mid_link)
            top_img = images_dir / "top.qcow2"
            subprocess.run(
                ["qemu-img", "create", "-f", "qcow2", "-b", "mid.qcow2", "-F", "qcow2", "-u", str(top_img), "1M"],
                check=True,
                capture_output=True,
            )

            # 1. Inspector MUST resolve images/base.qcow2 (matching QEMU), NOT elsewhere/base.qcow2
            inspected = disks_mod.inspect_replacement_image(str(top_img), expected_driver_type="qcow2")
            chain_paths = [layer["path"] for layer in inspected["backingChain"]]
            self.assertEqual(chain_paths[-1], str(img_base.resolve()))

            # 2. Peer VM mounts images/base.qcow2 writably -> relinking to images/top.qcow2 MUST be blocked!
            dom_uuid, _dom = self._define_multi_disk_vm("relink-332-f3-target", vda_path=vda, sda_path=sda, sdb_path=sdb)
            self._define_multi_disk_vm("relink-332-f3-peer", vda_path=img_base, sda_path=sda, sdb_path=sdb)
            p_sym = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(top_img)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_sym["ok"])
            self.assertFalse(p_sym["data"]["canProceed"])
            self.assertTrue(any("mounted writably" in b.lower() for b in p_sym["data"]["blockers"]))

            # 3. Trailing-space filename preserved without stripping & blocked when attached to peer VM
            trailing_disk = _create_image(root / "trailing.qcow2 ", "qcow2")
            self._define_multi_disk_vm("relink-332-f3-spacepeer", vda_path=trailing_disk, sda_path=sda, sdb_path=sdb)
            p_sp = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(trailing_disk)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_sp["ok"])
            self.assertFalse(p_sp["data"]["canProceed"])
            self.assertEqual(p_sp["data"]["newPath"], str(trailing_disk))
            self.assertTrue(any("already attached" in b.lower() for b in p_sp["data"]["blockers"]))

    def test_phase332_peer_depth_overflow_and_ext_datafile_vs_replacement_backing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            sdb = _create_image(root / "sdb.qcow2", "qcow2")

            # (a) 33-layer qcow2 chain attached to peer VM -> fails closed with DEPENDENCY_CHECK_FAILED!
            prev = _create_image(root / "layer_00.qcow2", "qcow2")
            deepest_base = prev
            for i in range(1, 33):
                prev = _create_image(root / f"layer_{i:02d}.qcow2", "qcow2", backing=prev, backing_fmt="qcow2")
            deep_top = prev

            dom_uuid, _dom = self._define_multi_disk_vm("relink-332-f4-target", vda_path=vda, sda_path=sda, sdb_path=sdb)
            self._define_multi_disk_vm("relink-332-f4-deeppeer", vda_path=deep_top, sda_path=sda, sdb_path=sdb)

            p_deep = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(deepest_base)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_deep["ok"])
            self.assertFalse(p_deep["data"]["canProceed"])
            self.assertTrue(any("maximum inspection depth" in b.lower() for b in p_deep["data"]["blockers"]))

            # Remove deep peer before checking external data file & legitimate shared read-only base
            self.conn.lookupByName("relink-332-f4-deeppeer").undefine()
            self._created.remove("relink-332-f4-deeppeer")

            # (b) Replacement overlay backed by another VM's writable external qcow2 data-file -> BLOCKED!
            ext_data_raw = root / "peer_ext_data.raw"
            ext_holder = root / "peer_ext_holder.qcow2"
            subprocess.run(
                ["qemu-img", "create", "-f", "qcow2", "-o", f"data_file={ext_data_raw}", str(ext_holder), "1M"],
                check=True,
                capture_output=True,
            )
            repl_overlay_on_ext = _create_image(
                root / "repl_on_ext.qcow2", "qcow2", backing=ext_data_raw, backing_fmt="raw"
            )
            self._define_multi_disk_vm("relink-332-f4-extpeer", vda_path=ext_holder, sda_path=sda, sdb_path=sdb)

            p_ext_back = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(repl_overlay_on_ext)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_ext_back["ok"])
            self.assertFalse(p_ext_back["data"]["canProceed"])
            self.assertTrue(any("writable external qcow2 data file" in b.lower() for b in p_ext_back["data"]["blockers"]))

            # (c) Legitimate sharing of a read-only backing base between two independent overlays stays ALLOWED!
            shared_ro_base = _create_image(root / "shared_ro_base.qcow2", "qcow2")
            peer_ov = _create_image(root / "peer_ov.qcow2", "qcow2", backing=shared_ro_base, backing_fmt="qcow2")
            repl_ov = _create_image(root / "repl_ov.qcow2", "qcow2", backing=shared_ro_base, backing_fmt="qcow2")
            self._define_multi_disk_vm("relink-332-f4-sharedbasepeer", vda_path=peer_ov, sda_path=sda, sdb_path=sdb)

            p_shared_ok = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(repl_ov)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_shared_ok["ok"])
            self.assertTrue(p_shared_ok["data"]["canProceed"], msg=p_shared_ok["data"]["blockers"])

    def test_phase333_symlink_plus_dotdot_resolution_blocks_both_directions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            images_dir = root / "images"
            elsewhere_dir = root / "elsewhere"
            (elsewhere_dir / "child").mkdir(parents=True)
            images_dir.mkdir()

            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            sdb = _create_image(root / "sdb.qcow2", "qcow2")

            # Exact reviewer layout:
            # images/top.qcow2 -> backing = link/../base.qcow2
            # images/link -> ../elsewhere/child
            # QEMU resolves link/../base.qcow2 to elsewhere/base.qcow2 (2 MiB), NOT images/base.qcow2 (1 MiB)!
            _images_base = _create_image(images_dir / "base.qcow2", "qcow2", size="1M")
            elsewhere_base = _create_image(elsewhere_dir / "base.qcow2", "qcow2", size="2M")
            os.symlink("../elsewhere/child", images_dir / "link")
            top_img = images_dir / "top.qcow2"
            subprocess.run(
                ["qemu-img", "create", "-f", "qcow2", "-b", "link/../base.qcow2", "-F", "qcow2", "-u", str(top_img), "1M"],
                check=True,
                capture_output=True,
            )

            # 1. Replacement inspection MUST resolve elsewhere/base.qcow2 (matching QEMU)
            insp = disks_mod.inspect_replacement_image(str(top_img), expected_driver_type="qcow2")
            self.assertEqual([b["path"] for b in insp["backingChain"]], [str(elsewhere_base.resolve())])

            dom_uuid, dom = self._define_multi_disk_vm("relink-333-f1-target", vda_path=vda, sda_path=sda, sdb_path=sdb)
            orig_xml = read_inactive_domain_xml(dom, libvirt)

            # 2. Direction A: Peer VM uses images/top.qcow2; target attempts to attach elsewhere/base.qcow2 writably -> BLOCKED
            self._define_multi_disk_vm("relink-333-f1-peerA", vda_path=top_img, sda_path=sda, sdb_path=sdb)
            p_dir_a = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(elsewhere_base)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_dir_a["ok"])
            self.assertFalse(p_dir_a["data"]["canProceed"])
            self.assertTrue(any("backing image" in b.lower() for b in p_dir_a["data"]["blockers"]))

            # Direct exclusivity check also raises DISK_IN_USE and XML stays unchanged
            eb_info = disks_mod.inspect_replacement_image(str(elsewhere_base), expected_driver_type="qcow2")
            with self.assertRaises(BackendError) as ctx_a:
                disks_mod._check_replacement_exclusivity(
                    self.conn, libvirt, domain_uuid=dom_uuid, target_dev="vda", image_info=eb_info
                )
            self.assertEqual(ctx_a.exception.code, "DISK_IN_USE")
            self.assertEqual(read_inactive_domain_xml(dom, libvirt), orig_xml)

            self.conn.lookupByName("relink-333-f1-peerA").undefine()
            self._created.remove("relink-333-f1-peerA")

            # 3. Direction B: Peer VM mounts elsewhere/base.qcow2 writably; target attempts to attach images/top.qcow2 -> BLOCKED
            self._define_multi_disk_vm("relink-333-f1-peerB", vda_path=elsewhere_base, sda_path=sda, sdb_path=sdb)
            p_dir_b = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(top_img)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_dir_b["ok"])
            self.assertFalse(p_dir_b["data"]["canProceed"])
            self.assertTrue(any("mounted writably" in b.lower() for b in p_dir_b["data"]["blockers"]))
            self.assertEqual(read_inactive_domain_xml(dom, libvirt), orig_xml)

            self.conn.lookupByName("relink-333-f1-peerB").undefine()
            self._created.remove("relink-333-f1-peerB")

            # 4. External data-file with link/../ext_data.raw resolved through symlink -> BLOCKED
            _images_ext = _create_image(images_dir / "ext_data.raw", "raw", size="1M")
            elsewhere_ext = elsewhere_dir / "ext_data.raw"
            ext_holder = images_dir / "ext_holder.qcow2"
            subprocess.run(
                ["qemu-img", "create", "-f", "qcow2", "-o", "data_file=link/../ext_data.raw", str(ext_holder), "1M"],
                check=True,
                capture_output=True,
                cwd=str(images_dir),
            )
            self.assertTrue(elsewhere_ext.exists())
            self._define_multi_disk_vm("relink-333-f1-peerExt", vda_path=ext_holder, sda_path=sda, sdb_path=sdb)
            p_ext = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sda", "newPath": str(elsewhere_ext)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_ext["ok"])
            self.assertFalse(p_ext["data"]["canProceed"])
            self.assertTrue(any("writable external qcow2 data file" in b.lower() for b in p_ext["data"]["blockers"]))
            self.assertEqual(read_inactive_domain_xml(dom, libvirt), orig_xml)

    def test_phase333_peer_xml_datastore_blocked_across_active_inactive_backing_and_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            sdb = _create_image(root / "sdb.qcow2", "qcow2")

            # Standalone qcow2 WITHOUT data-file in its image header, but peer XML declares explicit <dataStore>!
            peer_holder = _create_image(root / "peer_holder.qcow2", "qcow2")
            xml_ds_raw = _create_image(root / "xml_declared_ds.raw", "raw")
            bs_ds_raw = _create_image(root / "bs_declared_ds.raw", "raw")
            snap_ds_raw = _create_image(root / "snap_declared_ds.raw", "raw")
            unrelated = _create_image(root / "unrelated.qcow2", "qcow2")

            dom_uuid, dom = self._define_multi_disk_vm("relink-333-f2-target", vda_path=vda, sda_path=sda, sdb_path=sdb)
            orig_xml = read_inactive_domain_xml(dom, libvirt)

            peer_uuid = str(uuid_mod.uuid4())
            peer_xml = f"""
<domain type='test'>
  <name>relink-333-f2-peer</name>
  <uuid>{peer_uuid}</uuid>
  <memory unit='MiB'>1024</memory>
  <currentMemory unit='MiB'>1024</currentMemory>
  <vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{peer_holder}'>
        <dataStore type='file'>
          <format type='raw'/>
          <source file='{xml_ds_raw}'/>
        </dataStore>
      </source>
      <backingStore type='file'>
        <format type='qcow2'/>
        <source file='{unrelated}'>
          <dataStore type='file'>
            <format type='raw'/>
            <source file='{bs_ds_raw}'/>
          </dataStore>
        </source>
        <backingStore/>
      </backingStore>
      <target dev='vda' bus='virtio'/>
    </disk>
  </devices>
</domain>
""".strip()
            peer_dom = self.conn.defineXML(peer_xml)
            self._created.append("relink-333-f2-peer")

            # 1. Primary XML <source><dataStore> blocked as raw replacement disk
            p_ds = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sda", "newPath": str(xml_ds_raw)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_ds["ok"])
            self.assertFalse(p_ds["data"]["canProceed"])
            self.assertTrue(any("<datastore>" in b.lower() for b in p_ds["data"]["blockers"]))

            # 2. Primary XML <source><dataStore> also blocked as backing image of a replacement overlay
            ov_on_ds = _create_image(root / "ov_on_ds.qcow2", "qcow2", backing=xml_ds_raw, backing_fmt="raw")
            p_ds_back = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(ov_on_ds)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_ds_back["ok"])
            self.assertFalse(p_ds_back["data"]["canProceed"])
            self.assertTrue(any("<datastore>" in b.lower() for b in p_ds_back["data"]["blockers"]))

            # 3. Nested <backingStore><source><dataStore> blocked
            p_bs_ds = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sda", "newPath": str(bs_ds_raw)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_bs_ds["ok"])
            self.assertFalse(p_bs_ds["data"]["canProceed"])
            self.assertTrue(any("<datastore>" in b.lower() for b in p_bs_ds["data"]["blockers"]))

            # 4. Snapshot-only XML <dataStore> blocked even after peer XML switches to unrelated disk
            snap_peer_xml = peer_xml.replace(str(xml_ds_raw), str(snap_ds_raw))
            self.conn.defineXML(snap_peer_xml)
            peer_dom.snapshotCreateXML("<domainsnapshot><name>s-ds</name></domainsnapshot>", 0)
            clean_peer_xml = f"""
<domain type='test'>
  <name>relink-333-f2-peer</name>
  <uuid>{peer_uuid}</uuid>
  <memory unit='MiB'>1024</memory>
  <currentMemory unit='MiB'>1024</currentMemory>
  <vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{unrelated}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
  </devices>
</domain>
""".strip()
            self.conn.defineXML(clean_peer_xml)

            p_snap_ds = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sda", "newPath": str(snap_ds_raw)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_snap_ds["ok"])
            self.assertFalse(p_snap_ds["data"]["canProceed"])
            self.assertTrue(any("<datastore>" in b.lower() for b in p_snap_ds["data"]["blockers"]))

            # 5. Unresolved XML <dataStore> (e.g., network/missing source) fails closed with DEPENDENCY_CHECK_FAILED
            unres_xml = f"""
<domain type='test'>
  <name>relink-333-f2-unres</name>
  <uuid>{uuid_mod.uuid4()}</uuid>
  <memory unit='MiB'>512</memory>
  <currentMemory unit='MiB'>512</currentMemory>
  <vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{peer_holder}'>
        <dataStore type='network'>
          <format type='raw'/>
          <source protocol='nbd' name='export'/>
        </dataStore>
      </source>
      <target dev='vda' bus='virtio'/>
    </disk>
  </devices>
</domain>
""".strip()
            self.conn.defineXML(unres_xml)
            self._created.append("relink-333-f2-unres")
            other_raw = _create_image(root / "other_raw.raw", "raw")
            p_unres = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sda", "newPath": str(other_raw)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_unres["ok"])
            self.assertFalse(p_unres["data"]["canProceed"])
            self.assertTrue(any("<datastore" in b.lower() for b in p_unres["data"]["blockers"]))
            self.assertEqual(read_inactive_domain_xml(dom, libvirt), orig_xml)

    def test_phase333_guest_uefi_nvram_protected_on_peer_and_target_text_and_nested_source(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            target_nvram = _create_image(root / "target_VARS.fd", "raw")
            peer_nvram_text = _create_image(root / "peer_text_VARS.fd", "raw")
            peer_nvram_nested = _create_image(root / "peer_nested_VARS.fd", "raw")
            peer_disk = _create_image(root / "peer_disk.qcow2", "qcow2")

            target_uuid = str(uuid_mod.uuid4())
            target_xml = f"""
<domain type='test'>
  <name>relink-333-f3-target</name>
  <uuid>{target_uuid}</uuid>
  <memory unit='MiB'>1024</memory>
  <currentMemory unit='MiB'>1024</currentMemory>
  <vcpu>2</vcpu>
  <os>
    <type arch='x86_64'>hvm</type>
    <loader readonly='yes' type='pflash'>/usr/share/edk2/x64/OVMF_CODE.4m.fd</loader>
    <nvram>{target_nvram}</nvram>
  </os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{vda}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw'/>
      <source file='{sda}'/>
      <target dev='sda' bus='sata'/>
    </disk>
  </devices>
</domain>
""".strip()
            dom = self.conn.defineXML(target_xml)
            self._created.append("relink-333-f3-target")
            orig_xml = read_inactive_domain_xml(dom, libvirt)

            # Peer 1: text <os><nvram>/path/VARS.fd</nvram></os>
            peer1_xml = f"""
<domain type='test'>
  <name>relink-333-f3-peer1</name>
  <uuid>{uuid_mod.uuid4()}</uuid>
  <memory unit='MiB'>512</memory>
  <currentMemory unit='MiB'>512</currentMemory>
  <vcpu>1</vcpu>
  <os>
    <type arch='x86_64'>hvm</type>
    <loader readonly='yes' type='pflash'>/usr/share/edk2/x64/OVMF_CODE.4m.fd</loader>
    <nvram>{peer_nvram_text}</nvram>
  </os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{peer_disk}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
  </devices>
</domain>
""".strip()
            self.conn.defineXML(peer1_xml)
            self._created.append("relink-333-f3-peer1")

            # Peer 2: nested <os><nvram type='file'><source file='...'/></nvram></os>
            peer2_xml = f"""
<domain type='test'>
  <name>relink-333-f3-peer2</name>
  <uuid>{uuid_mod.uuid4()}</uuid>
  <memory unit='MiB'>512</memory>
  <currentMemory unit='MiB'>512</currentMemory>
  <vcpu>1</vcpu>
  <os>
    <type arch='x86_64'>hvm</type>
    <loader readonly='yes' type='pflash'>/usr/share/edk2/x64/OVMF_CODE.4m.fd</loader>
    <nvram type='file'>
      <source file='{peer_nvram_nested}'/>
    </nvram>
  </os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{_create_image(root / "peer2_disk.qcow2", "qcow2")}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
  </devices>
</domain>
""".strip()
            self.conn.defineXML(peer2_xml)
            self._created.append("relink-333-f3-peer2")

            # All three NVRAM files MUST be blocked as raw replacement disks AND as backing layers
            for nv_path in (peer_nvram_text, peer_nvram_nested, target_nvram):
                p_nv = handle_request(
                    {
                        "action": "domain_disk_relink_inspect",
                        "params": {"uri": TEST_URI, "uuid": target_uuid, "target": "sda", "newPath": str(nv_path)},
                    },
                    allow_test_uri=True,
                )
                self.assertTrue(p_nv["ok"])
                self.assertFalse(p_nv["data"]["canProceed"])
                self.assertTrue(any("uefi nvram" in b.lower() for b in p_nv["data"]["blockers"]), msg=p_nv["data"]["blockers"])

            ov_on_nvram = _create_image(root / "ov_on_nvram.qcow2", "qcow2", backing=peer_nvram_nested, backing_fmt="raw")
            p_nv_back = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": target_uuid, "target": "vda", "newPath": str(ov_on_nvram)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_nv_back["ok"])
            self.assertFalse(p_nv_back["data"]["canProceed"])
            self.assertTrue(any("uefi nvram" in b.lower() for b in p_nv_back["data"]["blockers"]))

            # Direct exclusivity check raises DISK_IN_USE and domain XML remains untouched
            nv_info = disks_mod.inspect_replacement_image(str(peer_nvram_text), expected_driver_type="raw")
            with self.assertRaises(BackendError) as ctx_nv:
                disks_mod._check_replacement_exclusivity(
                    self.conn, libvirt, domain_uuid=target_uuid, target_dev="sda", image_info=nv_info
                )
            self.assertEqual(ctx_nv.exception.code, "DISK_IN_USE")
            self.assertEqual(read_inactive_domain_xml(dom, libvirt), orig_xml)

    def test_phase333_disappearing_symlink_target_directory_triggers_plan_changed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            images_dir = root / "images"
            elsewhere_dir = root / "elsewhere"
            child_dir = elsewhere_dir / "child"
            renamed_dir = elsewhere_dir / "child_moved"
            child_dir.mkdir(parents=True)
            images_dir.mkdir()

            vda = _create_image(root / "vda.qcow2", "qcow2")
            sda = _create_image(root / "sda.raw", "raw")
            sdb = _create_image(root / "sdb.qcow2", "qcow2")
            _elsewhere_base = _create_image(elsewhere_dir / "base.qcow2", "qcow2", size="2M")
            os.symlink("../elsewhere/child", images_dir / "link")
            top_img = images_dir / "top.qcow2"
            subprocess.run(
                ["qemu-img", "create", "-f", "qcow2", "-b", "link/../base.qcow2", "-F", "qcow2", "-u", str(top_img), "1M"],
                check=True,
                capture_output=True,
            )

            dom_uuid, dom = self._define_multi_disk_vm("relink-333-strict", vda_path=vda, sda_path=sda, sdb_path=sdb)
            orig_xml = read_inactive_domain_xml(dom, libvirt)

            plan = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "vda", "newPath": str(top_img)},
                },
                allow_test_uri=True,
            )["data"]
            self.assertTrue(plan["canProceed"])

            # Rename the intermediate symlink target directory DURING the final peer scan
            real_excl = disks_mod._check_replacement_exclusivity
            calls = {"n": 0}

            def _rename_child_dir_during_final_scan(conn, libvirt_mod, **kwargs):
                real_excl(conn, libvirt_mod, **kwargs)
                calls["n"] += 1
                if calls["n"] == 2:
                    child_dir.rename(renamed_dir)

            with mock.patch.object(disks_mod, "_check_replacement_exclusivity", side_effect=_rename_child_dir_during_final_scan):
                res_fail = handle_request(
                    {
                        "action": "domain_disk_relink",
                        "params": {
                            "uri": TEST_URI,
                            "uuid": dom_uuid,
                            "target": "vda",
                            "newPath": str(top_img),
                            "expectedOriginalSource": plan["originalSource"],
                            "configFingerprint": plan["configFingerprint"],
                            "planFingerprint": plan["planFingerprint"],
                        },
                    },
                    allow_test_uri=True,
                )
            self.assertEqual(calls["n"], 2)
            self.assertFalse(res_fail["ok"])
            self.assertEqual(res_fail["error"]["code"], "PLAN_CHANGED")
            self.assertEqual(read_inactive_domain_xml(dom, libvirt), orig_xml)

            # Restoring the directory allows the valid relink to succeed
            renamed_dir.rename(child_dir)
            res_ok = handle_request(
                {
                    "action": "domain_disk_relink",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "target": "vda",
                        "newPath": str(top_img),
                        "expectedOriginalSource": plan["originalSource"],
                        "configFingerprint": plan["configFingerprint"],
                        "planFingerprint": plan["planFingerprint"],
                    },
                },
                allow_test_uri=True,
            )
            self.assertTrue(res_ok["ok"], msg=res_ok)

    def test_phase755_p1_unreadable_peer_qcow2_with_external_data_file_blocks_relink_inspect_and_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda_orig = _create_image(root / "vda.qcow2", "qcow2")
            sda_orig = _create_image(root / "sda.raw", "raw")
            sdb_orig = _create_image(root / "sdb.qcow2", "qcow2")
            dom_uuid, dom = self._define_multi_disk_vm(
                "relink-755-target", vda_path=vda_orig, sda_path=sda_orig, sdb_path=sdb_orig
            )
            orig_xml = read_inactive_domain_xml(dom, libvirt)

            # Create a real qcow2 image with an external raw data file!
            ext_data_raw = root / "peer_ext_data.raw"
            peer_qcow2 = root / "peer_ext.qcow2"
            subprocess.run(
                [
                    "qemu-img",
                    "create",
                    "-f",
                    "qcow2",
                    "-o",
                    f"data_file={ext_data_raw},data_file_raw=on",
                    str(peer_qcow2),
                    "1M",
                ],
                check=True,
                capture_output=True,
            )
            self.assertTrue(ext_data_raw.is_file())
            unrelated_raw = _create_image(root / "unrelated_peer.raw", "raw")
            other_repl_raw = _create_image(root / "other_repl.raw", "raw")

            # Obtain a valid approved plan for ext_data_raw BEFORE the peer exists so we can also test commit rejection!
            pre_plan_resp = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sda", "newPath": str(ext_data_raw)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(pre_plan_resp["ok"] and pre_plan_resp["data"]["canProceed"], msg=pre_plan_resp)
            pre_plan = pre_plan_resp["data"]

            peer_uuid = str(uuid_mod.uuid4())
            peer_xml = f"""
<domain type='test'>
  <name>relink-755-peer</name>
  <uuid>{peer_uuid}</uuid>
  <memory unit='MiB'>1024</memory>
  <currentMemory unit='MiB'>1024</currentMemory>
  <vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{peer_qcow2}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
  </devices>
</domain>
""".strip()
            self.conn.defineXML(peer_xml)
            self._created.append("relink-755-peer")

            # 1. Readable peer qcow2 header -> relink inspection blocks ext_data_raw as DISK_IN_USE
            p_read = handle_request(
                {
                    "action": "domain_disk_relink_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sda", "newPath": str(ext_data_raw)},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_read["ok"])
            self.assertFalse(p_read["data"]["canProceed"])

            # 2. Unreadable peer qcow2 header WITH managed libvirt volume metadata lacking <dataStore> ->
            # BOTH inspection and execution MUST fail closed with DEPENDENCY_CHECK_FAILED and preserve XML!
            class _FakeVol:
                def __init__(self, xml: str) -> None:
                    self._xml = xml

                def XMLDesc(self, _flags: int = 0) -> str:
                    return self._xml

            class _VolConnProxy:
                def __init__(self, inner: Any, vol_map: dict[str, str]) -> None:
                    self._inner = inner
                    self._vol_map = vol_map

                def __getattr__(self, k: str) -> Any:
                    return getattr(self._inner, k)

                def storageVolLookupByPath(self, p: str) -> Any:
                    if p in self._vol_map:
                        return _FakeVol(self._vol_map[p])
                    raise RuntimeError("not a managed volume")

            vol_map = {
                str(peer_qcow2): "<volume><target><format type='qcow2'/></target></volume>",
                str(unrelated_raw): "<volume><target><format type='raw'/></target></volume>",
            }
            real_open = disks_mod.open_connection
            os.chmod(peer_qcow2, 0o000)
            try:
                with mock.patch.object(
                    disks_mod,
                    "open_connection",
                    side_effect=lambda u, **kw: (_VolConnProxy(real_open(u, **kw)[0], vol_map), "rw", None),
                ):
                    p_unread = handle_request(
                        {
                            "action": "domain_disk_relink_inspect",
                            "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sda", "newPath": str(ext_data_raw)},
                        },
                        allow_test_uri=True,
                    )
                    self.assertTrue(p_unread["ok"])
                    self.assertFalse(p_unread["data"]["canProceed"], msg=p_unread)
                    self.assertTrue(
                        any("external data-file" in b.lower() for b in p_unread["data"]["blockers"]),
                        msg=p_unread["data"]["blockers"],
                    )

                    # Executing the pre-approved relink MUST fail closed with DEPENDENCY_CHECK_FAILED!
                    res_exec = handle_request(
                        {
                            "action": "domain_disk_relink",
                            "params": {
                                "uri": TEST_URI,
                                "uuid": dom_uuid,
                                "target": "sda",
                                "newPath": str(ext_data_raw),
                                "expectedOriginalSource": pre_plan["originalSource"],
                                "configFingerprint": pre_plan["configFingerprint"],
                                "planFingerprint": pre_plan["planFingerprint"],
                            },
                        },
                        allow_test_uri=True,
                    )
                    self.assertFalse(res_exec["ok"], msg=res_exec)
                    self.assertEqual(res_exec["error"]["code"], "DEPENDENCY_CHECK_FAILED")
                    self.assertEqual(read_inactive_domain_xml(dom, libvirt), orig_xml)

                    # 3. Unreadable managed RAW peer disk (guaranteed no qcow2 data_file) still permits unrelated relink
                    raw_peer_xml = peer_xml.replace(str(peer_qcow2), str(unrelated_raw)).replace("type='qcow2'", "type='raw'")
                    self.conn.defineXML(raw_peer_xml)
                    os.chmod(unrelated_raw, 0o000)
                    try:
                        p_raw_peer = handle_request(
                            {
                                "action": "domain_disk_relink_inspect",
                                "params": {"uri": TEST_URI, "uuid": dom_uuid, "target": "sda", "newPath": str(other_repl_raw)},
                            },
                            allow_test_uri=True,
                        )
                        self.assertTrue(p_raw_peer["ok"] and p_raw_peer["data"]["canProceed"], msg=p_raw_peer)
                    finally:
                        os.chmod(unrelated_raw, 0o644)
            finally:
                os.chmod(peer_qcow2, 0o644)


if __name__ == "__main__":
    unittest.main()
