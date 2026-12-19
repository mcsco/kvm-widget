"""Phase 3.5 asynchronous cloning preflight, streaming execution, cancellation, identity isolation, and Qt 6 UI tests."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid as uuid_mod
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from unittest import mock

import libvirt  # type: ignore[import-not-found]

from backend import cloning as clone_mod
from backend.main import handle_request
from backend.validation import BackendError, TEST_URI
from backend.xml_config import read_inactive_domain_xml

REPO_ROOT = Path(__file__).resolve().parent.parent


def _create_image(path: Path, fmt: str = "qcow2", size: str = "1M") -> Path:
    subprocess.run(["qemu-img", "create", "-f", fmt, str(path), size], check=True, capture_output=True)
    return path


def _patch_virt_clone_popen(factory: Any) -> tuple[Any, list[list[str]]]:
    """Intercept only virt-clone Popen calls so qemu-img continues using the real subprocess.Popen."""
    real_popen = subprocess.Popen
    calls: list[list[str]] = []

    def _side_effect(argv: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(argv, (list, tuple)) and argv and os.path.basename(str(argv[0])) == "virt-clone":
            calls.append([str(a) for a in argv])
            return factory(argv, *args, **kwargs)
        return real_popen(argv, *args, **kwargs)

    return mock.patch("subprocess.Popen", side_effect=_side_effect), calls


class AsyncCloningTests(unittest.TestCase):
    def setUp(self) -> None:
        libvirt.registerErrorHandler(lambda _ctx, _err: None, None)
        self.conn = libvirt.open(TEST_URI)
        self._created: list[str] = []

    def tearDown(self) -> None:
        for name in reversed(self._created):
            try:
                dom = self.conn.lookupByName(name)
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
        try:
            self.conn.close()
        except libvirt.libvirtError:
            pass

    def _define_vm(
        self,
        name: str,
        *,
        vda: Path,
        sdb: Path | None = None,
        iso: Path | None = None,
        nvram: Path | None = None,
        mac: str = "52:54:00:cc:00:01",
        active: bool = False,
    ) -> tuple[str, Any]:
        dom_uuid = str(uuid_mod.uuid4())
        nvram_xml = (
            f"<loader readonly='yes' type='pflash'>/usr/share/edk2/x64/OVMF_CODE.4m.fd</loader><nvram>{nvram}</nvram>"
            if nvram is not None
            else ""
        )
        sdb_xml = (
            f"""
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw'/>
      <source file='{sdb}'/>
      <target dev='sdb' bus='sata'/>
    </disk>"""
            if sdb is not None
            else ""
        )
        iso_xml = (
            f"""
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <source file='{iso}'/>
      <target dev='sdc' bus='sata'/>
      <readonly/>
    </disk>"""
            if iso is not None
            else ""
        )
        xml = f"""
<domain type='test'>
  <name>{name}</name>
  <uuid>{dom_uuid}</uuid>
  <memory unit='MiB'>1024</memory>
  <currentMemory unit='MiB'>1024</currentMemory>
  <vcpu>2</vcpu>
  <os>
    <type arch='x86_64'>hvm</type>
    {nvram_xml}
  </os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{vda}'/>
      <target dev='vda' bus='virtio'/>
    </disk>{sdb_xml}{iso_xml}
    <interface type='network'>
      <mac address='{mac}'/>
      <source network='default'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>
""".strip()
        dom = self.conn.defineXML(xml)
        self._created.append(name)
        if active:
            dom.create()
        return dom_uuid, dom

    def test_offline_first_managed_save_and_destination_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "orig-vda.qcow2", "qcow2", "1M")
            sdb = _create_image(root / "orig-sdb.raw", "raw", "1M")
            iso = _create_image(root / "install.iso", "raw", "1M")
            nvram = _create_image(root / "orig_VARS.fd", "raw", "1M")

            dom_uuid, dom = self._define_vm(
                "clone-src-vm", vda=vda, sdb=sdb, iso=iso, nvram=nvram, active=True
            )

            # 1. Running VM blocked (offline-first)
            p_run = handle_request(
                {
                    "action": "domain_clone_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "newName": "clone-dst-vm"},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_run["ok"], msg=p_run)
            self.assertFalse(p_run["data"]["canProceed"])
            self.assertTrue(any("shut down" in b.lower() for b in p_run["data"]["blockers"]))

            # 2. Managed-save blocked
            dom.managedSave(0)
            p_ms = handle_request(
                {
                    "action": "domain_clone_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "newName": "clone-dst-vm"},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_ms["ok"])
            self.assertFalse(p_ms["data"]["canProceed"])
            self.assertTrue(any("managed-save" in b.lower() for b in p_ms["data"]["blockers"]))
            dom.managedSaveRemove(0)

            # 3. Invalid clone name rejected
            p_bad = handle_request(
                {
                    "action": "domain_clone_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "newName": "-bad-name"},
                },
                allow_test_uri=True,
            )
            self.assertFalse(p_bad["ok"])
            self.assertEqual(p_bad["error"]["code"], "INVALID_NAME")

            # 4. Existing VM name collision blocked
            other_disk = _create_image(root / "other.qcow2", "qcow2")
            self._define_vm("existing-vm", vda=other_disk)
            p_dup = handle_request(
                {
                    "action": "domain_clone_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "newName": "existing-vm"},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_dup["ok"])
            self.assertFalse(p_dup["data"]["canProceed"])
            self.assertTrue(any("already exists" in b.lower() for b in p_dup["data"]["blockers"]))

            # 5. Pre-existing destination disk file blocked (never overwrites)
            preexisting = root / "clone-dst-vm-vda.qcow2"
            preexisting.write_bytes(b"preexisting-important-data")
            p_exists = handle_request(
                {
                    "action": "domain_clone_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "newName": "clone-dst-vm"},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_exists["ok"])
            self.assertFalse(p_exists["data"]["canProceed"])
            self.assertTrue(any("already exists" in b.lower() for b in p_exists["data"]["blockers"]))
            preexisting.unlink()

            # 6. Insufficient disk space blocked
            fake_vfs = mock.Mock()
            fake_vfs.f_bavail = 1
            fake_vfs.f_frsize = 4096
            with mock.patch.object(clone_mod.os, "statvfs", return_value=fake_vfs):
                p_space = handle_request(
                    {
                        "action": "domain_clone_inspect",
                        "params": {"uri": TEST_URI, "uuid": dom_uuid, "newName": "clone-dst-vm"},
                    },
                    allow_test_uri=True,
                )
            self.assertTrue(p_space["ok"])
            self.assertFalse(p_space["data"]["canProceed"])
            self.assertTrue(any("insufficient free space" in b.lower() for b in p_space["data"]["blockers"]))

            # 7. Clean valid plan enumerates 2 writable disks, 1 shared readonly cdrom, and isolated NVRAM
            p_ok = handle_request(
                {
                    "action": "domain_clone_inspect",
                    "params": {"uri": TEST_URI, "uuid": dom_uuid, "newName": "clone-dst-vm"},
                },
                allow_test_uri=True,
            )
            self.assertTrue(p_ok["ok"], msg=p_ok)
            data = p_ok["data"]
            self.assertTrue(data["canProceed"], msg=data["blockers"])
            self.assertEqual(len(data["disks"]), 3)
            by_dev = {d["target"]: d for d in data["disks"]}
            self.assertEqual(by_dev["vda"]["action"], "clone")
            self.assertTrue(by_dev["vda"]["destPath"].endswith("clone-dst-vm-vda.qcow2"))
            self.assertEqual(by_dev["sdb"]["action"], "clone")
            self.assertTrue(by_dev["sdb"]["destPath"].endswith("clone-dst-vm-sdb.raw"))
            self.assertEqual(by_dev["sdc"]["action"], "share_readonly")
            self.assertIsNotNone(data["nvram"])
            self.assertTrue(data["nvram"]["destPath"].endswith("clone-dst-vm_VARS.fd"))
            self.assertIsNotNone(data["planFingerprint"])
            self.assertIn("--original=clone-src-vm", data["argvPreview"])
            self.assertIn("--name=clone-dst-vm", data["argvPreview"])

    def test_end_to_end_streaming_clone_and_identity_isolation_verification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            nvram = _create_image(root / "src_VARS.fd", "raw", "1M")
            dom_uuid, dom = self._define_vm("clone-e2e-src", vda=vda, nvram=nvram, mac="52:54:00:aa:11:22")

            plan = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-e2e-dst")
            self.assertTrue(plan["canProceed"], msg=plan["blockers"])
            dest_disk = Path(plan["disks"][0]["destPath"])
            dest_nvram = Path(plan["nvram"]["destPath"])

            # Mock virt-clone subprocess to copy disk + NVRAM and define isolated clone domain on test:///default
            class _FakeVirtCloneProc:
                def __init__(self, argv: list[str], **_kwargs: Any) -> None:
                    self.argv = argv
                    self.returncode = 0
                    self._done = False
                    self.stdout = self._gen()

                def _gen(self):
                    yield "Allocating 'clone-e2e-dst.qcow2' | 1.0 MB 00:00:00\n"
                    shutil.copy2(vda, dest_disk)
                    shutil.copy2(nvram, dest_nvram)
                    clone_xml = f"""
<domain type='test'>
  <name>clone-e2e-dst</name>
  <uuid>{uuid_mod.uuid4()}</uuid>
  <memory unit='MiB'>1024</memory>
  <currentMemory unit='MiB'>1024</currentMemory>
  <vcpu>2</vcpu>
  <os>
    <type arch='x86_64'>hvm</type>
    <loader readonly='yes' type='pflash'>/usr/share/edk2/x64/OVMF_CODE.4m.fd</loader>
    <nvram>{dest_nvram}</nvram>
  </os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{dest_disk}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:dd:33:44'/>
      <source network='default'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>
""".strip()
                    self.conn_ref.defineXML(clone_xml)
                    yield "Clone 'clone-e2e-dst' created successfully.\n"
                    self._done = True

                def poll(self):
                    return 0 if self._done else None

                def wait(self, timeout=None):
                    return 0

            _FakeVirtCloneProc.conn_ref = self.conn
            events: list[dict[str, Any]] = []
            patcher, vc_calls = _patch_virt_clone_popen(lambda argv, **kw: _FakeVirtCloneProc(argv, **kw))
            with patcher:
                res = clone_mod.run_clone_job(
                    TEST_URI,
                    dom_uuid,
                    new_name="clone-e2e-dst",
                    expected_config_fingerprint=plan["configFingerprint"],
                    expected_plan_fingerprint=plan["planFingerprint"],
                    emit=events.append,
                )
            self.assertEqual(len(vc_calls), 1)
            self._created.append("clone-e2e-dst")

            self.assertEqual(res["cloneName"], "clone-e2e-dst")
            self.assertNotEqual(res["cloneUuid"], dom_uuid)
            self.assertEqual(res["macs"], ["52:54:00:dd:33:44"])
            self.assertEqual(res["disks"][0]["path"], str(dest_disk.resolve()))
            self.assertEqual(res["nvram"], str(dest_nvram.resolve()))
            self.assertTrue(any(e.get("event") == "stage" and e.get("stage") == "cloning" for e in events))
            self.assertTrue(any(e.get("event") == "stage" and e.get("stage") == "verifying" for e in events))
            self.assertTrue(any(e.get("event") == "log" and "created successfully" in e.get("line", "") for e in events))

            # Verify identity-isolation detector catches shared MAC or shared disk!
            src_xml = read_inactive_domain_xml(dom, libvirt)
            w_plans = [d for d in plan["disks"] if d["action"] == "clone"]
            bad_clone_dom = self.conn.lookupByName("clone-e2e-dst")
            bad_mac_xml = read_inactive_domain_xml(bad_clone_dom, libvirt).replace("52:54:00:dd:33:44", "52:54:00:aa:11:22")
            self.conn.defineXML(bad_mac_xml)
            with self.assertRaises(BackendError) as ctx_mac:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-e2e-dst",
                    expected_writable_plans=w_plans,
                    expected_nvram_plan=plan["nvram"],
                )
            self.assertEqual(ctx_mac.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("mac", ctx_mac.exception.message.lower())

            # Hard-linked destination disk pointing to source inode -> caught by verify_cloned_domain!
            bad_mac_fixed = bad_mac_xml.replace("52:54:00:aa:11:22", "52:54:00:dd:55:66")
            self.conn.defineXML(bad_mac_fixed)
            dest_disk.unlink()
            os.link(vda, dest_disk)
            with self.assertRaises(BackendError) as ctx_disk:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-e2e-dst",
                    expected_writable_plans=w_plans,
                    expected_nvram_plan=plan["nvram"],
                )
            self.assertEqual(ctx_disk.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertTrue(
                "not isolated" in ctx_disk.exception.message.lower()
                or "shared with another vm" in ctx_disk.exception.message.lower(),
                msg=ctx_disk.exception.message,
            )

    def test_phase351_never_deletes_artifacts_on_cancel_failure_or_symlink_swap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dir_a = root / "dir_a"
            dir_b = root / "dir_b"
            dir_a.mkdir()
            dir_b.mkdir()
            link_dir = root / "dest_link"
            os.symlink(dir_a, link_dir)

            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            preexisting_in_b = dir_b / "clone-safe-dst.qcow2"
            preexisting_in_b.write_bytes(b"preexisting-in-dir-b-must-survive")
            dom_uuid, _dom = self._define_vm("clone-safe-src", vda=vda)

            plan = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-safe-dst", storage_dir=str(link_dir))
            self.assertTrue(plan["canProceed"], msg=plan["blockers"])
            dest_disk = Path(plan["disks"][0]["destPath"])

            # 1. Cancellation with concurrent external VM + disk at destination:
            #    NEITHER the VM NOR the disk is deleted, and BOTH are reported in partialArtifacts!
            class _FakeCancelWithConcurrentClient:
                def __init__(self, argv: list[str], **_kwargs: Any) -> None:
                    self.returncode = -15
                    self.terminated = False
                    self._r, self._w = os.pipe()
                    self.stdout = os.fdopen(self._r, "r")
                    os.write(self._w, b"Cloning 5%...\n")
                    dest_disk.write_bytes(b"other-clients-disk-data")
                    ext_xml = f"""
<domain type='test'>
  <name>clone-safe-dst</name>
  <uuid>{uuid_mod.uuid4()}</uuid>
  <memory unit='MiB'>512</memory><vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{dest_disk}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
  </devices>
</domain>
""".strip()
                    self.conn_ref.defineXML(ext_xml)
                    os.close(self._w)

                def poll(self):
                    return -15 if self.terminated else None

                def terminate(self):
                    self.terminated = True

                def kill(self):
                    self.terminated = True

                def wait(self, timeout=None):
                    return -15

            _FakeCancelWithConcurrentClient.conn_ref = self.conn
            events: list[dict[str, Any]] = []
            spawned = {"flag": False}

            def _spawn_cancel_fake(argv: list[str], **kw: Any) -> Any:
                spawned["flag"] = True
                return _FakeCancelWithConcurrentClient(argv, **kw)

            patcher, vc_calls = _patch_virt_clone_popen(_spawn_cancel_fake)
            with patcher:
                with self.assertRaises(BackendError) as ctx_can:
                    clone_mod.run_clone_job(
                        TEST_URI,
                        dom_uuid,
                        new_name="clone-safe-dst",
                        expected_config_fingerprint=plan["configFingerprint"],
                        expected_plan_fingerprint=plan["planFingerprint"],
                        storage_dir=str(link_dir),
                        emit=events.append,
                        cancel_check=lambda: spawned["flag"],
                    )
            self.assertEqual(len(vc_calls), 1)
            self._created.append("clone-safe-dst")
            self.assertEqual(ctx_can.exception.code, "CLONE_CANCELLED")
            # Both the VM and disk MUST survive untouched and be explicitly reported!
            self.assertTrue(dest_disk.exists())
            self.assertEqual(dest_disk.read_bytes(), b"other-clients-disk-data")
            self.assertIsNotNone(self.conn.lookupByName("clone-safe-dst"))
            arts = ctx_can.exception.details["partialArtifacts"]
            self.assertTrue(any("clone-safe-dst" in a for a in arts), msg=arts)
            self.assertTrue(any(str(dest_disk) in a for a in arts), msg=arts)

            # Clean up test VM & disk before testing symlink swap
            self.conn.lookupByName("clone-safe-dst").undefine()
            self._created.remove("clone-safe-dst")
            dest_disk.unlink()

            # 2. Swapping destination directory symlink to dir_b (containing preexisting file) before launch
            #    MUST fail before launching virt-clone and preserve preexisting_in_b!
            link_dir.unlink()
            os.symlink(dir_b, link_dir)
            patcher_sym, vc_calls_sym = _patch_virt_clone_popen(lambda *_a, **_kw: self.fail("virt-clone must not spawn"))
            with patcher_sym:
                with self.assertRaises(BackendError) as ctx_sym:
                    clone_mod.run_clone_job(
                        TEST_URI,
                        dom_uuid,
                        new_name="clone-safe-dst",
                        expected_config_fingerprint=plan["configFingerprint"],
                        expected_plan_fingerprint=plan["planFingerprint"],
                        storage_dir=str(link_dir),
                        emit=events.append,
                    )
            self.assertIn(ctx_sym.exception.code, ("CLONE_BLOCKED", "PLAN_CHANGED"))
            self.assertEqual(vc_calls_sym, [])
            self.assertTrue(preexisting_in_b.exists())
            self.assertEqual(preexisting_in_b.read_bytes(), b"preexisting-in-dir-b-must-survive")

    def test_phase351_fail_closed_libvirt_outage_and_peer_backing_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            dom_uuid, _dom = self._define_vm("clone-f2-src", vda=vda)

            # 1. During a libvirt outage, _report_partial_artifacts preserves files and reports status unknown!
            keep_file = root / "must-preserve.qcow2"
            keep_file.write_bytes(b"intact")
            with mock.patch.object(clone_mod, "open_connection", return_value=(None, "unavailable", "daemon down")):
                arts = clone_mod._report_partial_artifacts(
                    TEST_URI,
                    source_uuid=dom_uuid,
                    clone_name="clone-f2-dst",
                    planned_dest_paths=[str(keep_file)],
                )
            self.assertTrue(keep_file.exists())
            self.assertTrue(any("libvirt unavailable" in a.lower() for a in arts))
            self.assertTrue(any(str(keep_file) in a for a in arts))

            # 2. Destination colliding with a peer VM's on-disk backing image (missing on disk or existing)
            #    and incomplete peer snapshot metadata fail closed during inspect_clone_plan!
            peer_base = _create_image(root / "peer_base.qcow2", "qcow2", "1M")
            peer_ov = root / "peer_overlay.qcow2"
            subprocess.run(
                ["qemu-img", "create", "-f", "qcow2", "-b", str(peer_base), "-F", "qcow2", str(peer_ov), "1M"],
                check=True,
                capture_output=True,
            )
            self._define_vm("clone-f2-peer", vda=peer_ov)
            # Also check incomplete peer snapshot fails closed
            peer_dom = self.conn.lookupByName("clone-f2-peer")
            fake_snap = mock.Mock()
            fake_snap.getName.return_value = "legacy-uuid-only"
            fake_snap.getXMLDesc.return_value = f"<domainsnapshot><name>legacy-uuid-only</name><domain><uuid>{peer_dom.UUIDString()}</uuid></domain></domainsnapshot>"

            real_open = clone_mod.open_connection

            def _open_incomplete_snap(uri: str, *, require_write: bool = False):
                c, st, err = real_open(uri, require_write=require_write)
                if c is None:
                    return c, st, err

                class _DW:
                    def __init__(self, inner: Any) -> None:
                        self._inner = inner

                    def __getattr__(self, item: str) -> Any:
                        return getattr(self._inner, item)

                    def listAllSnapshots(self, flags: int = 0) -> list[Any]:
                        if self._inner.name() == "clone-f2-peer":
                            return [fake_snap]
                        return self._inner.listAllSnapshots(flags)

                class _CW:
                    def __getattr__(self, item: str) -> Any:
                        return getattr(c, item)

                    def listAllDomains(self, flags: int = 0) -> list[Any]:
                        return [_DW(d) for d in c.listAllDomains(flags)]

                return _CW(), st, err

            with mock.patch.object(clone_mod, "open_connection", side_effect=_open_incomplete_snap):
                p_inc = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-f2-dst")
            self.assertFalse(p_inc["canProceed"])
            self.assertTrue(any("lacks complete embedded" in b.lower() for b in p_inc["blockers"]))

    def test_phase351_post_clone_verifier_rejects_shared_ext_datafile_extra_disk_and_nvram_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            nvram = _create_image(root / "src_VARS.fd", "raw", "1M")
            dom_uuid, src_dom = self._define_vm("clone-f3-src", vda=vda, nvram=nvram, mac="52:54:00:aa:11:01")
            src_xml = read_inactive_domain_xml(src_dom, libvirt)

            dest_disk = root / "clone-f3-dst.qcow2"
            dest_nvram = _create_image(root / "clone-f3-dst_VARS.fd", "raw", "1M")
            shared_ext = root / "shared_ext.raw"
            subprocess.run(
                ["qemu-img", "create", "-f", "qcow2", "-o", f"data_file={shared_ext}", str(dest_disk), "1M"],
                check=True,
                capture_output=True,
            )

            # 1. Cloned disk with external qcow2 data-file rejected by verify_cloned_domain!
            self._define_vm("clone-f3-dst", vda=dest_disk, nvram=dest_nvram, mac="52:54:00:bb:22:01")
            root_canon, root_dev, root_ino = clone_mod._dir_identity_strict(str(root))
            dest_disk_plan = [
                {
                    "target": "vda",
                    "destPath": os.path.join(root_canon, dest_disk.name),
                    "destDirCanonical": root_canon,
                    "destDirDev": root_dev,
                    "destDirIno": root_ino,
                    "sourceFormat": "qcow2",
                    "sourceVirtualSizeBytes": 1024 * 1024,
                }
            ]
            nv_plan = {
                "sourcePath": str(nvram),
                "sourceExists": True,
                "destPath": os.path.join(root_canon, dest_nvram.name),
                "destDirCanonical": root_canon,
                "destDirDev": root_dev,
                "destDirIno": root_ino,
            }
            with self.assertRaises(BackendError) as ctx_ext:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-f3-dst",
                    expected_writable_plans=dest_disk_plan,
                    expected_nvram_plan=nv_plan,
                )
            self.assertEqual(ctx_ext.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("external qcow2 data file", ctx_ext.exception.message.lower())

            # 2. Extra unexpected writable disk pointing to source storage rejected!
            dest_disk.unlink()
            _create_image(dest_disk, "qcow2", "1M")
            self.conn.lookupByName("clone-f3-dst").undefine()
            self._created.remove("clone-f3-dst")
            self._define_vm("clone-f3-dst", vda=dest_disk, sdb=vda, nvram=dest_nvram, mac="52:54:00:bb:22:01")
            with self.assertRaises(BackendError) as ctx_extra:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-f3-dst",
                    expected_writable_plans=dest_disk_plan,
                    expected_nvram_plan=nv_plan,
                )
            self.assertEqual(ctx_extra.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("do not match planned targets", ctx_extra.exception.message.lower())

            # 3. Clone NVRAM path mismatch & missing NVRAM file when source NVRAM existed -> rejected!
            self.conn.lookupByName("clone-f3-dst").undefine()
            self._created.remove("clone-f3-dst")
            wrong_nvram = root / "different_VARS.fd"
            self._define_vm("clone-f3-dst", vda=dest_disk, nvram=wrong_nvram, mac="52:54:00:bb:22:01")
            with self.assertRaises(BackendError) as ctx_nv:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-f3-dst",
                    expected_writable_plans=dest_disk_plan,
                    expected_nvram_plan=nv_plan,
                )
            self.assertEqual(ctx_nv.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("does not match reviewed destination", ctx_nv.exception.message.lower())

            # 4. Missing NVRAM file when sourceExists=True -> rejected; when sourceExists=False (deferred) -> allowed!
            dest_nvram.unlink()
            self.conn.lookupByName("clone-f3-dst").undefine()
            self._created.remove("clone-f3-dst")
            self._define_vm("clone-f3-dst", vda=dest_disk, nvram=dest_nvram, mac="52:54:00:bb:22:01")
            with self.assertRaises(BackendError) as ctx_missing_nv:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-f3-dst",
                    expected_writable_plans=dest_disk_plan,
                    expected_nvram_plan=nv_plan,
                )
            self.assertEqual(ctx_missing_nv.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("was not created on disk", ctx_missing_nv.exception.message.lower())

            deferred_nv_plan = {**nv_plan, "sourceExists": False}
            res_deferred = clone_mod.verify_cloned_domain(
                self.conn,
                libvirt,
                source_uuid=dom_uuid,
                source_xml=src_xml,
                clone_name="clone-f3-dst",
                expected_writable_plans=dest_disk_plan,
                expected_nvram_plan=deferred_nv_plan,
            )
            self.assertEqual(res_deferred["cloneName"], "clone-f3-dst")

    def test_phase351_preflight_rejects_shareable_transient_and_diskless_vms(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2", "1M")
            sdb = _create_image(root / "sdb.raw", "raw", "1M")
            iso = _create_image(root / "cd.iso", "raw", "1M")

            # 1. Shareable first disk + normal second disk -> rejected (prevents virt-clone --file shift!)
            sh_uuid = str(uuid_mod.uuid4())
            self.conn.defineXML(
                f"""<domain type='test'><name>clone-f4-share</name><uuid>{sh_uuid}</uuid>
                <memory unit='MiB'>512</memory><vcpu>1</vcpu><os><type arch='x86_64'>hvm</type></os>
                <devices>
                  <disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='{vda}'/><target dev='vda' bus='virtio'/><shareable/></disk>
                  <disk type='file' device='disk'><driver name='qemu' type='raw'/><source file='{sdb}'/><target dev='sdb' bus='sata'/></disk>
                </devices></domain>"""
            )
            self._created.append("clone-f4-share")
            p_sh = clone_mod.inspect_clone_plan(TEST_URI, sh_uuid, new_name="clone-f4-share-dst")
            self.assertFalse(p_sh["canProceed"])
            self.assertTrue(any("shareable" in b.lower() for b in p_sh["blockers"]))

            # 2. Read-only-only (CDROM only) VM -> rejected!
            ro_uuid = str(uuid_mod.uuid4())
            self.conn.defineXML(
                f"""<domain type='test'><name>clone-f4-ro</name><uuid>{ro_uuid}</uuid>
                <memory unit='MiB'>512</memory><vcpu>1</vcpu><os><type arch='x86_64'>hvm</type></os>
                <devices>
                  <disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='{iso}'/><target dev='sdc' bus='sata'/><readonly/></disk>
                </devices></domain>"""
            )
            self._created.append("clone-f4-ro")
            p_ro = clone_mod.inspect_clone_plan(TEST_URI, ro_uuid, new_name="clone-f4-ro-dst")
            self.assertFalse(p_ro["canProceed"])
            self.assertTrue(any("no cloneable writable" in b.lower() for b in p_ro["blockers"]))

            # 3. Source disk with an on-disk backing chain -> rejected!
            ov = root / "ov.qcow2"
            subprocess.run(["qemu-img", "create", "-f", "qcow2", "-b", str(vda), "-F", "qcow2", str(ov), "1M"], check=True, capture_output=True)
            ov_uuid, _ = self._define_vm("clone-f4-ov", vda=ov)
            p_ov = clone_mod.inspect_clone_plan(TEST_URI, ov_uuid, new_name="clone-f4-ov-dst")
            self.assertFalse(p_ov["canProceed"])
            self.assertTrue(any("backing chain" in b.lower() for b in p_ov["blockers"]))

    def test_phase351_source_activation_before_or_during_clone_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            dom_uuid, src_dom = self._define_vm("clone-f5-src", vda=vda)
            plan = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-f5-dst")
            self.assertTrue(plan["canProceed"])
            dest_disk = Path(plan["disks"][0]["destPath"])

            # 1. Source starts AFTER inspect_clone_plan returns but BEFORE Popen -> aborted with INVALID_STATE!
            real_inspect = clone_mod.inspect_clone_plan

            def _start_after_inspect(*args: Any, **kwargs: Any) -> dict[str, Any]:
                out = real_inspect(*args, **kwargs)
                src_dom.create()
                return out

            patcher_pre, vc_calls_pre = _patch_virt_clone_popen(lambda *_a, **_kw: self.fail("virt-clone must not spawn"))
            with mock.patch.object(clone_mod, "inspect_clone_plan", side_effect=_start_after_inspect):
                with patcher_pre:
                    with self.assertRaises(BackendError) as ctx_pre:
                        clone_mod.run_clone_job(
                            TEST_URI,
                            dom_uuid,
                            new_name="clone-f5-dst",
                            expected_config_fingerprint=plan["configFingerprint"],
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                        )
            self.assertEqual(ctx_pre.exception.code, "INVALID_STATE")
            self.assertEqual(vc_calls_pre, [])
            src_dom.destroy()

            # 2. Source starts DURING virt-clone copy -> detected post-clone as CLONE_SOURCE_CHANGED!
            class _FakeProcStartsSource:
                def __init__(self, argv: list[str], **_kwargs: Any) -> None:
                    self.returncode = 0
                    self._r, self._w = os.pipe()
                    self.stdout = os.fdopen(self._r, "r")
                    shutil.copy2(vda, dest_disk)
                    src_dom.create()
                    os.write(self._w, b"Done copying\n")
                    os.close(self._w)

                def poll(self):
                    return 0

                def wait(self, timeout=None):
                    return 0

            patcher_during, vc_calls_during = _patch_virt_clone_popen(lambda argv, **kw: _FakeProcStartsSource(argv, **kw))
            with patcher_during:
                with self.assertRaises(BackendError) as ctx_during:
                    clone_mod.run_clone_job(
                        TEST_URI,
                        dom_uuid,
                        new_name="clone-f5-dst",
                        expected_config_fingerprint=plan["configFingerprint"],
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=lambda _e: None,
                    )
            self.assertEqual(len(vc_calls_during), 1)
            self.assertEqual(ctx_during.exception.code, "CLONE_SOURCE_CHANGED")
            self.assertTrue(dest_disk.exists())
            self.assertTrue(any(str(dest_disk) in a for a in ctx_during.exception.details["partialArtifacts"]))

    def test_phase351_bounded_cancellation_kills_unresponsive_silent_child(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            dom_uuid, _dom = self._define_vm("clone-f6-src", vda=vda)
            plan = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-f6-dst")
            self.assertTrue(plan["canProceed"])
            dest_disk = Path(plan["disks"][0]["destPath"])

            # 1. Real child process that IGNORES SIGTERM and stops emitting stdout for 30 seconds!
            stubborn_script = (
                "import signal, sys, time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "print('started', flush=True); "
                "time.sleep(30)"
            )
            real_popen = subprocess.Popen
            spawned = {"flag": False}

            def _spawn_stubborn(_argv: list[str], **kwargs: Any) -> Any:
                spawned["flag"] = True
                return real_popen([sys.executable, "-c", stubborn_script], **kwargs)

            t0 = __import__("time").monotonic()
            patcher, vc_calls = _patch_virt_clone_popen(_spawn_stubborn)
            with patcher:
                with self.assertRaises(BackendError) as ctx_can:
                    clone_mod.run_clone_job(
                        TEST_URI,
                        dom_uuid,
                        new_name="clone-f6-dst",
                        expected_config_fingerprint=plan["configFingerprint"],
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=lambda _e: None,
                        cancel_check=lambda: spawned["flag"],
                        cancel_grace_seconds=0.25,
                    )
            elapsed = __import__("time").monotonic() - t0
            self.assertEqual(len(vc_calls), 1)
            self.assertEqual(ctx_can.exception.code, "CLONE_CANCELLED")
            # Must enforce bounded SIGKILL deadline well before the 30s sleep!
            self.assertLess(elapsed, 2.5, msg=f"Cancellation blocked for {elapsed:.2f}s")

            # The same silent child must be reaped without a user cancellation.
            patcher, vc_calls = _patch_virt_clone_popen(_spawn_stubborn)
            started = time.monotonic()
            with patcher, self.assertRaises(BackendError) as timed:
                clone_mod.run_clone_job(
                    TEST_URI, dom_uuid, new_name="clone-f6-dst",
                    expected_config_fingerprint=plan["configFingerprint"],
                    expected_plan_fingerprint=plan["planFingerprint"],
                    emit=lambda ev: None, timeout=0.6, cancel_grace_seconds=0.1,
                )
            self.assertEqual(len(vc_calls), 1)
            self.assertEqual(timed.exception.code, "OPERATION_TIMEOUT")
            self.assertEqual(timed.exception.details["partialArtifacts"], [])
            self.assertLess(time.monotonic() - started, 3)

            # 2. Cancellation arriving during final verification preserves artifacts and reports CLONE_CANCELLED!
            cancel_during_verify = {"flag": False}

            class _FakeFastClone:
                def __init__(self, _argv: list[str], **_kw: Any) -> None:
                    self.returncode = 0
                    self._r, self._w = os.pipe()
                    self.stdout = os.fdopen(self._r, "r")
                    shutil.copy2(vda, dest_disk)
                    clone_xml = f"""
<domain type='test'>
  <name>clone-f6-dst</name>
  <uuid>{uuid_mod.uuid4()}</uuid>
  <memory unit='MiB'>1024</memory><currentMemory unit='MiB'>1024</currentMemory><vcpu>2</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{dest_disk}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:fe:12:34'/>
      <source network='default'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>
""".strip()
                    self.conn_ref.defineXML(clone_xml)
                    os.write(self._w, b"Done\n")
                    os.close(self._w)

                def poll(self):
                    return 0

                def wait(self, timeout=None):
                    return 0

            _FakeFastClone.conn_ref = self.conn
            real_verify = clone_mod.verify_cloned_domain

            def _verify_then_cancel(*args: Any, **kwargs: Any) -> dict[str, Any]:
                cancel_during_verify["flag"] = True
                return real_verify(*args, **kwargs)

            patcher_v, _vc = _patch_virt_clone_popen(lambda argv, **kw: _FakeFastClone(argv, **kw))
            with patcher_v:
                with mock.patch.object(clone_mod, "verify_cloned_domain", side_effect=_verify_then_cancel):
                    with self.assertRaises(BackendError) as ctx_ver_can:
                        clone_mod.run_clone_job(
                            TEST_URI,
                            dom_uuid,
                            new_name="clone-f6-dst",
                            expected_config_fingerprint=plan["configFingerprint"],
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                            cancel_check=lambda: cancel_during_verify["flag"],
                        )
            self._created.append("clone-f6-dst")
            self.assertEqual(ctx_ver_can.exception.code, "CLONE_CANCELLED")
            self.assertTrue(dest_disk.exists())
            self.assertIsNotNone(self.conn.lookupByName("clone-f6-dst"))
            arts_v = ctx_ver_can.exception.details["partialArtifacts"]
            self.assertTrue(any("clone-f6-dst" in a for a in arts_v), msg=arts_v)
            self.assertTrue(any(str(dest_disk) in a for a in arts_v), msg=arts_v)

    def test_phase352_post_clone_peer_exclusivity_symlink_and_dir_revalidation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            nvram = _create_image(root / "src_VARS.fd", "raw", "1M")
            peer_disk = _create_image(root / "peer.qcow2", "qcow2", "1M")
            peer_nvram = _create_image(root / "peer_VARS.fd", "raw", "1M")
            dom_uuid, src_dom = self._define_vm("clone-352-src", vda=vda, nvram=nvram, mac="52:54:00:aa:35:01")
            self._define_vm("clone-352-peer", vda=peer_disk, nvram=peer_nvram, mac="52:54:00:aa:35:02")

            plan = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-352-dst")
            self.assertTrue(plan["canProceed"], msg=plan["blockers"])
            dest_disk = Path(plan["disks"][0]["destPath"])
            dest_nvram = Path(plan["nvram"]["destPath"])
            w_plans = [d for d in plan["disks"] if d["action"] == "clone"]
            src_xml = read_inactive_domain_xml(src_dom, libvirt)

            # Scenario 1: Another VM attaches dest_disk during cloning -> rejected by verify_cloned_domain!
            shutil.copy2(vda, dest_disk)
            shutil.copy2(nvram, dest_nvram)
            self._define_vm("clone-352-dst", vda=dest_disk, nvram=dest_nvram, mac="52:54:00:bb:35:01")
            self._define_vm("clone-352-thief", vda=dest_disk, mac="52:54:00:bb:35:02")
            with self.assertRaises(BackendError) as ctx_peer:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-352-dst",
                    expected_writable_plans=w_plans,
                    expected_nvram_plan=plan["nvram"],
                )
            self.assertEqual(ctx_peer.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("shared with another vm", ctx_peer.exception.message.lower())
            self.conn.lookupByName("clone-352-thief").undefine()
            self._created.remove("clone-352-thief")

            # Scenario 2: Destination file replaced by symlink to peer VM's writable disk -> rejected!
            dest_disk.unlink()
            os.symlink(peer_disk, dest_disk)
            with self.assertRaises(BackendError) as ctx_sym:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-352-dst",
                    expected_writable_plans=w_plans,
                    expected_nvram_plan=plan["nvram"],
                )
            self.assertEqual(ctx_sym.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("symbolic link", ctx_sym.exception.message.lower())
            self.assertTrue(peer_disk.exists())

            # Scenario 3: Destination NVRAM replaced by symlink to peer's NVRAM -> rejected!
            dest_disk.unlink()
            shutil.copy2(vda, dest_disk)
            dest_nvram.unlink()
            os.symlink(peer_nvram, dest_nvram)
            with self.assertRaises(BackendError) as ctx_nvsym:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-352-dst",
                    expected_writable_plans=w_plans,
                    expected_nvram_plan=plan["nvram"],
                )
            self.assertEqual(ctx_nvsym.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("symbolic link", ctx_nvsym.exception.message.lower())

            # Scenario 4: Another VM attaches dest_nvram -> rejected!
            dest_nvram.unlink()
            shutil.copy2(nvram, dest_nvram)
            self._define_vm("clone-352-nvthief", vda=peer_disk, nvram=dest_nvram, mac="52:54:00:bb:35:03")
            with self.assertRaises(BackendError) as ctx_nvpeer:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-352-dst",
                    expected_writable_plans=w_plans,
                    expected_nvram_plan=plan["nvram"],
                )
            self.assertEqual(ctx_nvpeer.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("shared with another vm", ctx_nvpeer.exception.message.lower())

    def test_phase352_destination_image_integrity_format_capacity_driver_and_corrupt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            dom_uuid, src_dom = self._define_vm("clone-352-img-src", vda=vda, mac="52:54:00:aa:35:11")
            plan = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-352-img-dst")
            self.assertTrue(plan["canProceed"], msg=plan["blockers"])
            dest_disk = Path(plan["disks"][0]["destPath"])
            w_plans = [d for d in plan["disks"] if d["action"] == "clone"]
            src_xml = read_inactive_domain_xml(src_dom, libvirt)

            # 1. Empty 0-byte file for 1 MiB qcow2 source -> rejected!
            dest_disk.write_bytes(b"")
            self._define_vm("clone-352-img-dst", vda=dest_disk, mac="52:54:00:bb:35:11")
            with self.assertRaises(BackendError) as ctx_empty:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-352-img-dst",
                    expected_writable_plans=w_plans,
                    expected_nvram_plan=None,
                )
            self.assertEqual(ctx_empty.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("format", ctx_empty.exception.message.lower())

            # 2. Valid 2 MiB qcow2 for 1 MiB source (virtual capacity mismatch) -> rejected!
            dest_disk.unlink()
            _create_image(dest_disk, "qcow2", "2M")
            with self.assertRaises(BackendError) as ctx_cap:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-352-img-dst",
                    expected_writable_plans=w_plans,
                    expected_nvram_plan=None,
                )
            self.assertEqual(ctx_cap.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("virtual capacity", ctx_cap.exception.message.lower())

            # 3. Valid 1 MiB qcow2 but XML declares <driver type='raw'/> -> rejected!
            dest_disk.unlink()
            _create_image(dest_disk, "qcow2", "1M")
            bad_drv_dom = self.conn.lookupByName("clone-352-img-dst")
            bad_drv_xml = read_inactive_domain_xml(bad_drv_dom, libvirt).replace("type='qcow2'", "type='raw'")
            self.conn.defineXML(bad_drv_xml)
            with self.assertRaises(BackendError) as ctx_drv:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-352-img-dst",
                    expected_writable_plans=w_plans,
                    expected_nvram_plan=None,
                )
            self.assertEqual(ctx_drv.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("xml driver format", ctx_drv.exception.message.lower())

            # Restore XML driver to qcow2, then corrupt the qcow2 image -> caught by qemu-img check!
            self.conn.defineXML(bad_drv_xml.replace("type='raw'", "type='qcow2'"))
            raw_bytes = bytearray(dest_disk.read_bytes())
            # Truncate qcow2 body after header so refcount/L1 tables are broken
            dest_disk.write_bytes(bytes(raw_bytes[:512]))
            with self.assertRaises(BackendError) as ctx_corrupt:
                clone_mod.verify_cloned_domain(
                    self.conn,
                    libvirt,
                    source_uuid=dom_uuid,
                    source_xml=src_xml,
                    clone_name="clone-352-img-dst",
                    expected_writable_plans=w_plans,
                    expected_nvram_plan=None,
                )
            self.assertEqual(ctx_corrupt.exception.code, "CLONE_VERIFICATION_FAILED")

    def test_phase352_verification_exception_preserves_artifacts_and_lookup_error_reported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            dom_uuid, _dom = self._define_vm("clone-352-exc-src", vda=vda, mac="52:54:00:aa:35:21")
            plan = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-352-exc-dst")
            self.assertTrue(plan["canProceed"])
            dest_disk = Path(plan["disks"][0]["destPath"])

            class _FakeCreateThenExplode:
                def __init__(self, _argv: list[str], **_kw: Any) -> None:
                    self.returncode = 0
                    self._r, self._w = os.pipe()
                    self.stdout = os.fdopen(self._r, "r")
                    shutil.copy2(vda, dest_disk)
                    self.conn_ref.defineXML(
                        f"""<domain type='test'><name>clone-352-exc-dst</name><uuid>{uuid_mod.uuid4()}</uuid>
                        <memory unit='MiB'>1024</memory><currentMemory unit='MiB'>1024</currentMemory><vcpu>2</vcpu>
                        <os><type arch='x86_64'>hvm</type></os>
                        <devices><disk type='file' device='disk'><driver name='qemu' type='qcow2'/>
                        <source file='{dest_disk}'/><target dev='vda' bus='virtio'/></disk></devices></domain>"""
                    )
                    os.write(self._w, b"Clone done\n")
                    os.close(self._w)

                def poll(self):
                    return 0

                def wait(self, timeout=None):
                    return 0

            _FakeCreateThenExplode.conn_ref = self.conn

            # 1. Ordinary libvirtError raised inside verification (e.g., clone_dom.isPersistent())
            #    MUST return CLONE_VERIFICATION_FAILED with partialArtifacts (NEVER INTERNAL_ERROR)!
            patcher, _vc = _patch_virt_clone_popen(lambda argv, **kw: _FakeCreateThenExplode(argv, **kw))
            with patcher:
                with mock.patch.object(
                    clone_mod,
                    "verify_cloned_domain",
                    side_effect=RuntimeError("simulated libvirtError during isPersistent()"),
                ):
                    with self.assertRaises(BackendError) as ctx_exc:
                        clone_mod.run_clone_job(
                            TEST_URI,
                            dom_uuid,
                            new_name="clone-352-exc-dst",
                            expected_config_fingerprint=plan["configFingerprint"],
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                        )
            self._created.append("clone-352-exc-dst")
            self.assertEqual(ctx_exc.exception.code, "CLONE_VERIFICATION_FAILED")
            arts = ctx_exc.exception.details.get("partialArtifacts") or []
            self.assertTrue(any("clone-352-exc-dst" in a for a in arts), msg=arts)
            self.assertTrue(any(str(dest_disk) in a for a in arts), msg=arts)

            # 2. _report_partial_artifacts MUST distinguish non-VIR_ERR_NO_DOMAIN lookup errors!
            class _FakeErr(Exception):
                def get_error_code(self) -> int:
                    return int(getattr(libvirt, "VIR_ERR_OPERATION_DENIED", 45))

            fake_conn = mock.Mock()
            fake_conn.lookupByName.side_effect = _FakeErr("permission denied")
            with mock.patch.object(clone_mod, "open_connection", return_value=(fake_conn, "rw", None)):
                arts_lookup = clone_mod._report_partial_artifacts(
                    TEST_URI,
                    source_uuid=dom_uuid,
                    clone_name="clone-352-exc-dst",
                    planned_dest_paths=[str(dest_disk)],
                )
            self.assertTrue(any("lookup failed" in a.lower() for a in arts_lookup), msg=arts_lookup)
            self.assertTrue(any(str(dest_disk) in a for a in arts_lookup), msg=arts_lookup)

    def test_phase352_cancellation_with_descendant_holding_stdout_open_is_bounded_and_clean(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            dom_uuid, _dom = self._define_vm("clone-352-desc-src", vda=vda, mac="52:54:00:aa:35:31")
            plan = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-352-desc-dst")
            self.assertTrue(plan["canProceed"])

            # Child ignores SIGTERM and spawns a sleeping descendant inheriting stdout!
            desc_script = (
                "import signal, subprocess, sys, time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                "print('child+descendant ready', flush=True); "
                "time.sleep(30)"
            )
            real_popen = subprocess.Popen
            spawned = {"flag": False}

            def _spawn_with_descendant(_argv: list[str], **kwargs: Any) -> Any:
                spawned["flag"] = True
                return real_popen([sys.executable, "-c", desc_script], **kwargs)

            t0 = __import__("time").monotonic()
            patcher, vc_calls = _patch_virt_clone_popen(_spawn_with_descendant)
            with patcher:
                with self.assertRaises(BackendError) as ctx_can:
                    clone_mod.run_clone_job(
                        TEST_URI,
                        dom_uuid,
                        new_name="clone-352-desc-dst",
                        expected_config_fingerprint=plan["configFingerprint"],
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=lambda _e: None,
                        cancel_check=lambda: spawned["flag"],
                        cancel_grace_seconds=0.15,
                    )
            elapsed = __import__("time").monotonic() - t0
            self.assertEqual(len(vc_calls), 1)
            self.assertEqual(ctx_can.exception.code, "CLONE_CANCELLED")
            # Must NOT block waiting on inherited stdout or 2s wait!
            self.assertLess(elapsed, 1.5, msg=f"Descendant-stdout cancellation blocked for {elapsed:.2f}s")

    def test_phase352_writable_removable_media_rejected_in_preflight(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "vda.qcow2", "qcow2", "1M")
            floppy = _create_image(root / "boot.img", "raw", "1M")
            cdrom = _create_image(root / "install.iso", "raw", "1M")

            # 1. Writable floppy (no <readonly/>) MUST be rejected during preflight!
            fl_uuid = str(uuid_mod.uuid4())
            self.conn.defineXML(
                f"""<domain type='test'><name>clone-352-floppy-rw</name><uuid>{fl_uuid}</uuid>
                <memory unit='MiB'>512</memory><vcpu>1</vcpu><os><type arch='x86_64'>hvm</type></os>
                <devices>
                  <disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='{vda}'/><target dev='vda' bus='virtio'/></disk>
                  <disk type='file' device='floppy'><driver name='qemu' type='raw'/><source file='{floppy}'/><target dev='fda' bus='fdc'/></disk>
                </devices></domain>"""
            )
            self._created.append("clone-352-floppy-rw")
            p_rw = clone_mod.inspect_clone_plan(TEST_URI, fl_uuid, new_name="clone-352-floppy-dst")
            self.assertFalse(p_rw["canProceed"])
            self.assertTrue(any("writable floppy" in b.lower() for b in p_rw["blockers"]), msg=p_rw["blockers"])

            # 2. Read-only floppy + read-only CDROM remain allowed as share_readonly!
            ro_uuid = str(uuid_mod.uuid4())
            self.conn.defineXML(
                f"""<domain type='test'><name>clone-352-floppy-ro</name><uuid>{ro_uuid}</uuid>
                <memory unit='MiB'>512</memory><vcpu>1</vcpu><os><type arch='x86_64'>hvm</type></os>
                <devices>
                  <disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='{vda}'/><target dev='vda' bus='virtio'/></disk>
                  <disk type='file' device='floppy'><driver name='qemu' type='raw'/><source file='{floppy}'/><target dev='fda' bus='fdc'/><readonly/></disk>
                  <disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='{cdrom}'/><target dev='sda' bus='sata'/><readonly/></disk>
                </devices></domain>"""
            )
            self._created.append("clone-352-floppy-ro")
            p_ro = clone_mod.inspect_clone_plan(TEST_URI, ro_uuid, new_name="clone-352-floppy-ro-dst")
            self.assertTrue(p_ro["canProceed"], msg=p_ro["blockers"])
            actions = {d["target"]: d["action"] for d in p_ro["disks"]}
            self.assertEqual(actions, {"vda": "clone", "fda": "share_readonly", "sda": "share_readonly"})

    def test_phase353_cancellation_kills_surviving_descendant_after_early_leader_exit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            dom_uuid, _dom = self._define_vm("clone-353-desc-src", vda=vda, mac="52:54:00:aa:35:41")
            plan = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-353-desc-dst")
            self.assertTrue(plan["canProceed"])
            dest_disk = Path(plan["disks"][0]["destPath"])

            # Descendant ignores SIGTERM, signals readiness via ready_file, waits 0.35s, then writes dest_disk!
            # Leader exits IMMEDIATELY upon SIGTERM, leaving only the descendant alive in the process group.
            desc_code = (
                "import pathlib, signal, sys, time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "pathlib.Path(sys.argv[1]).write_text('ready'); "
                "time.sleep(0.35); "
                "pathlib.Path(sys.argv[2]).write_bytes(b'descendant-wrote-after-cancel')"
            )
            leader_code = (
                "import signal, subprocess, sys, time; "
                "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); "
                "subprocess.Popen([sys.executable, '-c', sys.argv[1], sys.argv[2], sys.argv[3]]); "
                "print('leader started', flush=True); "
                "time.sleep(30)"
            )
            real_popen = subprocess.Popen

            # 1. Via cancel_check (waits explicitly until descendant creates ready_file)
            ready1 = root / "desc_ready_1"
            def _spawn_leader_1(_argv: list[str], **kwargs: Any) -> Any:
                return real_popen(
                    [sys.executable, "-c", leader_code, desc_code, str(ready1), str(dest_disk)],
                    **kwargs,
                )

            patcher1, _vc1 = _patch_virt_clone_popen(_spawn_leader_1)
            with patcher1:
                with self.assertRaises(BackendError) as ctx1:
                    clone_mod.run_clone_job(
                        TEST_URI,
                        dom_uuid,
                        new_name="clone-353-desc-dst",
                        expected_config_fingerprint=plan["configFingerprint"],
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=lambda _e: None,
                        cancel_check=lambda: ready1.exists(),
                        cancel_grace_seconds=0.15,
                    )
            self.assertEqual(ctx1.exception.code, "CLONE_CANCELLED")
            self.assertFalse(dest_disk.exists(), msg="Descendant wrote destination file before cancellation completed")
            time.sleep(0.45)
            self.assertFalse(dest_disk.exists(), msg="Surviving descendant wrote destination file AFTER cancel returned!")

            # 2. Via real SIGTERM delivered to the runner process once descendant is ready
            ready2 = root / "desc_ready_2"
            def _spawn_leader_2(_argv: list[str], **kwargs: Any) -> Any:
                return real_popen(
                    [sys.executable, "-c", leader_code, desc_code, str(ready2), str(dest_disk)],
                    **kwargs,
                )

            def _send_sigterm_when_ready() -> None:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not ready2.exists():
                    time.sleep(0.01)
                if ready2.exists():
                    os.kill(os.getpid(), signal.SIGTERM)

            sig_thread = threading.Thread(target=_send_sigterm_when_ready, daemon=True)
            sig_thread.start()
            patcher2, _vc2 = _patch_virt_clone_popen(_spawn_leader_2)
            with patcher2:
                with self.assertRaises(BackendError) as ctx2:
                    clone_mod.run_clone_job(
                        TEST_URI,
                        dom_uuid,
                        new_name="clone-353-desc-dst",
                        expected_config_fingerprint=plan["configFingerprint"],
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=lambda _e: None,
                        cancel_grace_seconds=0.15,
                    )
            sig_thread.join(timeout=2.0)
            self.assertEqual(ctx2.exception.code, "CLONE_CANCELLED")
            self.assertFalse(dest_disk.exists())
            time.sleep(0.45)
            self.assertFalse(dest_disk.exists(), msg="Surviving descendant wrote destination file after SIGTERM cancel!")

    def test_phase353_final_revalidation_detects_clone_xml_and_file_drift_during_integrity_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            dom_uuid, _dom = self._define_vm("clone-353-drift-src", vda=vda, mac="52:54:00:aa:35:51")
            plan = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-353-drift-dst")
            self.assertTrue(plan["canProceed"])
            dest_disk = Path(plan["disks"][0]["destPath"])

            class _FakeGoodClone:
                def __init__(self, _argv: list[str], **_kw: Any) -> None:
                    self.returncode = 0
                    self._r, self._w = os.pipe()
                    self.stdout = os.fdopen(self._r, "r")
                    shutil.copy2(vda, dest_disk)
                    self.conn_ref.defineXML(
                        f"""<domain type='test'><name>clone-353-drift-dst</name><uuid>{uuid_mod.uuid4()}</uuid>
                        <memory unit='MiB'>1024</memory><currentMemory unit='MiB'>1024</currentMemory><vcpu>2</vcpu>
                        <os><type arch='x86_64'>hvm</type></os>
                        <devices>
                          <disk type='file' device='disk'><driver name='qemu' type='qcow2'/>
                            <source file='{dest_disk}'/><target dev='vda' bus='virtio'/></disk>
                          <interface type='network'><mac address='52:54:00:bb:35:51'/>
                            <source network='default'/><model type='virtio'/></interface>
                        </devices></domain>"""
                    )
                    os.write(self._w, b"Clone done\n")
                    os.close(self._w)

                def poll(self):
                    return 0

                def wait(self, timeout=None):
                    return 0

            _FakeGoodClone.conn_ref = self.conn
            real_check = clone_mod._check_qcow2_integrity

            # 1. Concurrent client edits clone XML back to source disk DURING qemu-img check!
            def _mutate_clone_xml_during_check(path_str: str) -> None:
                real_check(path_str)
                cdom = self.conn.lookupByName("clone-353-drift-dst")
                cur_xml = read_inactive_domain_xml(cdom, libvirt)
                self.conn.defineXML(cur_xml.replace(str(dest_disk), str(vda)))

            patcher_a, _vca = _patch_virt_clone_popen(lambda argv, **kw: _FakeGoodClone(argv, **kw))
            with patcher_a:
                with mock.patch.object(clone_mod, "_check_qcow2_integrity", side_effect=_mutate_clone_xml_during_check):
                    with self.assertRaises(BackendError) as ctx_xml:
                        clone_mod.run_clone_job(
                            TEST_URI,
                            dom_uuid,
                            new_name="clone-353-drift-dst",
                            expected_config_fingerprint=plan["configFingerprint"],
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                        )
            self._created.append("clone-353-drift-dst")
            self.assertEqual(ctx_xml.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("configuration changed during integrity verification", ctx_xml.exception.message.lower())
            arts_a = ctx_xml.exception.details.get("partialArtifacts") or []
            self.assertTrue(any("clone-353-drift-dst" in a for a in arts_a), msg=arts_a)
            self.assertTrue(any(str(dest_disk) in a for a in arts_a), msg=arts_a)

            # Clean up before testing destination file drift during integrity check
            self.conn.lookupByName("clone-353-drift-dst").undefine()
            self._created.remove("clone-353-drift-dst")
            dest_disk.unlink()

            # 2. Destination disk inode is replaced DURING qemu-img check!
            def _swap_dest_file_during_check(path_str: str) -> None:
                real_check(path_str)
                dest_disk.unlink()
                _create_image(dest_disk, "qcow2", "2M")

            patcher_b, _vcb = _patch_virt_clone_popen(lambda argv, **kw: _FakeGoodClone(argv, **kw))
            with patcher_b:
                with mock.patch.object(clone_mod, "_check_qcow2_integrity", side_effect=_swap_dest_file_during_check):
                    with self.assertRaises(BackendError) as ctx_file:
                        clone_mod.run_clone_job(
                            TEST_URI,
                            dom_uuid,
                            new_name="clone-353-drift-dst",
                            expected_config_fingerprint=plan["configFingerprint"],
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                        )
            self._created.append("clone-353-drift-dst")
            self.assertEqual(ctx_file.exception.code, "CLONE_VERIFICATION_FAILED")
            self.assertIn("changed on disk during final verification", ctx_file.exception.message.lower())
            arts_b = ctx_file.exception.details.get("partialArtifacts") or []
            self.assertTrue(any(str(dest_disk) in a for a in arts_b), msg=arts_b)

    def test_phase40_p1_cancellation_during_verification_terminates_surviving_descendant(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            dom_uuid, _dom = self._define_vm("clone-40-p1-src", vda=vda, mac="52:54:00:aa:40:01")
            plan = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-40-p1-dst")
            self.assertTrue(plan["canProceed"])
            dest_disk = Path(plan["disks"][0]["destPath"])
            marker = root / "descendant_post_verify_write"

            # Leader copies disk, spawns a SIGTERM-ignoring descendant that waits 0.40s then writes marker,
            # and exits 0 immediately so the runner enters verification while the descendant is still alive!
            desc_code = (
                "import pathlib, signal, sys, time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "pathlib.Path(sys.argv[1]).write_text('ready'); "
                "time.sleep(0.40); "
                "pathlib.Path(sys.argv[2]).write_bytes(b'mutated-during-verify')"
            )
            leader_code = (
                "import shutil, subprocess, sys, time, pathlib\n"
                "shutil.copy2(sys.argv[1], sys.argv[2])\n"
                "subprocess.Popen([sys.executable, '-c', sys.argv[3], sys.argv[4], sys.argv[5]])\n"
                "deadline = time.monotonic() + 3.0\n"
                "while time.monotonic() < deadline and not pathlib.Path(sys.argv[4]).exists():\n"
                "    time.sleep(0.01)\n"
                "print('leader exited 0', flush=True)\n"
            )
            real_popen = subprocess.Popen
            real_check = clone_mod._check_qcow2_integrity

            for case_idx, raise_in_verify in enumerate((False, True)):
                if marker.exists():
                    marker.unlink()
                if dest_disk.exists():
                    dest_disk.unlink()
                try:
                    self.conn.lookupByName("clone-40-p1-dst").undefine()
                except libvirt.libvirtError:
                    pass
                ready_file = root / f"p1_ready_{case_idx}"
                cancel_flag = {"set": False}

                def _spawn_leader(_argv: list[str], _rf: Path = ready_file, **kwargs: Any) -> Any:
                    self.conn.defineXML(
                        f"""<domain type='test'><name>clone-40-p1-dst</name><uuid>{uuid_mod.uuid4()}</uuid>
                        <memory unit='MiB'>1024</memory><currentMemory unit='MiB'>1024</currentMemory><vcpu>2</vcpu>
                        <os><type arch='x86_64'>hvm</type></os>
                        <devices>
                          <disk type='file' device='disk'><driver name='qemu' type='qcow2'/>
                            <source file='{dest_disk}'/><target dev='vda' bus='virtio'/></disk>
                          <interface type='network'><mac address='52:54:00:bb:40:01'/>
                            <source network='default'/><model type='virtio'/></interface>
                        </devices></domain>"""
                    )
                    return real_popen(
                        [sys.executable, "-c", leader_code, str(vda), str(dest_disk), desc_code, str(_rf), str(marker)],
                        **kwargs,
                    )

                def _check_and_cancel(path_str: str, _flag: dict[str, bool] = cancel_flag, _raise: bool = raise_in_verify) -> None:
                    real_check(path_str)
                    _flag["set"] = True
                    if _raise:
                        raise RuntimeError("simulated verification error during cancel")

                patcher, _vc = _patch_virt_clone_popen(_spawn_leader)
                with patcher:
                    with mock.patch.object(clone_mod, "_check_qcow2_integrity", side_effect=_check_and_cancel):
                        with self.assertRaises(BackendError) as ctx:
                            clone_mod.run_clone_job(
                                TEST_URI,
                                dom_uuid,
                                new_name="clone-40-p1-dst",
                                expected_config_fingerprint=plan["configFingerprint"],
                                expected_plan_fingerprint=plan["planFingerprint"],
                                emit=lambda _e: None,
                                cancel_check=lambda _flag=cancel_flag: _flag["set"],
                                cancel_grace_seconds=0.10,
                            )
                if "clone-40-p1-dst" not in self._created:
                    self._created.append("clone-40-p1-dst")
                self.assertEqual(ctx.exception.code, "CLONE_CANCELLED")
                self.assertFalse(marker.exists())
                time.sleep(0.45)
                self.assertFalse(
                    marker.exists(),
                    msg=f"Surviving descendant modified disk after verification-stage cancel (raise_in_verify={raise_in_verify})",
                )

    def test_phase40_p2_unconfirmed_termination_returns_explicit_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vda = _create_image(root / "src.qcow2", "qcow2", "1M")
            dom_uuid, _dom = self._define_vm("clone-40-p2-src", vda=vda, mac="52:54:00:aa:40:11")
            plan = clone_mod.inspect_clone_plan(TEST_URI, dom_uuid, new_name="clone-40-p2-dst")
            self.assertTrue(plan["canProceed"])

            stubborn_script = (
                "import signal, time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "print('running', flush=True); "
                "time.sleep(30)"
            )
            real_popen = subprocess.Popen
            spawned_procs: list[subprocess.Popen[Any]] = []

            def _spawn_stubborn(_argv: list[str], **kwargs: Any) -> Any:
                p = real_popen([sys.executable, "-c", stubborn_script], **kwargs)
                spawned_procs.append(p)
                return p

            real_signal_fn = clone_mod._signal_clone_proc

            def _swallow_sigkill(proc: Any, sig: int, *, pgid: int | None = None) -> None:
                if sig == signal.SIGKILL:
                    return  # Simulate SIGKILL delivery failure!
                real_signal_fn(proc, sig, pgid=pgid)

            try:
                patcher, _vc = _patch_virt_clone_popen(_spawn_stubborn)
                with patcher:
                    with mock.patch.object(clone_mod, "_signal_clone_proc", side_effect=_swallow_sigkill):
                        with self.assertRaises(BackendError) as ctx:
                            clone_mod.run_clone_job(
                                TEST_URI,
                                dom_uuid,
                                new_name="clone-40-p2-dst",
                                expected_config_fingerprint=plan["configFingerprint"],
                                expected_plan_fingerprint=plan["planFingerprint"],
                                emit=lambda _e: None,
                                cancel_check=lambda: len(spawned_procs) > 0,
                                cancel_grace_seconds=0.10,
                                kill_wait_seconds=0.12,
                            )
                self.assertEqual(ctx.exception.code, "CLONE_TERMINATION_UNCONFIRMED")
                self.assertIn("may continue to change", ctx.exception.message.lower())
                self.assertFalse(ctx.exception.details.get("terminationConfirmed", True))
            finally:
                for p in spawned_procs:
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except OSError:
                        try:
                            p.kill()
                        except OSError:
                            pass
                    try:
                        p.wait(timeout=2.0)
                    except Exception:
                        pass

    def test_cli_stream_clone_rejects_arbitrary_uri(self) -> None:
        req = {
            "id": "sc-1",
            "action": "domain_clone_stream",
            "params": {"uri": "qemu+ssh://evil/system", "uuid": "550e8400-e29b-41d4-a716-446655440000"},
        }
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "backend" / "main.py"), "--stream-clone"],
            input=json.dumps(req),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0)
        lines = [json.loads(l) for l in proc.stdout.strip().splitlines() if l.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["event"], "done")
        self.assertFalse(lines[0]["ok"])
        self.assertEqual(lines[0]["error"]["code"], "INVALID_URI")

    def test_qt6_production_vm_details_clone_editor_bindings(self) -> None:
        qml6 = shutil.which("qml6")
        if qml6 is None:
            self.skipTest("qml6 binary not installed")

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
  readonly property var font: ({ family: "sans-serif", caption: 11, bodySmall: 12, body: 13, title: 15 })
  readonly property var spacing: ({ xxs: 2, xs: 4, sm: 6, md: 8, lg: 12 })
  readonly property int cornerRadius: 4
  readonly property int normalBorderWidth: 1
  readonly property color normalFill: "#222222"
  readonly property color hoverFill: "#333333"
  readonly property color selectedFill: "#444444"
  readonly property color normalBorderColor: "#555555"
  readonly property color hoverBorderColor: "#777777"
  readonly property color focusBorderColor: "#55aaff"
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
            driver_path = stub_root / "test_prod_clone.qml"
            driver_path.write_text(
                f"""
import QtQuick
import "{comp_dir}" as Prod

Item {{
  width: 380
  height: 900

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
    cloneActive: false
    domainUuid: "550e8400-e29b-41d4-a716-446655440000"
    domainName: "debian-lab"
  }}

  Component.onCompleted: {{
    var findProp = function(node, prop) {{
      if (!node) return undefined
      if (node[prop] !== undefined) return node[prop]
      var kids = node.children || []
      for (var i = 0; i < kids.length; i++) {{
        var r = findProp(kids[i], prop)
        if (r !== undefined) return r
      }}
      return undefined
    }}

    // Running VM disables Clone
    prodDetails.detailsData = {{
      uuid: prodDetails.domainUuid, name: "debian-lab", state: "running", persistent: true,
      autostart: false, vcpus: 2, currentMemoryMiB: 2048, maxMemoryMiB: 2048,
      firmware: "bios", tpm: {{ present: false }}, disks: [], interfaces: [],
      ipStatus: "unavailable", ipAddresses: [], persistentHardware: null, liveHardware: null, networkConfig: null
    }}
    var canCloneRunning = findProp(prodDetails, "canCloneNow")

    // Shutoff VM enables Clone
    prodDetails.detailsData = {{
      uuid: prodDetails.domainUuid, name: "debian-lab", state: "shutoff", persistent: true,
      autostart: false, vcpus: 2, currentMemoryMiB: 2048, maxMemoryMiB: 2048,
      firmware: "bios", tpm: {{ present: false }}, disks: [], interfaces: [],
      ipStatus: "inactive", ipAddresses: [], persistentHardware: null, liveHardware: null, networkConfig: null
    }}
    var canCloneShutoff = findProp(prodDetails, "canCloneNow")

    // Active clone job disables starting a second clone
    prodDetails.cloneActive = true
    var canCloneWhileBusy = findProp(prodDetails, "canCloneNow")

    console.log("QML_CLONE_PROD:" + JSON.stringify({{
      canCloneRunning: canCloneRunning,
      canCloneShutoff: canCloneShutoff,
      canCloneWhileBusy: canCloneWhileBusy
    }}))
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
        line = next((l for l in combined.splitlines() if "QML_CLONE_PROD:" in l), None)
        self.assertIsNotNone(line, msg=combined)
        res = json.loads(line.split("QML_CLONE_PROD:", 1)[1])
        self.assertFalse(res["canCloneRunning"])
        self.assertTrue(res["canCloneShutoff"])
        self.assertFalse(res["canCloneWhileBusy"])


if __name__ == "__main__":
    unittest.main()
