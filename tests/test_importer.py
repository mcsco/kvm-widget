"""Phase 6 OVA/VMDK Importer security, CLI, streaming runner, JS reducer, and Qt 6 tests."""

from __future__ import annotations

import errno
import gzip
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import uuid as uuid_mod
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from unittest import mock

import libvirt

from backend import importer as imp_mod
from backend import main as backend_main
from backend import wizard as wiz_mod
from backend.validation import BackendError

REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_URI = "test:///default"
CLI_SCRIPT = REPO_ROOT / "scripts" / "ova_to_qcow2.py"


def _make_confirmed_qemu_id(uid: int, gid: int) -> dict[str, Any]:
    return {
        "user": "libvirt-qemu",
        "uid": uid,
        "group": "kvm",
        "gid": gid,
        "gids": [gid],
        "source": "qemu.conf",
        "userConfirmed": True,
        "groupConfirmed": True,
        "confirmed": True,
        "setfaclAvailable": shutil.which("setfacl") is not None,
    }


def _create_real_vmdk(path: Path, size: str = "4M") -> None:
    subprocess.run(
        ["qemu-img", "create", "-f", "vmdk", str(path), size],
        check=True,
        capture_output=True,
    )


def _build_ova_tar(ova_path: Path, entries: list[tuple[str, bytes | None, str]]) -> None:
    """Create a tar archive. Entry tuple: (name, content_bytes_or_None, kind: file|symlink|hardlink|fifo)."""
    with tarfile.open(ova_path, "w") as tf:
        for name, data, kind in entries:
            ti = tarfile.TarInfo(name=name)
            if kind == "file":
                payload = data if data is not None else b""
                ti.type = tarfile.REGTYPE
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
            elif kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tf.addfile(ti)
            elif kind == "hardlink":
                ti.type = tarfile.LNKTYPE
                ti.linkname = "disk.vmdk"
                tf.addfile(ti)
            elif kind == "fifo":
                ti.type = tarfile.FIFOTYPE
                tf.addfile(ti)


def _patch_virt_install_only_popen(handler: Any):
    real_popen = subprocess.Popen

    def _dispatch(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(cmd, (list, tuple)) and cmd and "virt-install" in os.path.basename(str(cmd[0])):
            return handler(cmd, *args, **kwargs)
        return real_popen(cmd, *args, **kwargs)

    return mock.patch.object(imp_mod.subprocess, "Popen", side_effect=_dispatch)


def _patch_qemu_convert_only_popen(handler: Any):
    real_popen = subprocess.Popen

    def _dispatch(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if (
            isinstance(cmd, (list, tuple))
            and len(cmd) >= 2
            and "qemu-img" in os.path.basename(str(cmd[0]))
            and str(cmd[1]) == "convert"
        ):
            return handler(cmd, *args, **kwargs)
        return real_popen(cmd, *args, **kwargs)

    return mock.patch.object(imp_mod.subprocess, "Popen", side_effect=_dispatch)


class ImporterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = libvirt.open(TEST_URI)
        self._created_domains: list[str] = []
        self._created_pools: list[str] = []
        self._created_nets: list[str] = []

    def tearDown(self) -> None:
        for name in reversed(self._created_domains):
            try:
                d = self.conn.lookupByName(name)
                if d.isActive():
                    d.destroy()
                if d.isPersistent():
                    d.undefine()
            except Exception:
                pass
        for pname in reversed(self._created_pools):
            try:
                p = self.conn.storagePoolLookupByName(pname)
                if p.isActive():
                    p.destroy()
                if p.isPersistent():
                    p.undefine()
            except Exception:
                pass
        for nname in reversed(self._created_nets):
            try:
                n = self.conn.networkLookupByName(nname)
                if n.isActive():
                    n.destroy()
                if n.isPersistent():
                    n.undefine()
            except Exception:
                pass
        try:
            self.conn.close()
        except Exception:
            pass

    def _define_dir_pool(self, name: str, path: Path, *, active: bool = True) -> str:
        pool_uuid = str(uuid_mod.uuid4())
        xml = f"""
        <pool type='dir'>
          <name>{name}</name>
          <uuid>{pool_uuid}</uuid>
          <target><path>{path}</path></target>
        </pool>
        """
        pool = self.conn.storagePoolDefineXML(xml, 0)
        self._created_pools.append(name)
        if active:
            pool.create(0)
        return pool.UUIDString().lower()

    def test_malicious_ova_archives_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cases = [
                ("traversal.ova", [("../evil.vmdk", b"data", "file")], "ARCHIVE_PATH_TRAVERSAL"),
                ("deep_traversal.ova", [("a/../../evil.vmdk", b"data", "file")], "ARCHIVE_PATH_TRAVERSAL"),
                ("abs.ova", [("/etc/evil.vmdk", b"data", "file")], "ARCHIVE_PATH_TRAVERSAL"),
                ("symlink.ova", [("disk.vmdk", None, "symlink")], "ARCHIVE_UNSAFE_LINK"),
                ("hardlink.ova", [("disk.vmdk", b"data", "file"), ("link.vmdk", None, "hardlink")], "ARCHIVE_UNSAFE_LINK"),
                ("fifo.ova", [("pipe.vmdk", None, "fifo")], "ARCHIVE_UNSAFE_MEMBER"),
                ("dup.ova", [("disk.vmdk", b"1", "file"), ("./disk.vmdk", b"2", "file")], "ARCHIVE_DUPLICATE_MEMBER"),
                ("no_vmdk.ova", [("appliance.ovf", b"<Envelope/>", "file")], "NO_VMDK_FOUND"),
                (
                    "multi_vmdk.ova",
                    [("disk1.vmdk", b"111", "file"), ("disk2.vmdk", b"222", "file")],
                    "MULTI_VMDK_UNSUPPORTED",
                ),
            ]
            for fname, entries, expected_code in cases:
                ova = root / fname
                _build_ova_tar(ova, entries)
                with self.assertRaises(BackendError, msg=fname) as ctx:
                    imp_mod.inspect_import_source(str(ova))
                self.assertEqual(ctx.exception.code, expected_code, msg=f"{fname}: {ctx.exception.message}")

            # Excessive member count
            many_ova = root / "many.ova"
            _build_ova_tar(many_ova, [(f"f{i}.txt", b"x", "file") for i in range(5)] + [("disk.vmdk", b"d", "file")])
            with self.assertRaises(BackendError) as ctx_cnt:
                imp_mod.inspect_import_source(str(many_ova), max_ova_members=3)
            self.assertEqual(ctx_cnt.exception.code, "ARCHIVE_TOO_MANY_MEMBERS")

            # Oversized uncompressed total
            big_ova = root / "big.ova"
            _build_ova_tar(big_ova, [("disk.vmdk", b"X" * 4096, "file")])
            with self.assertRaises(BackendError) as ctx_big:
                imp_mod.inspect_import_source(str(big_ova), max_uncompressed_bytes=1024)
            self.assertEqual(ctx_big.exception.code, "ARCHIVE_TOO_LARGE")

    def test_vmdk_backing_file_external_extent_corrupt_oversized_and_gzip_bomb_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_vmdk = root / "base.vmdk"
            _create_real_vmdk(base_vmdk, "4M")

            # 1. VMDK with backing file rejected
            overlay_vmdk = root / "overlay.vmdk"
            subprocess.run(
                ["qemu-img", "create", "-f", "vmdk", "-b", str(base_vmdk), "-F", "vmdk", str(overlay_vmdk)],
                check=True,
                capture_output=True,
            )
            with self.assertRaises(BackendError) as ctx_b:
                imp_mod.inspect_vmdk_file(str(overlay_vmdk))
            self.assertEqual(ctx_b.exception.code, "VMDK_BACKING_FILE_FORBIDDEN")

            # 2. Text descriptor VMDK with parentFileNameHint rejected
            desc_parent = root / "parent.vmdk"
            desc_parent.write_text(
                '# Disk DescriptorFile\nversion=1\nparentFileNameHint="/etc/passwd"\nRW 2048 SPARSE "a.vmdk"\n',
                encoding="utf-8",
            )
            with self.assertRaises(BackendError) as ctx_p:
                imp_mod.inspect_vmdk_file(str(desc_parent))
            self.assertEqual(ctx_p.exception.code, "VMDK_BACKING_FILE_FORBIDDEN")

            # 3. Text descriptor VMDK referencing external extent rejected
            desc_ext = root / "ext.vmdk"
            desc_ext.write_text(
                '# Disk DescriptorFile\nversion=1\nCID=fffffffe\nRW 2048 FLAT "/etc/passwd" 0\n',
                encoding="utf-8",
            )
            with self.assertRaises(BackendError) as ctx_e:
                imp_mod.inspect_vmdk_file(str(desc_ext))
            self.assertEqual(ctx_e.exception.code, "VMDK_EXTERNAL_EXTENT_FORBIDDEN")

            # 4. Oversized virtual disk rejected
            with self.assertRaises(BackendError) as ctx_ov:
                imp_mod.inspect_vmdk_file(str(base_vmdk), max_virtual_bytes=1024 * 1024)
            self.assertEqual(ctx_ov.exception.code, "VMDK_OVERSIZED")

            # 5. Invalid gzip header rejected
            bad_gz = root / "notgzip.vmdk.gz"
            bad_gz.write_bytes(b"NOT_A_GZIP_FILE")
            with self.assertRaises(BackendError) as ctx_gz:
                imp_mod.inspect_import_source(str(bad_gz))
            self.assertEqual(ctx_gz.exception.code, "INVALID_ARCHIVE")

            # 6. Gzip bomb exceeding max_uncompressed_bytes rejected cleanly with staging cleaned up
            bomb_gz = root / "bomb.vmdk.gz"
            with gzip.open(bomb_gz, "wb") as fh:
                fh.write(b"\x00" * (2 * 1024 * 1024))
            stage_parent = root / "staging"
            stage_parent.mkdir()
            dest_dir = root / "out"
            dest_dir.mkdir()
            plan = imp_mod.inspect_import_plan(
                None,
                {"convertOnly": True, "name": "bomb-vm", "sourcePath": str(bomb_gz), "destDir": str(dest_dir)},
                max_uncompressed_bytes=512 * 1024,
            )
            self.assertTrue(plan["canProceed"], msg=plan)
            with self.assertRaises(BackendError) as ctx_bomb:
                imp_mod.run_import_job(
                    None,
                    {"convertOnly": True, "name": "bomb-vm", "sourcePath": str(bomb_gz), "destDir": str(dest_dir)},
                    expected_plan_fingerprint=plan["planFingerprint"],
                    emit=lambda _e: None,
                    max_uncompressed_bytes=512 * 1024,
                    staging_parent=str(stage_parent),
                )
            self.assertEqual(ctx_bomb.exception.code, "ARCHIVE_TOO_LARGE")
            self.assertEqual(list(stage_parent.iterdir()), [], "Job staging dir must be cleaned up after gzip bomb rejection")

    def test_convert_only_vmdk_vmdkgz_and_ova_end_to_end_and_standalone_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_vmdk = root / "sample.vmdk"
            _create_real_vmdk(src_vmdk, "4M")
            vmdk_bytes = src_vmdk.read_bytes()

            src_gz = root / "sample.vmdk.gz"
            with gzip.open(src_gz, "wb") as fh:
                fh.write(vmdk_bytes)

            src_ova = root / "appliance.ova"
            _build_ova_tar(
                src_ova,
                [
                    ("appliance.ovf", b"<Envelope><VirtualSystem/></Envelope>", "file"),
                    ("sample-disk1.vmdk", vmdk_bytes, "file"),
                ],
            )

            out_dir = root / "output"
            out_dir.mkdir(mode=0o755)

            for vm_name, src_path in [
                ("conv-vmdk", src_vmdk),
                ("conv-gz", src_gz),
                ("conv-ova", src_ova),
            ]:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(CLI_SCRIPT),
                        "--source",
                        str(src_path),
                        "--name",
                        vm_name,
                        "--dest-dir",
                        str(out_dir),
                        "--no-create",
                        "--json",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=f"{vm_name}: {proc.stdout}\n{proc.stderr}")
                lines = [json.loads(ln) for ln in proc.stdout.strip().splitlines() if ln.strip()]
                done = lines[-1]
                self.assertEqual(done["event"], "done")
                self.assertTrue(done["ok"], msg=done)
                self.assertTrue(done["data"]["convertOnly"])
                self.assertEqual(done["data"]["virtualSizeBytes"], 4 * 1024 * 1024)
                out_qcow2 = Path(done["data"]["diskPath"])
                self.assertTrue(out_qcow2.is_file())

            # Re-running against existing output fails cleanly without overwriting
            existing_before = (out_dir / "conv-vmdk.qcow2").stat().st_ino
            proc_dup = subprocess.run(
                [
                    sys.executable,
                    str(CLI_SCRIPT),
                    "--source",
                    str(src_vmdk),
                    "--name",
                    "conv-vmdk",
                    "--dest-dir",
                    str(out_dir),
                    "--no-create",
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(proc_dup.returncode, 0)
            self.assertEqual((out_dir / "conv-vmdk.qcow2").stat().st_ino, existing_before)

    def test_full_import_plan_real_dry_run_e2e_and_verification_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            stage_parent = root / "staging"
            stage_parent.mkdir(mode=0o700)
            pool_uuid = self._define_dir_pool("imp-full-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())

            raw_vmdk = root / "disk.vmdk"
            _create_real_vmdk(raw_vmdk, "4M")
            ova_file = root / "linux-app.ova"
            _build_ova_tar(ova_file, [("linux.ovf", b"<Envelope/>", "file"), ("root.vmdk", raw_vmdk.read_bytes(), "file")])

            spec = {
                "convertOnly": False,
                "name": "imported-linux-1",
                "sourcePath": str(ova_file),
                "poolUuid": pool_uuid,
                "osVariant": "archlinux",
                "vcpus": 2,
                "memoryMiB": 1024,
                "firmware": "bios",
                "tpm": False,
                "diskBus": "virtio",
                "networkType": "network",
                "networkSource": "default",
                "nicModel": "virtio",
            }

            with mock.patch.object(imp_mod, "detect_qemu_identity", return_value=_make_confirmed_qemu_id(65530, 65530)):
                managed = imp_mod.inspect_import_plan(TEST_URI, spec)
                self.assertTrue(managed["canProceed"], managed["blockers"])
                self.assertEqual(managed["poolDiagnostics"]["severity"], "ok")
                real_access = os.access

                def deny_pool_write(path: str, mode: int) -> bool:
                    if path == str(pool_dir.resolve()) and mode & os.W_OK:
                        return False
                    return real_access(path, mode)

                with mock.patch.object(imp_mod.os, "access", side_effect=deny_pool_write):
                    blocked = imp_mod.inspect_import_plan(TEST_URI, spec)
                    self.assertFalse(blocked["canProceed"])
                    self.assertTrue(any("not writable by the current user" in b for b in blocked["blockers"]))

            with mock.patch.object(imp_mod, "detect_qemu_identity", return_value=qemu_id):
                with self.assertRaisesRegex(BackendError, "ubutnu24.04"):
                    imp_mod.inspect_import_plan(TEST_URI, dict(spec, osVariant="ubutnu24.04"))
                plan = imp_mod.inspect_import_plan(TEST_URI, spec)
                self.assertTrue(plan["canProceed"], msg=plan)
                self.assertIn("--import", plan["argvPreview"])
                self.assertIn("--tpm=none", plan["argvPreview"])
                self.assertTrue(any("OVF" in w for w in plan["warnings"]))
                dest_disk = Path(plan["destDiskPath"])

                # The OS entry may disappear during a long conversion. A retry
                # must still have a free destination and an unchanged source.
                with mock.patch.object(imp_mod, "_validate_os_variant", side_effect=[
                    "archlinux", BackendError("INVALID_PARAM", "OS entry disappeared")
                ]), self.assertRaisesRegex(BackendError, "OS entry disappeared"):
                    imp_mod.run_import_job(TEST_URI, spec, expected_plan_fingerprint=plan["planFingerprint"],
                                           emit=lambda ev: None, staging_parent=str(stage_parent))
                self.assertFalse(dest_disk.exists())
                self.assertFalse(list(stage_parent.iterdir()))

                # 1. Happy path end-to-end: real OVA extract + real qemu-img convert + mocked virt-install --import
                events: list[dict[str, Any]] = []

                def _fake_vi_import(cmd: Any, *a: Any, **kw: Any) -> Any:
                    # Destination disk MUST already exist from real qemu-img convert!
                    self.assertTrue(dest_disk.is_file())
                    self.conn.defineXML(
                        f"""<domain type='test'>
                          <name>imported-linux-1</name>
                          <uuid>{uuid_mod.uuid4()}</uuid>
                          <memory unit='MiB'>1024</memory>
                          <vcpu>2</vcpu>
                          <os><type arch='x86_64'>hvm</type></os>
                          <devices>
                            <disk type='file' device='disk'>
                              <driver name='qemu' type='qcow2'/>
                              <source file='{dest_disk}'/>
                              <target dev='vda' bus='virtio'/>
                            </disk>
                            <interface type='network'>
                              <source network='default'/>
                              <model type='virtio'/>
                            </interface>
                          </devices>
                        </domain>"""
                    )
                    self._created_domains.append("imported-linux-1")
                    return subprocess.Popen(
                        [sys.executable, "-c", "print('Domain creation completed.')"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        start_new_session=True,
                    )

                with _patch_virt_install_only_popen(_fake_vi_import):
                    res = imp_mod.run_import_job(
                        TEST_URI,
                        spec,
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=events.append,
                        staging_parent=str(stage_parent),
                    )
                self.assertFalse(res["convertOnly"])
                self.assertEqual(res["name"], "imported-linux-1")
                self.assertEqual(res["virtualSizeBytes"], 4 * 1024 * 1024)
                self.assertEqual(list(stage_parent.iterdir()), [], "Job staging dir must be removed after import")

                # 2. Real virt-install --import --dry-run --print-xml=all against the converted qcow2!
                if shutil.which("virt-install") is not None:
                    dry = subprocess.run(
                        list(plan["argvPreview"]) + ["--dry-run", "--print-xml=all"],
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(dry.returncode, 0, msg=dry.stderr or dry.stdout)
                    self.assertNotIn("<tpm", dry.stdout)
                    xml_doc = dry.stdout.split("</domain>")[0] + "</domain>"
                    root_el = ET.fromstring(xml_doc)
                    disks = wiz_mod.extract_disks_config(root_el)
                    self.assertEqual(len(disks), 1)
                    self.assertEqual(disks[0]["source"], str(dest_disk))
                    self.assertEqual(disks[0]["bus"], "virtio")

                # 3. Verification failure (e.g. extra unreviewed NIC) preserves converted qcow2 & reports partialArtifacts
                spec_bad = dict(spec, name="imported-bad-nic")
                plan_bad = imp_mod.inspect_import_plan(TEST_URI, spec_bad)
                dest_bad = Path(plan_bad["destDiskPath"])

                def _fake_vi_extra_nic(cmd: Any, *a: Any, **kw: Any) -> Any:
                    self.conn.defineXML(
                        f"""<domain type='test'>
                          <name>imported-bad-nic</name>
                          <uuid>{uuid_mod.uuid4()}</uuid>
                          <memory unit='MiB'>1024</memory>
                          <vcpu>2</vcpu>
                          <os><type arch='x86_64'>hvm</type></os>
                          <devices>
                            <disk type='file' device='disk'>
                              <driver name='qemu' type='qcow2'/>
                              <source file='{dest_bad}'/>
                              <target dev='vda' bus='virtio'/>
                            </disk>
                            <interface type='network'><source network='default'/><model type='virtio'/></interface>
                            <interface type='bridge'><source bridge='br0'/><model type='virtio'/></interface>
                          </devices>
                        </domain>"""
                    )
                    self._created_domains.append("imported-bad-nic")
                    return subprocess.Popen(
                        [sys.executable, "-c", "print('done')"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        start_new_session=True,
                    )

                with _patch_virt_install_only_popen(_fake_vi_extra_nic):
                    with self.assertRaises(BackendError) as ctx_bad:
                        imp_mod.run_import_job(
                            TEST_URI,
                            spec_bad,
                            expected_plan_fingerprint=plan_bad["planFingerprint"],
                            emit=lambda _e: None,
                            staging_parent=str(stage_parent),
                        )
                self.assertEqual(ctx_bad.exception.code, "CREATE_VERIFICATION_FAILED")
                self.assertTrue(dest_bad.is_file(), "Converted qcow2 must be preserved on verification failure")
                self.assertTrue(ctx_bad.exception.details.get("partialArtifacts"))
                self.assertEqual(list(stage_parent.iterdir()), [], "Staging dir must still be cleaned up on failure")

    def test_import_cancellation_cleans_staging_preserves_dest_and_uri_restriction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            raw_vmdk = root / "disk.vmdk"
            _create_real_vmdk(raw_vmdk, "4M")
            ova_file = root / "cancel.ova"
            _build_ova_tar(ova_file, [("disk.vmdk", raw_vmdk.read_bytes(), "file")])
            dest_dir = root / "out"
            dest_dir.mkdir()
            stage_parent = root / "staging"
            stage_parent.mkdir()

            spec = {"convertOnly": True, "name": "cancel-imp", "sourcePath": str(ova_file), "destDir": str(dest_dir)}
            plan = imp_mod.inspect_import_plan(None, spec)
            self.assertTrue(plan["canProceed"], msg=plan)
            dest_disk = Path(plan["destDiskPath"])

            with _patch_qemu_convert_only_popen(lambda cmd, **kw: subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(10)"], **kw
            )), self.assertRaises(BackendError) as timed:
                imp_mod.run_import_job(
                    None, spec, expected_plan_fingerprint=plan["planFingerprint"],
                    emit=lambda ev: None, timeout=0.6, cancel_grace_seconds=0.1,
                    staging_parent=str(stage_parent),
                )
            self.assertEqual(timed.exception.code, "OPERATION_TIMEOUT")
            self.assertFalse(list(stage_parent.iterdir()))
            self.assertFalse(list(dest_dir.iterdir()))

            ready = root / "desc_ready"
            leaked = root / "desc_leaked"
            desc_code = (
                "import signal, time, pathlib; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                f"pathlib.Path({str(ready)!r}).write_text('ok'); "
                "time.sleep(0.7); "
                f"pathlib.Path({str(leaked)!r}).write_text('LEAKED')"
            )
            leader_code = (
                "import subprocess, sys, time, pathlib; "
                f"pathlib.Path({str(dest_disk)!r}).write_bytes(b'partial-qcow2'); "
                f"subprocess.Popen([sys.executable, '-c', {desc_code!r}]); "
                "time.sleep(0.05)"
            )
            cancel_flag = {"set": False}

            def _arm_cancel() -> None:
                dl = time.monotonic() + 3.0
                while time.monotonic() < dl and not ready.exists():
                    time.sleep(0.02)
                cancel_flag["set"] = True

            t = threading.Thread(target=_arm_cancel, daemon=True)
            t.start()

            with _patch_qemu_convert_only_popen(
                lambda cmd, *a, **kw: subprocess.Popen(
                    [sys.executable, "-c", leader_code],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    start_new_session=True,
                )
            ):
                with self.assertRaises(BackendError) as ctx_can:
                    imp_mod.run_import_job(
                        None,
                        spec,
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=lambda _e: None,
                        cancel_check=lambda: cancel_flag["set"],
                        cancel_grace_seconds=0.12,
                        kill_wait_seconds=1.0,
                        staging_parent=str(stage_parent),
                    )
            t.join(timeout=2.0)
            self.assertEqual(ctx_can.exception.code, "IMPORT_CANCELLED")
            self.assertEqual(list(stage_parent.iterdir()), [], "Job-owned staging dir MUST be removed on cancel")
            self.assertTrue(dest_disk.exists(), "Partial destination file must be preserved on cancel")
            self.assertTrue(ctx_can.exception.details.get("partialArtifacts"))
            time.sleep(0.75)
            self.assertFalse(leaked.exists(), "SIGTERM-ignoring descendant survived import cancellation!")

            # CLI --stream-import rejects arbitrary URIs & test:///default without --allow-test-uri
            for bad_uri in ("qemu+ssh://root@example/system", TEST_URI):
                p = subprocess.run(
                    [sys.executable, str(REPO_ROOT / "backend" / "main.py"), "--stream-import"],
                    input=json.dumps({"id": "imp1", "params": {"uri": bad_uri, "spec": {}, "planFingerprint": "a" * 64}}),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                lines = [json.loads(ln) for ln in p.stdout.strip().splitlines() if ln.strip()]
                self.assertFalse(lines[-1]["ok"])
                self.assertEqual(lines[-1]["error"]["code"], "INVALID_URI")

    def test_phase61_p0_1_concurrent_destination_creation_never_overwrites(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_vmdk = root / "src.vmdk"
            _create_real_vmdk(src_vmdk, "4M")
            out_dir = root / "out"
            out_dir.mkdir(mode=0o755)
            spec = {"convertOnly": True, "name": "race-vm", "sourcePath": str(src_vmdk), "destDir": str(out_dir)}
            plan = imp_mod.inspect_import_plan(None, spec)
            self.assertTrue(plan["canProceed"], msg=plan)
            dest_disk = Path(plan["destDiskPath"])
            precious = b"PRECIOUS-EXISTING-DATA-DO-NOT-CLOBBER"

            # 1. Real qemu-img convert writes to staging; another process creates dest_disk before publish!
            real_publish = imp_mod._publish_file_no_replace

            def _create_conflict_right_before_publish(staged: str, dest: str) -> None:
                Path(dest).write_bytes(precious)
                return real_publish(staged, dest)

            with mock.patch.object(imp_mod, "_publish_file_no_replace", side_effect=_create_conflict_right_before_publish):
                with self.assertRaises(BackendError) as ctx:
                    imp_mod.run_import_job(
                        None,
                        spec,
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=lambda _e: None,
                    )
            self.assertEqual(ctx.exception.code, "DESTINATION_EXISTS")
            self.assertEqual(dest_disk.read_bytes(), precious, "Concurrently created destination MUST remain byte-for-byte unchanged!")
            self.assertTrue(ctx.exception.details.get("partialArtifacts"))
            # Ensure no leftover .kvm-widget-stage-* staging dir remains in out_dir
            self.assertEqual([p.name for p in out_dir.iterdir()], ["race-vm.qcow2"])

            # 2. Fallback to renameat2(RENAME_NOREPLACE) when os.link raises EOPNOTSUPP also preserves existing file
            staged_dummy = out_dir / ".staged.tmp"
            staged_dummy.write_bytes(b"NEW-DATA")
            with mock.patch.object(imp_mod.os, "link", side_effect=OSError(imp_mod.errno.EOPNOTSUPP, "no hardlinks")):
                with self.assertRaises(BackendError) as ctx2:
                    imp_mod._publish_file_no_replace(str(staged_dummy), str(dest_disk))
            self.assertEqual(ctx2.exception.code, "DESTINATION_EXISTS")
            self.assertEqual(dest_disk.read_bytes(), precious)
            # And succeeds cleanly when target does not exist
            fresh_dest = out_dir / "fresh-atomic.qcow2"
            with mock.patch.object(imp_mod.os, "link", side_effect=OSError(imp_mod.errno.EOPNOTSUPP, "no hardlinks")):
                imp_mod._publish_file_no_replace(str(staged_dummy), str(fresh_dest))
            self.assertEqual(fresh_dest.read_bytes(), b"NEW-DATA")

    def test_phase61_p1_2_replacement_during_peer_inspection_and_mtime_drift_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            pool_uuid = self._define_dir_pool("imp-p12-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())
            src_vmdk = root / "src.vmdk"
            _create_real_vmdk(src_vmdk, "4M")

            # 1. Replace staged qcow2 with an 8-byte file during peer inspection -> rejected & NEVER published!
            spec_conv = {"convertOnly": True, "name": "swap-vm", "sourcePath": str(src_vmdk), "poolUuid": pool_uuid}
            with mock.patch.object(imp_mod, "detect_qemu_identity", return_value=qemu_id):
                plan = imp_mod.inspect_import_plan(TEST_URI, spec_conv)
                self.assertTrue(plan["canProceed"], msg=plan)
                dest_disk = Path(plan["destDiskPath"])

                real_collect = imp_mod._collect_all_existing_storage_identities
                swapped = {"done": False}

                def _swap_staged_during_peer_scan(*a: Any, **kw: Any) -> Any:
                    if not swapped["done"]:
                        for stage in pool_dir.glob(".kvm-widget-stage-*"):
                            cand = stage / "converted.qcow2"
                            if cand.exists():
                                cand.write_bytes(b"12345678")
                                swapped["done"] = True
                    return real_collect(*a, **kw)

                with mock.patch.object(imp_mod, "_collect_all_existing_storage_identities", side_effect=_swap_staged_during_peer_scan):
                    with self.assertRaises(BackendError) as ctx_swap:
                        imp_mod.run_import_job(
                            TEST_URI,
                            spec_conv,
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                        )
                self.assertEqual(ctx_swap.exception.code, "IMPORT_VERIFICATION_FAILED")
                self.assertFalse(dest_disk.exists(), "Tampered staged image must NEVER be published to dest_disk")

                # 2. Full import: bump st_mtime_ns on published dest_disk before virt-install -> PLAN_CHANGED!
                spec_full = {
                    "convertOnly": False,
                    "name": "mtime-vm",
                    "sourcePath": str(src_vmdk),
                    "poolUuid": pool_uuid,
                    "osVariant": "archlinux",
                    "vcpus": 2,
                    "memoryMiB": 1024,
                    "firmware": "bios",
                    "tpm": False,
                    "diskBus": "virtio",
                    "networkType": "network",
                    "networkSource": "default",
                    "nicModel": "virtio",
                }
                plan_full = imp_mod.inspect_import_plan(TEST_URI, spec_full)
                self.assertTrue(plan_full["canProceed"], msg=plan_full)
                dest_full = Path(plan_full["destDiskPath"])
                real_reval_net = imp_mod._revalidate_import_network
                vi_called = {"flag": False}

                def _bump_mtime_during_net_reval(*a: Any, **kw: Any) -> None:
                    st = dest_full.stat()
                    os.utime(dest_full, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
                    return real_reval_net(*a, **kw)

                with (
                    mock.patch.object(imp_mod, "_revalidate_import_network", side_effect=_bump_mtime_during_net_reval),
                    _patch_virt_install_only_popen(lambda *a, **kw: vi_called.__setitem__("flag", True)),
                ):
                    with self.assertRaises(BackendError) as ctx_mt:
                        imp_mod.run_import_job(
                            TEST_URI,
                            spec_full,
                            expected_plan_fingerprint=plan_full["planFingerprint"],
                            emit=lambda _e: None,
                        )
                self.assertEqual(ctx_mt.exception.code, "PLAN_CHANGED")
                self.assertFalse(vi_called["flag"], "virt-install must not launch after mtime_ns drift")
                self.assertTrue(dest_full.exists(), "Published disk preserved for manual review")

    def test_phase61_p1_3_pool_backed_convert_only_fails_closed_when_libvirt_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            pool_uuid = self._define_dir_pool("imp-p13-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())
            src_vmdk = root / "src.vmdk"
            _create_real_vmdk(src_vmdk, "4M")

            spec = {"convertOnly": True, "name": "outage-vm", "sourcePath": str(src_vmdk), "poolUuid": pool_uuid}
            with mock.patch.object(imp_mod, "detect_qemu_identity", return_value=qemu_id):
                plan = imp_mod.inspect_import_plan(TEST_URI, spec)
                self.assertTrue(plan["canProceed"], msg=plan)
                dest_disk = Path(plan["destDiskPath"])

                real_open = imp_mod.open_connection
                call_count = {"n": 0}

                def _fail_second_open(uri: str, *, require_write: bool = False):
                    call_count["n"] += 1
                    if call_count["n"] >= 2:
                        return None, "unavailable", "simulated post-conversion libvirt outage"
                    return real_open(uri, require_write=require_write)

                with mock.patch.object(imp_mod, "open_connection", side_effect=_fail_second_open):
                    with self.assertRaises(BackendError) as ctx:
                        imp_mod.run_import_job(
                            TEST_URI,
                            spec,
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                        )
                self.assertEqual(ctx.exception.code, "IMPORT_VERIFICATION_FAILED")
                self.assertFalse(dest_disk.exists(), "Unverified image must not be published when peer check fails")

    def test_phase61_p1_4_verification_timeout_and_cancellation_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_vmdk = root / "src.vmdk"
            _create_real_vmdk(src_vmdk, "4M")
            out_dir = root / "out"
            out_dir.mkdir(mode=0o755)
            spec = {"convertOnly": True, "name": "ver-exc-vm", "sourcePath": str(src_vmdk), "destDir": str(out_dir)}
            plan = imp_mod.inspect_import_plan(None, spec)
            self.assertTrue(plan["canProceed"], msg=plan)

            # Case A: qemu-img check TimeoutExpired -> structured IMPORT_VERIFICATION_FAILED (never raw TimeoutExpired)
            real_run = subprocess.run

            def _timeout_on_check(cmd: Any, *a: Any, **kw: Any) -> Any:
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]) == "check":
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=60)
                return real_run(cmd, *a, **kw)

            with mock.patch.object(imp_mod.subprocess, "run", side_effect=_timeout_on_check):
                with self.assertRaises(BackendError) as ctx_to:
                    imp_mod.run_import_job(
                        None,
                        spec,
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=lambda _e: None,
                    )
            self.assertEqual(ctx_to.exception.code, "IMPORT_VERIFICATION_FAILED")
            self.assertIn("timed out", ctx_to.exception.message.lower())

            # Case B: Cancellation arrives during failed disk verification -> calls _ensure_pgid_terminated & returns IMPORT_CANCELLED!
            cancel_state = {"set": False}
            ensure_calls = {"n": 0}
            real_ensure = imp_mod._ensure_pgid_terminated

            def _fail_verify_with_cancel(*a: Any, **kw: Any) -> Any:
                cancel_state["set"] = True
                raise BackendError("IMPORT_VERIFICATION_FAILED", "simulated disk check failure")

            def _track_ensure(*a: Any, **kw: Any) -> bool:
                ensure_calls["n"] += 1
                return real_ensure(*a, **kw)

            with (
                mock.patch.object(imp_mod, "verify_converted_qcow2", side_effect=_fail_verify_with_cancel),
                mock.patch.object(imp_mod, "_ensure_pgid_terminated", side_effect=_track_ensure),
            ):
                with self.assertRaises(BackendError) as ctx_can:
                    imp_mod.run_import_job(
                        None,
                        spec,
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=lambda _e: None,
                        cancel_check=lambda: cancel_state["set"],
                    )
            self.assertEqual(ctx_can.exception.code, "IMPORT_CANCELLED")
            self.assertGreaterEqual(ensure_calls["n"], 1, "_ensure_pgid_terminated must be called on cancelled verification")

    def test_phase61_p1_5_incremental_ova_enumeration_stops_immediately_at_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ova = root / "four.ova"
            _build_ova_tar(
                ova,
                [
                    ("m1.txt", b"1", "file"),
                    ("m2.txt", b"2", "file"),
                    ("m3.txt", b"3", "file"),
                    ("disk.vmdk", b"4", "file"),
                ],
            )
            seen_members: list[str] = []
            real_next = tarfile.TarFile.next

            def _counting_next(self_tf: tarfile.TarFile):
                member = real_next(self_tf)
                if member is not None:
                    seen_members.append(member.name)
                return member

            with mock.patch.object(tarfile.TarFile, "next", _counting_next):
                with self.assertRaises(BackendError) as ctx:
                    imp_mod.inspect_import_source(str(ova), max_ova_members=1)
            self.assertEqual(ctx.exception.code, "ARCHIVE_TOO_MANY_MEMBERS")
            self.assertNotIn("m3.txt", seen_members, "Must stop immediately on 2nd header without enumerating member 3")
            self.assertNotIn("disk.vmdk", seen_members, "Must stop immediately on 2nd header without enumerating member 4")
            self.assertEqual(set(seen_members), {"m1.txt", "m2.txt"})

    def test_phase61_p2_7_staging_cleanup_failure_surfaced_explicitly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_vmdk = root / "src.vmdk"
            _create_real_vmdk(src_vmdk, "4M")
            ova_file = root / "app.ova"
            _build_ova_tar(ova_file, [("disk.vmdk", src_vmdk.read_bytes(), "file")])
            out_dir = root / "out"
            out_dir.mkdir(mode=0o755)
            stage_parent = root / "staging"
            stage_parent.mkdir(mode=0o700)

            spec = {"convertOnly": True, "name": "cleanup-warn-vm", "sourcePath": str(ova_file), "destDir": str(out_dir)}
            plan = imp_mod.inspect_import_plan(None, spec)
            self.assertTrue(plan["canProceed"], msg=plan)
            events: list[dict[str, Any]] = []

            with mock.patch.object(imp_mod.os, "rmdir", side_effect=PermissionError("simulated EACCES")):
                res = imp_mod.run_import_job(
                    None,
                    spec,
                    expected_plan_fingerprint=plan["planFingerprint"],
                    emit=events.append,
                    staging_parent=str(stage_parent),
                )
            self.assertTrue(res["convertOnly"])
            self.assertTrue(Path(res["diskPath"]).is_file())
            self.assertTrue(res.get("cleanupWarnings"), msg=res)
            self.assertTrue(res.get("residualStagingDirs"), msg=res)
            self.assertTrue(any(e.get("event") == "log" and "Warning:" in e.get("line", "") for e in events))
            # Clean up residual dirs for TemporaryDirectory teardown
            for d in res["residualStagingDirs"]:
                if os.path.isdir(d):
                    shutil.rmtree(d)

    def test_phase62_p0_1_staging_dir_replacement_preserved_never_deleted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_vmdk = root / "src.vmdk"
            _create_real_vmdk(src_vmdk, "4M")
            out_dir = root / "out"
            out_dir.mkdir(mode=0o755)
            moved_aside = root / "moved_aside"
            spec = {"convertOnly": True, "name": "stage-swap-vm", "sourcePath": str(src_vmdk), "destDir": str(out_dir)}
            plan = imp_mod.inspect_import_plan(None, spec)
            self.assertTrue(plan["canProceed"], msg=plan)

            # Case A: Replace conversion staging dir with a new directory containing precious data during verification
            real_run = subprocess.run
            replaced_info: dict[str, Path] = {}

            def _swap_stage_dir_during_check(cmd: Any, *a: Any, **kw: Any) -> Any:
                res = real_run(cmd, *a, **kw)
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]) == "check" and not replaced_info:
                    stages = list(out_dir.glob(".kvm-widget-stage-*"))
                    self.assertEqual(len(stages), 1)
                    stage_path = stages[0]
                    os.rename(stage_path, moved_aside)
                    stage_path.mkdir(mode=0o700)
                    precious = stage_path / "precious.txt"
                    precious.write_bytes(b"REPLACEMENT-DIR-MUST-SURVIVE")
                    replaced_info["dir"] = stage_path
                    replaced_info["precious"] = precious
                return res

            with mock.patch.object(imp_mod.subprocess, "run", side_effect=_swap_stage_dir_during_check):
                with self.assertRaises(BackendError) as ctx:
                    imp_mod.run_import_job(
                        None,
                        spec,
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=lambda _e: None,
                    )
            self.assertEqual(ctx.exception.code, "IMPORT_VERIFICATION_FAILED")
            self.assertTrue(replaced_info["dir"].is_dir(), "Replacement staging directory MUST NOT be deleted!")
            self.assertEqual(replaced_info["precious"].read_bytes(), b"REPLACEMENT-DIR-MUST-SURVIVE")
            self.assertIn(str(replaced_info["dir"]), ctx.exception.details.get("residualStagingDirs", []))
            self.assertTrue(ctx.exception.details.get("cleanupWarnings"))
            self.assertTrue(any(str(replaced_info["dir"]) in p for p in ctx.exception.details.get("partialArtifacts", [])))

            # Case B: Symlink replacement pointing to an unrelated victim directory must NEVER delete victim
            victim = root / "victim"
            victim.mkdir()
            victim_file = victim / "keep.txt"
            victim_file.write_bytes(b"VICTIM-SAFE")
            rec = imp_mod._create_owned_staging_dir("kvm-widget-symtest-", parent_dir=str(root))
            rec_path = Path(rec["path"])
            shutil.rmtree(rec_path)
            os.symlink(victim, rec_path)
            warn = imp_mod._remove_owned_staging_dir(rec)
            self.assertIsNotNone(warn)
            self.assertTrue(rec_path.is_symlink(), "Unowned symlink replacement must be preserved")
            self.assertTrue(victim_file.is_file() and victim_file.read_bytes() == b"VICTIM-SAFE")

            # Case C: Extraction staging dir replaced before early INVALID_VMDK failure
            bad_ova = root / "bad_extract.ova"
            _build_ova_tar(bad_ova, [("disk.vmdk", b"NOT-A-VMDK", "file")])
            stage_parent = root / "stage_parent"
            stage_parent.mkdir(mode=0o700)
            spec_ova = {"convertOnly": True, "name": "extract-swap-vm", "sourcePath": str(bad_ova), "destDir": str(out_dir)}
            plan_ova = imp_mod.inspect_import_plan(None, spec_ova)
            self.assertTrue(plan_ova["canProceed"], msg=plan_ova)
            real_inspect_vmdk = imp_mod.inspect_vmdk_file
            ext_info: dict[str, Path] = {}

            def _swap_extract_dir_then_inspect(vmdk_path: str, *a: Any, **kw: Any) -> Any:
                sdir = Path(vmdk_path).parent
                backup = root / "extract_moved"
                os.rename(sdir, backup)
                sdir.mkdir(mode=0o700)
                keep = sdir / "keep_extract.txt"
                keep.write_bytes(b"EXTRACT-REPLACEMENT-SAFE")
                ext_info["dir"] = sdir
                ext_info["keep"] = keep
                return real_inspect_vmdk(str(backup / Path(vmdk_path).name), *a, **kw)

            with mock.patch.object(imp_mod, "inspect_vmdk_file", side_effect=_swap_extract_dir_then_inspect):
                with self.assertRaises(BackendError) as ctx_ext:
                    imp_mod.run_import_job(
                        None,
                        spec_ova,
                        expected_plan_fingerprint=plan_ova["planFingerprint"],
                        emit=lambda _e: None,
                        staging_parent=str(stage_parent),
                    )
            self.assertEqual(ctx_ext.exception.code, "INVALID_VMDK")
            self.assertEqual(ext_info["keep"].read_bytes(), b"EXTRACT-REPLACEMENT-SAFE")
            self.assertIn(str(ext_info["dir"]), ctx_ext.exception.details.get("residualStagingDirs", []))

    def test_phase62_p1_2_convert_only_rejects_replacement_during_pool_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            pool_uuid = self._define_dir_pool("imp-p62-refresh-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())
            src_vmdk = root / "src.vmdk"
            _create_real_vmdk(src_vmdk, "4M")

            spec = {"convertOnly": True, "name": "refresh-swap-vm", "sourcePath": str(src_vmdk), "poolUuid": pool_uuid}
            with mock.patch.object(imp_mod, "detect_qemu_identity", return_value=qemu_id):
                plan = imp_mod.inspect_import_plan(TEST_URI, spec)
                self.assertTrue(plan["canProceed"], msg=plan)
                dest_disk = Path(plan["destDiskPath"])

                real_lookup_pool = imp_mod._lookup_pool_by_uuid

                class _SwappingPoolProxy:
                    def __init__(self, inner: Any) -> None:
                        self._inner = inner

                    def name(self) -> str:
                        return str(self._inner.name())

                    def isActive(self) -> bool:
                        return bool(self._inner.isActive())

                    def XMLDesc(self, flags: int = 0) -> str:
                        return str(self._inner.XMLDesc(flags))

                    def refresh(self, flags: int = 0) -> int:
                        # Replace published image with an 8-byte file during pool refresh!
                        tmp_rep = dest_disk.with_suffix(".rep")
                        tmp_rep.write_bytes(b"12345678")
                        os.replace(tmp_rep, dest_disk)
                        return int(self._inner.refresh(flags))

                def _wrapped_lookup(conn: Any, uuid_str: str, libvirt_mod: Any) -> Any:
                    return _SwappingPoolProxy(real_lookup_pool(conn, uuid_str, libvirt_mod))

                with mock.patch.object(imp_mod, "_lookup_pool_by_uuid", side_effect=_wrapped_lookup):
                    with self.assertRaises(BackendError) as ctx:
                        imp_mod.run_import_job(
                            TEST_URI,
                            spec,
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                        )
            self.assertEqual(ctx.exception.code, "IMPORT_VERIFICATION_FAILED")
            self.assertIn("refresh", ctx.exception.message.lower())
            self.assertTrue(ctx.exception.details.get("partialArtifacts"))
            self.assertEqual(dest_disk.read_bytes(), b"12345678")

    def test_phase62_p1_3_subprocess_launch_oserror_returns_structured_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            pool_uuid = self._define_dir_pool("imp-p62-oserror-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())
            src_vmdk = root / "src.vmdk"
            _create_real_vmdk(src_vmdk, "4M")

            # Case A: virt-install Popen raises OSError through streaming IPC entrypoint -> structured IMPORT_VM_CREATE_FAILED + partialArtifacts
            spec_full = {
                "convertOnly": False,
                "name": "vi-oserror-vm",
                "sourcePath": str(src_vmdk),
                "poolUuid": pool_uuid,
                "osVariant": "archlinux",
                "vcpus": 2,
                "memoryMiB": 1024,
                "firmware": "bios",
                "tpm": False,
                "diskBus": "virtio",
                "networkType": "network",
                "networkSource": "default",
                "nicModel": "virtio",
            }
            with mock.patch.object(imp_mod, "detect_qemu_identity", return_value=qemu_id):
                plan_full = imp_mod.inspect_import_plan(TEST_URI, spec_full)
                self.assertTrue(plan_full["canProceed"], msg=plan_full)
                dest_full = Path(plan_full["destDiskPath"])

                buf = io.StringIO()
                with (
                    _patch_virt_install_only_popen(lambda *a, **kw: (_ for _ in ()).throw(OSError(errno.ENOENT, "virt-install vanished"))),
                    mock.patch.object(imp_mod.sys, "stdout", buf),
                ):
                    rc = imp_mod.main_stream_import(
                        {
                            "id": "imp-oserr-1",
                            "params": {
                                "uri": TEST_URI,
                                "spec": spec_full,
                                "planFingerprint": plan_full["planFingerprint"],
                            },
                        },
                        default_uri=TEST_URI,
                        allow_test_uri=True,
                    )
                self.assertEqual(rc, 0)
                lines = [json.loads(ln) for ln in buf.getvalue().strip().splitlines() if ln.strip()]
                done = lines[-1]
                self.assertEqual(done["event"], "done")
                self.assertFalse(done["ok"])
                self.assertEqual(done["error"]["code"], "IMPORT_VM_CREATE_FAILED")
                self.assertTrue(dest_full.is_file(), "Published qcow2 must be retained on virt-install launch OSError")
                partials = done["error"]["details"].get("partialArtifacts") or []
                self.assertTrue(any(str(dest_full) in p for p in partials), msg=done)

            # Case B: qemu-img convert Popen raises OSError (normal & cancelled precedence)
            out_dir = root / "conv_err_out"
            out_dir.mkdir(mode=0o755)
            spec_conv = {"convertOnly": True, "name": "conv-oserr-vm", "sourcePath": str(src_vmdk), "destDir": str(out_dir)}
            plan_conv = imp_mod.inspect_import_plan(None, spec_conv)
            self.assertTrue(plan_conv["canProceed"], msg=plan_conv)

            with _patch_qemu_convert_only_popen(lambda *a, **kw: (_ for _ in ()).throw(OSError(errno.EACCES, "cannot exec qemu-img"))):
                with self.assertRaises(BackendError) as ctx_conv:
                    imp_mod.run_import_job(
                        None,
                        spec_conv,
                        expected_plan_fingerprint=plan_conv["planFingerprint"],
                        emit=lambda _e: None,
                    )
            self.assertEqual(ctx_conv.exception.code, "IMPORT_CONVERSION_FAILED")
            self.assertEqual(list(out_dir.iterdir()), [], "Job staging dir must be cleaned up after convert launch OSError")

            cancel_flag = {"set": False}

            def _raise_with_cancel(*a: Any, **kw: Any) -> Any:
                cancel_flag["set"] = True
                raise OSError(errno.EACCES, "cannot exec qemu-img")

            with _patch_qemu_convert_only_popen(_raise_with_cancel):
                with self.assertRaises(BackendError) as ctx_conv_can:
                    imp_mod.run_import_job(
                        None,
                        spec_conv,
                        expected_plan_fingerprint=plan_conv["planFingerprint"],
                        emit=lambda _e: None,
                        cancel_check=lambda: cancel_flag["set"],
                    )
            self.assertEqual(ctx_conv_can.exception.code, "IMPORT_CANCELLED")
            self.assertTrue(ctx_conv_can.exception.details.get("terminationConfirmed"))

    def test_phase62_p2_4_early_failure_attaches_cleanup_warnings_and_residuals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_ova = root / "bad_vmdk.ova"
            _build_ova_tar(bad_ova, [("disk.vmdk", b"CORRUPT-NOT-VMDK-PAYLOAD", "file")])
            out_dir = root / "out"
            out_dir.mkdir(mode=0o755)
            stage_parent = root / "staging"
            stage_parent.mkdir(mode=0o700)

            spec = {"convertOnly": True, "name": "early-cleanup-vm", "sourcePath": str(bad_ova), "destDir": str(out_dir)}
            plan = imp_mod.inspect_import_plan(None, spec)
            self.assertTrue(plan["canProceed"], msg=plan)
            events: list[dict[str, Any]] = []

            with mock.patch.object(imp_mod.os, "rmdir", side_effect=PermissionError("simulated EACCES")):
                with self.assertRaises(BackendError) as ctx:
                    imp_mod.run_import_job(
                        None,
                        spec,
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=events.append,
                        staging_parent=str(stage_parent),
                    )
            self.assertEqual(ctx.exception.code, "INVALID_VMDK")
            self.assertTrue(ctx.exception.details.get("cleanupWarnings"), msg=ctx.exception.details)
            residuals = ctx.exception.details.get("residualStagingDirs") or []
            self.assertEqual(len(residuals), 1, msg=ctx.exception.details)
            self.assertTrue(any(residuals[0] in p for p in ctx.exception.details.get("partialArtifacts", [])))
            # Clean up for TemporaryDirectory teardown
            for d in residuals:
                if os.path.isdir(d):
                    shutil.rmtree(d)

    def test_phase62_p2_5_initial_ova_inspection_honors_sigterm_cancellation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_vmdk = root / "src.vmdk"
            _create_real_vmdk(src_vmdk, "4M")
            ova = root / "four_sigterm.ova"
            _build_ova_tar(
                ova,
                [
                    ("m1.txt", b"1", "file"),
                    ("m2.txt", b"2", "file"),
                    ("m3.txt", b"3", "file"),
                    ("disk.vmdk", src_vmdk.read_bytes(), "file"),
                ],
            )
            out_dir = root / "out"
            out_dir.mkdir(mode=0o755)
            spec = {"convertOnly": True, "name": "sigterm-ova-vm", "sourcePath": str(ova), "destDir": str(out_dir)}
            plan = imp_mod.inspect_import_plan(None, spec)
            self.assertTrue(plan["canProceed"], msg=plan)

            seen_members: list[str] = []
            real_next = tarfile.TarFile.next
            sent_sig = {"done": False}

            def _sigterm_on_first_member(self_tf: tarfile.TarFile):
                member = real_next(self_tf)
                if member is not None:
                    seen_members.append(member.name)
                    if not sent_sig["done"]:
                        sent_sig["done"] = True
                        os.kill(os.getpid(), signal.SIGTERM)
                return member

            with mock.patch.object(tarfile.TarFile, "next", _sigterm_on_first_member):
                with self.assertRaises(BackendError) as ctx:
                    imp_mod.run_import_job(
                        None,
                        spec,
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=lambda _e: None,
                    )
            self.assertEqual(ctx.exception.code, "IMPORT_CANCELLED")
            self.assertEqual(set(seen_members), {"m1.txt"}, f"Expected immediate stop after first header, saw {seen_members}")
            for skipped in ("m2.txt", "m3.txt", "disk.vmdk"):
                self.assertNotIn(skipped, seen_members)

    def test_phase70_p1_1_staging_ownership_verified_before_extraction_and_conversion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_vmdk = root / "src.vmdk"
            _create_real_vmdk(src_vmdk, "4M")
            ova_file = root / "app.ova"
            _build_ova_tar(ova_file, [("disk.vmdk", src_vmdk.read_bytes(), "file")])
            out_dir = root / "out"
            out_dir.mkdir(mode=0o755)
            stage_parent = root / "stage_parent"
            stage_parent.mkdir(mode=0o700)

            # Case A: Replace extraction staging dir right when "extracting" stage event emits
            spec_ova = {"convertOnly": True, "name": "ext-preuse-vm", "sourcePath": str(ova_file), "destDir": str(out_dir)}
            plan_ova = imp_mod.inspect_import_plan(None, spec_ova)
            self.assertTrue(plan_ova["canProceed"], msg=plan_ova)
            swapped_ext: dict[str, Path] = {}

            def _emit_swap_extract(ev: dict[str, Any]) -> None:
                if ev.get("event") == "stage" and ev.get("stage") == "extracting" and not swapped_ext:
                    dirs = list(stage_parent.glob("kvm-widget-import-*"))
                    self.assertEqual(len(dirs), 1)
                    sdir = dirs[0]
                    moved = root / "moved_ext"
                    os.rename(sdir, moved)
                    sdir.mkdir(mode=0o700)
                    marker = sdir / "owner_marker.txt"
                    marker.write_bytes(b"OTHER-OWNER")
                    swapped_ext["dir"] = sdir
                    swapped_ext["marker"] = marker

            with self.assertRaises(BackendError) as ctx_ext:
                imp_mod.run_import_job(
                    None,
                    spec_ova,
                    expected_plan_fingerprint=plan_ova["planFingerprint"],
                    emit=_emit_swap_extract,
                    staging_parent=str(stage_parent),
                )
            self.assertEqual(ctx_ext.exception.code, "IMPORT_STAGING_CHANGED")
            self.assertFalse((swapped_ext["dir"] / "disk.vmdk").exists(), "Must NEVER extract into replacement staging dir")
            self.assertEqual(swapped_ext["marker"].read_bytes(), b"OTHER-OWNER")
            self.assertIn(str(swapped_ext["dir"]), ctx_ext.exception.details.get("residualStagingDirs", []))

            # Case B: Replace conversion staging dir right when "converting" log event emits -> zero qemu-img launches!
            spec_vmdk = {"convertOnly": True, "name": "conv-preuse-vm", "sourcePath": str(src_vmdk), "destDir": str(out_dir)}
            plan_vmdk = imp_mod.inspect_import_plan(None, spec_vmdk)
            self.assertTrue(plan_vmdk["canProceed"], msg=plan_vmdk)
            swapped_conv: dict[str, Path] = {}
            conv_launched = {"flag": False}

            def _emit_swap_conv(ev: dict[str, Any]) -> None:
                if ev.get("event") == "log" and "qemu-img" in str(ev.get("line", "")) and not swapped_conv:
                    dirs = list(out_dir.glob(".kvm-widget-stage-*"))
                    self.assertEqual(len(dirs), 1)
                    sdir = dirs[0]
                    moved = root / "moved_conv"
                    os.rename(sdir, moved)
                    sdir.mkdir(mode=0o700)
                    marker = sdir / "conv_marker.txt"
                    marker.write_bytes(b"OTHER-CONV-OWNER")
                    swapped_conv["dir"] = sdir
                    swapped_conv["marker"] = marker

            with _patch_qemu_convert_only_popen(lambda *a, **kw: conv_launched.__setitem__("flag", True)):
                with self.assertRaises(BackendError) as ctx_conv:
                    imp_mod.run_import_job(
                        None,
                        spec_vmdk,
                        expected_plan_fingerprint=plan_vmdk["planFingerprint"],
                        emit=_emit_swap_conv,
                    )
            self.assertEqual(ctx_conv.exception.code, "IMPORT_STAGING_CHANGED")
            self.assertFalse(conv_launched["flag"], "qemu-img convert MUST NOT launch into replacement staging dir")
            self.assertFalse((swapped_conv["dir"] / "converted.qcow2").exists())
            self.assertEqual(swapped_conv["marker"].read_bytes(), b"OTHER-CONV-OWNER")
            self.assertIn(str(swapped_conv["dir"]), ctx_conv.exception.details.get("residualStagingDirs", []))

    def test_phase70_p1_2_cleanup_refuses_untracked_files_and_preserves_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rec = imp_mod._create_owned_staging_dir("kvm-widget-untracked-", parent_dir=str(root))
            sdir = Path(rec["path"])
            # Tracked file + unrelated marker file
            tracked = sdir / "disk.vmdk"
            tracked.write_bytes(b"tracked")
            imp_mod._record_tracked_staging_file(rec, "disk.vmdk", tracked.stat(), lock_size_mtime=True)
            unrelated = sdir / "unrelated_marker.txt"
            unrelated.write_bytes(b"DO-NOT-DELETE-UNTRACKED")
            subdir = sdir / "unexpected_subdir"
            subdir.mkdir()

            warn = imp_mod._remove_owned_staging_dir(rec)
            self.assertIsNotNone(warn)
            self.assertIn("unrelated_marker.txt", warn or "")
            self.assertFalse(tracked.exists(), "Explicitly tracked job file may be removed")
            self.assertTrue(unrelated.is_file() and unrelated.read_bytes() == b"DO-NOT-DELETE-UNTRACKED")
            self.assertTrue(subdir.is_dir(), "Unexpected subdirectory must NEVER be deleted")
            self.assertTrue(sdir.is_dir(), "Staging dir with unexpected entries must be preserved")

            # Also test end-to-end: injecting unrelated file into conversion staging dir preserves it & surfaces cleanupWarnings
            src_vmdk = root / "src.vmdk"
            _create_real_vmdk(src_vmdk, "4M")
            out_dir = root / "out"
            out_dir.mkdir(mode=0o755)
            spec = {"convertOnly": True, "name": "marker-vm", "sourcePath": str(src_vmdk), "destDir": str(out_dir)}
            plan = imp_mod.inspect_import_plan(None, spec)
            self.assertTrue(plan["canProceed"], msg=plan)
            real_run = subprocess.run
            injected: dict[str, Path] = {}

            def _drop_marker_during_check(cmd: Any, *a: Any, **kw: Any) -> Any:
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]) == "check" and not injected:
                    stages = list(out_dir.glob(".kvm-widget-stage-*"))
                    self.assertEqual(len(stages), 1)
                    marker = stages[0] / "external_marker.txt"
                    marker.write_bytes(b"EXTERNAL-MARKER-SAFE")
                    injected["marker"] = marker
                    injected["dir"] = stages[0]
                return real_run(cmd, *a, **kw)

            with mock.patch.object(imp_mod.subprocess, "run", side_effect=_drop_marker_during_check):
                res = imp_mod.run_import_job(
                    None,
                    spec,
                    expected_plan_fingerprint=plan["planFingerprint"],
                    emit=lambda _e: None,
                )
            self.assertTrue(res["convertOnly"])
            self.assertTrue(injected["marker"].is_file())
            self.assertEqual(injected["marker"].read_bytes(), b"EXTERNAL-MARKER-SAFE")
            self.assertIn(str(injected["dir"]), res.get("residualStagingDirs", []))
            self.assertTrue(res.get("cleanupWarnings"))

    def test_phase70_p2_3_staging_init_failure_cleans_up_or_reports_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            stage_parent = root / "stage_parent"
            stage_parent.mkdir(mode=0o700)

            # Case A: fchmod fails, ownership-verified cleanup succeeds -> zero leftover dirs
            with mock.patch.object(imp_mod.os, "fchmod", side_effect=OSError(errno.EPERM, "simulated fchmod failure")):
                with self.assertRaises(BackendError) as ctx_clean:
                    imp_mod._create_owned_staging_dir("kvm-widget-init-", parent_dir=str(stage_parent))
            self.assertEqual(ctx_clean.exception.code, "IMPORT_STAGING_FAILED")
            self.assertEqual(list(stage_parent.iterdir()), [], "Ownership-verified cleanup must remove failed init dir")

            # Case B: fchmod fails AND rmdir fails -> residual directory explicitly reported in partialArtifacts & residualStagingDirs
            with (
                mock.patch.object(imp_mod.os, "fchmod", side_effect=OSError(errno.EPERM, "simulated fchmod failure")),
                mock.patch.object(imp_mod.os, "rmdir", side_effect=PermissionError("simulated rmdir EACCES")),
            ):
                with self.assertRaises(BackendError) as ctx_res:
                    imp_mod._create_owned_staging_dir("kvm-widget-init-", parent_dir=str(stage_parent))
            self.assertEqual(ctx_res.exception.code, "IMPORT_STAGING_FAILED")
            residuals = ctx_res.exception.details.get("residualStagingDirs") or []
            self.assertEqual(len(residuals), 1, msg=ctx_res.exception.details)
            self.assertTrue(Path(residuals[0]).is_dir())
            self.assertTrue(ctx_res.exception.details.get("cleanupWarnings"))
            self.assertTrue(any(residuals[0] in p for p in ctx_res.exception.details.get("partialArtifacts", [])))

    def test_phase751_p1_3_same_name_replacement_in_staging_preserved_never_unlinked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_vmdk = root / "src.vmdk"
            _create_real_vmdk(src_vmdk, "4M")
            out_dir = root / "out"
            out_dir.mkdir(mode=0o755)
            real_run = subprocess.run

            # Case A: Replace converted.qcow2 with a brand-new file (different inode, same name & UID) during verification
            spec_a = {"convertOnly": True, "name": "same-name-ino-vm", "sourcePath": str(src_vmdk), "destDir": str(out_dir)}
            plan_a = imp_mod.inspect_import_plan(None, spec_a)
            self.assertTrue(plan_a["canProceed"], msg=plan_a)
            rep_a: dict[str, Path] = {}

            def _replace_inode_during_check(cmd: Any, *a: Any, **kw: Any) -> Any:
                res = real_run(cmd, *a, **kw)
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]) == "check" and not rep_a:
                    stages = list(out_dir.glob(".kvm-widget-stage-*"))
                    self.assertEqual(len(stages), 1)
                    target = stages[0] / "converted.qcow2"
                    other = root / "unrelated_replacement"
                    other.write_bytes(b"UNRELATED-SAME-NAME-INODE-KEEP-ME")
                    os.replace(other, target)
                    rep_a["file"] = target
                    rep_a["dir"] = stages[0]
                return res

            with mock.patch.object(imp_mod.subprocess, "run", side_effect=_replace_inode_during_check):
                with self.assertRaises(BackendError) as ctx_a:
                    imp_mod.run_import_job(
                        None,
                        spec_a,
                        expected_plan_fingerprint=plan_a["planFingerprint"],
                        emit=lambda _e: None,
                    )
            self.assertEqual(ctx_a.exception.code, "IMPORT_VERIFICATION_FAILED")
            self.assertTrue(rep_a["file"].is_file(), "Same-name replacement file (different inode) MUST NOT be unlinked!")
            self.assertEqual(rep_a["file"].read_bytes(), b"UNRELATED-SAME-NAME-INODE-KEEP-ME")
            self.assertIn(str(rep_a["dir"]), ctx_a.exception.details.get("residualStagingDirs", []))
            self.assertTrue(ctx_a.exception.details.get("cleanupWarnings"))
            self.assertTrue(any(str(rep_a["dir"]) in p for p in ctx_a.exception.details.get("partialArtifacts", [])))
            shutil.rmtree(rep_a["dir"])

            # Case B: Overwrite converted.qcow2 in-place (same inode, changed size/mtime) during verification
            spec_b = {"convertOnly": True, "name": "same-name-inplace-vm", "sourcePath": str(src_vmdk), "destDir": str(out_dir)}
            plan_b = imp_mod.inspect_import_plan(None, spec_b)
            self.assertTrue(plan_b["canProceed"], msg=plan_b)
            rep_b: dict[str, Path] = {}

            def _overwrite_inplace_during_check(cmd: Any, *a: Any, **kw: Any) -> Any:
                res = real_run(cmd, *a, **kw)
                if isinstance(cmd, (list, tuple)) and len(cmd) >= 2 and str(cmd[1]) == "check" and not rep_b:
                    stages = list(out_dir.glob(".kvm-widget-stage-*"))
                    self.assertEqual(len(stages), 1)
                    target = stages[0] / "converted.qcow2"
                    target.write_bytes(b"INPLACE-OVERWRITE-KEEP-ME")
                    rep_b["file"] = target
                    rep_b["dir"] = stages[0]
                return res

            with mock.patch.object(imp_mod.subprocess, "run", side_effect=_overwrite_inplace_during_check):
                with self.assertRaises(BackendError) as ctx_b:
                    imp_mod.run_import_job(
                        None,
                        spec_b,
                        expected_plan_fingerprint=plan_b["planFingerprint"],
                        emit=lambda _e: None,
                    )
            self.assertEqual(ctx_b.exception.code, "IMPORT_VERIFICATION_FAILED")
            self.assertTrue(rep_b["file"].is_file(), "In-place overwritten staged file MUST NOT be unlinked!")
            self.assertEqual(rep_b["file"].read_bytes(), b"INPLACE-OVERWRITE-KEEP-ME")
            self.assertIn(str(rep_b["dir"]), ctx_b.exception.details.get("residualStagingDirs", []))
            shutil.rmtree(rep_b["dir"])

    def test_backend_state_js_import_reducer_and_plan_matching(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node binary not installed")
        js = f"""
        const fs = require('fs');
        const vm = require('vm');
        const src = fs.readFileSync({str(REPO_ROOT / 'BackendState.js')!r}, 'utf8');
        const ctx = {{}};
        vm.createContext(ctx);
        vm.runInContext(src, ctx);

        const spec = {{
          convertOnly: true,
          name: 'app-vm',
          sourcePath: '/tmp/VM Dir /app.ova',
          poolUuid: '11111111-1111-4111-8111-111111111111'
        }};
        const parsed = ctx.parseImportPlanResponse(
          {{ id: 'import-plan-1', spec }},
          false,
          JSON.stringify({{ id: 'import-plan-1', ok: true, data: Object.assign({{}}, spec, {{ canProceed: true, planFingerprint: 'c'.repeat(64) }}) }}),
          '', 'timeout', 'invalid'
        );
        if (parsed.ignored || !parsed.plan) throw new Error('Expected parsed import plan');
        if (!ctx.canCommitImportPlan('import-plan-1', spec, parsed.plan, false, '')) throw new Error('Should allow commit');
        for (const [path, expected] of [
          ['/tmp//VM Dir /./app.ova', true],
          ['/tmp/VM Dir/app.ova', false],
          ['/tmp/VM Dir /app.ova ', false],
          ['/tmp/other/../VM Dir /app.ova', false]
        ]) {{
          const draft = Object.assign({{}}, spec, {{ sourcePath: path }});
          if (ctx.canCommitImportPlan('import-plan-1', draft, parsed.plan, false, '') !== expected)
            throw new Error('Wrong import path match: ' + path);
        }}
        if (ctx.canCommitImportPlan('import-plan-1', Object.assign({{}}, spec, {{ convertOnly: false }}), parsed.plan, false, '')) {{
          throw new Error('Mode switch must invalidate plan');
        }}
        let job = ctx.startImportJobState('app-vm', '/var/lib/libvirt/images/app-vm.qcow2', true);
        if (!ctx.isImportJobActive(job)) throw new Error('Should be active');
        job = ctx.applyImportStreamLine(job, JSON.stringify({{ event: 'log', line: '(50.00/100%)' }}));
        job = ctx.clearImportJobLogs(job);
        if (job.logLines.length !== 0) throw new Error('Logs should be cleared');
        job = ctx.applyImportStreamLine(job, JSON.stringify({{ event: 'done', ok: true, data: {{ diskPath: '/var/lib/libvirt/images/app-vm.qcow2' }} }}));
        if (job.state !== 'succeeded' || ctx.isImportJobActive(job)) throw new Error('Should finish succeeded');
        console.log('JS_IMPORTER_OK');
        """
        r = subprocess.run([node, "-e", js], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, msg=r.stderr or r.stdout)
        self.assertIn("JS_IMPORTER_OK", r.stdout)

    def test_qt6_production_vm_importer_and_bounded_panel_scroll(self) -> None:
        qml6 = shutil.which("qml6")
        if qml6 is None:
            self.skipTest("qml6 binary not installed")

        with tempfile.TemporaryDirectory() as td:
            stub_root = Path(td)
            commons_dir = stub_root / "qs" / "Commons"
            ui_dir = stub_root / "qs" / "Ui"
            qs_mod_dir = stub_root / "Quickshell"
            commons_dir.mkdir(parents=True)
            ui_dir.mkdir(parents=True)
            qs_mod_dir.mkdir(parents=True)

            i18n_json = json.loads((REPO_ROOT / "i18n" / "en.json").read_text(encoding="utf-8"))
            (commons_dir / "qmldir").write_text(
                "module qs.Commons\nsingleton Color 1.0 Color.qml\nsingleton Style 1.0 Style.qml\nTranslations 1.0 Translations.qml\n"
            )
            (commons_dir / "Color.qml").write_text(
                "pragma Singleton\nimport QtQuick\nQtObject { readonly property color foreground: '#ffffff'; readonly property color accent: '#55aaff'; readonly property color warning: '#ffaa00'; readonly property color urgent: '#ff5555' }\n"
            )
            (commons_dir / "Style.qml").write_text(
                "pragma Singleton\nimport QtQuick\nQtObject {\n"
                "  readonly property QtObject font: QtObject { readonly property string family: 'Sans'; readonly property int title: 16; readonly property int body: 13; readonly property int bodySmall: 12; readonly property int caption: 11; readonly property int iconLarge: 20; readonly property int subtitle: 14; readonly property int heading: 17; readonly property int display: 26 }\n"
                "  readonly property QtObject spacing: QtObject { readonly property int xxs: 2; readonly property int xs: 4; readonly property int sm: 6; readonly property int md: 8; readonly property int lg: 12; readonly property int xl: 14; readonly property int xxl: 16; readonly property int rowPaddingX: 12; readonly property int controlPaddingX: 10; readonly property int controlHeight: 28 }\n"
                "  readonly property real cornerRadius: 6; readonly property int normalBorderWidth: 1; readonly property int selectedBorderWidth: 1\n"
                "  readonly property color normalFill: '#1a2230'; readonly property color hoverFill: '#243044'; readonly property color selectedFill: '#2a3a54'\n"
                "  readonly property color normalBorderColor: '#334155'; readonly property color hoverBorderColor: '#64748b'; readonly property color selectedBorderColor: '#55aaff'; readonly property color focusBorderColor: '#55aaff'\n"
                "  function space(n) { return n }\n"
                "}\n"
            )
            (commons_dir / "Translations.qml").write_text(
                "import QtQuick\nQtObject {\n"
                f"  readonly property var _dict: ({json.dumps(i18n_json)})\n"
                "  property url directory\n"
                "  function t(k) { var v = _dict[k]; return (typeof v === 'string') ? v : String(k) }\n"
                "  function tn(k, n) { var v = _dict[k]; if (v && typeof v === 'object') return String(Number(n) === 1 ? (v.one || v.other || k) : (v.other || v.one || k)); return t(k); }\n"
                "}\n"
            )
            (ui_dir / "qmldir").write_text(
                "module qs.Ui\nPanel 1.0 Panel.qml\nKeyboardPanel 1.0 KeyboardPanel.qml\nPanelKeyCatcher 1.0 PanelKeyCatcher.qml\nFilterInput 1.0 FilterInput.qml\nPanelToolTip 1.0 PanelToolTip.qml\n"
            )
            (ui_dir / "Panel.qml").write_text(
                "import QtQuick\nItem { property string moduleName: ''; property string ipcTarget: ''; property bool manageIpc: false; property bool opened: true; property bool popoutSwitchClosing: false; property var bar: null; property var controller: ({ show: function(){}, hide: function(){} }) }\n"
            )
            (ui_dir / "KeyboardPanel.qml").write_text(
                "import QtQuick\nItem {\n"
                "  id: kp; property var anchorItem: null; property var owner: null; property var bar: null\n"
                "  property bool open: true; property bool yielding: false; property bool centerOnBar: false; property var focusTarget: null\n"
                "  property int padding: 0\n"
                "  property real maxHeightCap: 730; property real contentWidth: 400; property real contentHeight: 600; property Component content: null\n"
                "  readonly property var loadedContent: loader.item; readonly property real loadedContentHeight: loader.item ? loader.item.implicitHeight : 0\n"
                "  function fittedContentWidth(w) { return w }\n"
                "  function fittedContentHeight(h) { return Math.min(h + 2 * padding, maxHeightCap) }\n"
                "  width: contentWidth; height: contentHeight\n"
                "  Loader { id: loader; anchors.fill: parent; anchors.margins: kp.padding; sourceComponent: kp.content }\n"
                "}\n"
            )
            (ui_dir / "PanelKeyCatcher.qml").write_text("import QtQuick\nItem { property bool blocked: false; signal closeRequested(); signal tabRequested(int d) }\n")
            (ui_dir / "FilterInput.qml").write_text("import QtQuick\nTextInput {}\n")
            (ui_dir / "PanelToolTip.qml").write_text("import QtQuick\nItem { property string text: '' }\n")
            (qs_mod_dir / "qmldir").write_text("module Quickshell\nsingleton Quickshell 1.0 Quickshell.qml\n")
            (qs_mod_dir / "Quickshell.qml").write_text("pragma Singleton\nimport QtQuick\nQtObject { function execDetached(a) {} }\n")

            mock_caps = json.dumps(backend_main.build_mock_wizard_capabilities())
            mock_snap = json.dumps(backend_main.build_mock_snapshot(5))
            harness = stub_root / "test_importer_qml.qml"
            harness.write_text(
                f"""
                import QtQuick
                import qs.Commons as Commons
                import "file://{REPO_ROOT}" as App
                import "file://{REPO_ROOT}/components" as Components

                Item {{
                  id: rootItem
                  width: 420
                  height: 1100
                  Commons.Translations {{ id: testStrings }}
                  property var capsData: {mock_caps}

                  Components.VmImporter {{
                    id: imp
                    width: 400
                    strings: testStrings
                    capabilities: rootItem.capsData
                    mutationsAllowed: true
                    mockMode: false
                    filePickerAvailable: true
                  }}

                  QtObject {{
                    id: fakeHost
                    property string connectionState: "rw"; property string connectionUri: "qemu:///system"; property string connectionError: ""
                    property string libvirtVersion: "11.0"; property bool inLibvirtGroup: true
                    property var toolsMap: ({{ "virt-manager": true, "zenity": true }}); property var primaryNetwork: ({{ name: "default", bridge: "virbr0", active: true }})
                    property int runningCount: 2; property int totalCount: 5; property var domains: ({mock_snap}).domains
                    property bool hasInventory: true; property bool inventoryStale: false; property bool mutationsAllowed: true
                    property bool consoleAllowed: true; property bool actionBusy: false; property var pendingActions: ({{}})
                    property var reconcilingActions: ({{}}); property var hardwareReconciling: ({{}})
                    property string lastError: ""; property string statusNotice: ""; property string statusNoticeKind: "info"
                    property bool planLoading: false; property var undefinePlan: null; property string undefinePlanError: ""
                    property bool relinkPlanLoading: false; property var relinkPlan: null; property string relinkPlanError: ""
                    property bool clonePlanLoading: false; property var clonePlan: null; property string clonePlanError: ""
                    property var cloneJob: ({{ state: "idle" }}); property bool cloneActive: false
                    property bool filePickerAvailable: true; property bool filePickerActive: false
                    property var pickedDiskSelection: null; property var lastAppliedNetworkResult: null
                    property string expandedUuid: ""; property var expandedDetails: null; property var expandedStats: null; property var expandedSnapshots: null
                    property bool detailsLoading: false; property string detailsError: ""
                    property var hostNetworks: []; property var hostBridges: []; property var hostPrimaryNetwork: null
                    property var storagePools: []; property var preferredPool: null; property var qemuIdentity: null
                    property var poolVolumesByUuid: ({{}}); property string poolVolumesLoadingUuid: ""
                    property var pathDiagnostics: null; property var pickedStorageDir: null
                    property bool networkStopPlanLoading: false; property var networkStopPlan: null; property string networkStopPlanError: ""
                    property bool isMockMode: false; property var wizardCapabilities: rootItem.capsData
                    property bool wizardCapabilitiesLoading: false; property string wizardCapabilitiesError: ""
                    property var wizardOsVariants: []; property var isoDiagnostics: null; property bool isoDiagLoading: false
                    property var pickedIsoFile: null; property var createPlan: null; property string createPlanReqId: ""
                    property bool createPlanLoading: false; property string createPlanError: ""
                    property var createJob: ({{ state: "idle" }}); property bool createActive: false
                    property var pickedImportFile: null; property var importPlan: null; property string importPlanReqId: ""
                    property bool importPlanLoading: false; property string importPlanError: ""
                    property var importJob: ({{ state: "idle" }}); property bool importActive: false
                    function fetchWizardCapabilities() {{}}
                    function clearImportPlan() {{}}
                  }}

                  App.KvmPanel {{
                    id: kvmPanel
                    hostWidget: fakeHost
                    importerOpen: true
                  }}

                  Component.onCompleted: {{
                    // 1. Verbatim source path with trailing space + auto name suggestion
                    imp.pickedImportFile = {{ path: "/tmp/VM Dir /my-appliance.ova ", seq: 1 }}
                    if (imp.draftSourcePath !== "/tmp/VM Dir /my-appliance.ova ") {{
                      console.error("FAIL: source path trimmed:", JSON.stringify(imp.draftSourcePath)); Qt.quit(); return
                    }}
                    imp.draftName = "my-appliance"
                    if (!imp.canInspect) {{
                      console.error("FAIL: canInspect should be true"); Qt.quit(); return
                    }}
                    // 2. Plan matching + nested spaceSummary binding
                    imp.importPlanReqId = "import-plan-1"
                    imp.importPlan = Object.assign({{}}, imp.currentSpec, {{
                      requestId: "import-plan-1",
                      canProceed: true,
                      planFingerprint: "d".repeat(64),
                      destDiskPath: "/var/lib/libvirt/images/my-appliance.qcow2",
                      sourceInfo: {{ kind: "ova", sizeBytes: 512 * 1024 * 1024 }},
                      spaceSummary: {{ requiredBytes: 4 * 1024 * 1024 * 1024, availableBytes: 418 * 1024 * 1024 * 1024 }},
                      blockers: [],
                      warnings: []
                    }})
                    if (!imp.canCommitImport || !imp.hasSummarySpace || imp.summarySpaceText.indexOf("4 GiB") < 0 || imp.summarySpaceText.indexOf("418 GiB") < 0) {{
                      console.error("FAIL: commit or spaceSummary failed:", imp.canCommitImport, imp.summarySpaceText); Qt.quit(); return
                    }}
                    // 2b. Phase 6.1 P2 #6: Invalid hardware draft MUST disable canCommitImport immediately
                    imp.draftVcpus = ""
                    imp.draftMemoryMiB = "128"
                    if (imp.canInspect || imp.canCommitImport) {{
                      console.error("FAIL: invalid draft kept canCommitImport enabled:", imp.canInspect, imp.canCommitImport); Qt.quit(); return
                    }}
                    imp.draftVcpus = "2"
                    imp.draftMemoryMiB = "2048"
                    // 3. Bounded panel height at 768p & 1080p with importer open
                    var kp = kvmPanel.children[0]
                    kp.maxHeightCap = 730
                    if (kp.contentHeight > 730) {{ console.error("FAIL: 768p overflow"); Qt.quit(); return }}
                    kp.maxHeightCap = 1000
                    if (kp.contentHeight > 1000) {{ console.error("FAIL: 1080p overflow"); Qt.quit(); return }}
                    console.log("QT6_IMPORTER_AND_PANEL_OK:" + kp.loadedContent.panelScroll.contentHeight)
                    Qt.quit()
                  }}
                }}
                """,
                encoding="utf-8",
            )

            env = dict(os.environ)
            env["QT_QPA_PLATFORM"] = "offscreen"
            env["QT_FORCE_STDERR_LOGGING"] = "1"
            env["QML2_IMPORT_PATH"] = str(stub_root)
            env["QML_IMPORT_PATH"] = str(stub_root)
            r = subprocess.run([qml6, "-I", str(stub_root), str(harness)], env=env, capture_output=True, text=True, timeout=20, check=False)
            combined = (r.stdout or "") + "\n" + (r.stderr or "")
            self.assertEqual(r.returncode, 0, msg=combined)
            self.assertIn("QT6_IMPORTER_AND_PANEL_OK:", combined, msg=combined)
            self.assertNotIn("TypeError", combined, msg=combined)
            self.assertNotIn("ReferenceError", combined, msg=combined)
            self.assertNotIn("FAIL:", combined, msg=combined)


if __name__ == "__main__":
    unittest.main()
