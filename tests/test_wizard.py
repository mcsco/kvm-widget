"""Phase 5 New VM Wizard backend, streaming runner, JS reducer, and Qt 6 production tests."""

from __future__ import annotations

import json
import os
import shutil
import signal
import stat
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

import libvirt

from backend import cloning as cloning_mod
from backend import main as backend_main
from backend import storage as stor_mod
from backend import wizard as wiz_mod
from backend.validation import BackendError

REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_URI = "test:///default"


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


def _patch_virt_install_which():
    """Patch shutil.which ONLY for virt-install so qemu-img/getfacl/etc. remain real."""
    real_which = shutil.which

    def _which(name: str, *args: Any, **kwargs: Any) -> str | None:
        if name == "virt-install":
            return "/usr/bin/virt-install"
        return real_which(name, *args, **kwargs)

    return mock.patch.object(wiz_mod.shutil, "which", side_effect=_which)


def _patch_virt_install_popen(handler: Any):
    """Patch subprocess.Popen in backend.wizard ONLY for virt-install invocations."""
    real_popen = subprocess.Popen

    def _dispatch(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if isinstance(cmd, (list, tuple)) and cmd and "virt-install" in os.path.basename(str(cmd[0])):
            return handler(cmd, *args, **kwargs)
        return real_popen(cmd, *args, **kwargs)

    return mock.patch.object(wiz_mod.subprocess, "Popen", side_effect=_dispatch)


class WizardBackendTests(unittest.TestCase):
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

    def _base_spec(self, *, pool_uuid: str, iso_path: str, name: str = "wizard-test-vm") -> dict[str, Any]:
        return {
            "name": name,
            "osVariant": "archlinux",
            "vcpus": 2,
            "memoryMiB": 1024,
            "firmware": "bios",
            "tpm": False,
            "poolUuid": pool_uuid,
            "diskSizeGiB": 1,
            "diskBus": "virtio",
            "isoPath": iso_path,
            "networkType": "network",
            "networkSource": "default",
            "nicModel": "virtio",
        }

    def test_wizard_capabilities_and_os_variants(self) -> None:
        caps = wiz_mod.inspect_wizard_capabilities(TEST_URI)
        self.assertEqual(caps["connectionState"], "rw")
        self.assertIsInstance(caps["hostMaxVcpus"], int)
        self.assertGreater(caps["hostMaxVcpus"], 0)
        self.assertIsInstance(caps["hostTotalMemoryMiB"], int)
        self.assertGreater(caps["hostTotalMemoryMiB"], 0)
        self.assertIn("test", caps["existingDomainNames"])
        self.assertIsInstance(caps["pools"], list)
        self.assertIsInstance(caps["networks"], list)
        self.assertIsInstance(caps["osVariants"], list)
        self.assertGreater(len(caps["osVariants"]), 0)

        # OS variant filtering + generic always available
        res_empty = wiz_mod.list_os_variants(query="zzzz-nonexistent-os-xyz")
        self.assertEqual(res_empty, [])
        res_gen = wiz_mod.list_os_variants(query="generic")
        self.assertTrue(any(v["shortId"] == "generic" for v in res_gen))
        res_all = wiz_mod.list_os_variants(query="", limit=25)
        self.assertLessEqual(len(res_all), 25)
        self.assertGreater(len(res_all), 0)

    def test_os_variant_must_match_installed_short_id_or_generic(self) -> None:
        catalog = "ubuntu24.04 | Ubuntu 24.04 | linux\n"
        with mock.patch.object(wiz_mod.shutil, "which", return_value="osinfo-query"), \
             mock.patch.object(wiz_mod.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, catalog)):
            self.assertEqual(wiz_mod._validate_os_variant("ubuntu24.04"), "ubuntu24.04")
            for value in ("ubutnu24.04", "ubuntu", "linux", "Ubuntu24.04"):
                with self.subTest(value=value):
                    with self.assertRaises(BackendError) as ctx:
                        wiz_mod._validate_os_variant(value)
                    self.assertEqual(ctx.exception.code, "INVALID_PARAM")
        with mock.patch.object(wiz_mod.shutil, "which", return_value=None):
            self.assertEqual(wiz_mod._validate_os_variant("generic"), "generic")
            with self.assertRaises(BackendError):
                wiz_mod._validate_os_variant("ubuntu24.04")

    def test_search_distinguishes_missing_catalog_from_no_matches(self) -> None:
        req = {"action": "wizard_os_variants", "params": {"query": "no-such-os"}}
        generic = {"shortId": "generic", "name": "Generic", "family": "other"}
        with mock.patch.object(wiz_mod, "_OS_VARIANTS_CACHE", [generic]):
            unavailable = backend_main.handle_request(req)
        self.assertFalse(unavailable["ok"])
        self.assertEqual(unavailable["error"]["code"], "OSINFO_UNAVAILABLE")
        linux = {"shortId": "archlinux", "name": "Arch Linux", "family": "linux"}
        with mock.patch.object(wiz_mod, "_OS_VARIANTS_CACHE", [generic, linux]):
            empty = backend_main.handle_request(req)
        self.assertTrue(empty["ok"])
        self.assertEqual(empty["data"]["variants"], [])

    def test_recommended_defaults_linux_vs_windows(self) -> None:
        lin = wiz_mod.recommended_defaults_for_os("archlinux", family="linux", uefi_available=True, swtpm_available=True)
        self.assertEqual(lin["diskBus"], "virtio")
        self.assertEqual(lin["nicModel"], "virtio")
        self.assertEqual(lin["firmware"], "uefi")
        self.assertFalse(lin["tpm"])
        self.assertFalse(lin["isWindows"])

        win11 = wiz_mod.recommended_defaults_for_os("win11", family="winnt", uefi_available=True, swtpm_available=True)
        self.assertEqual(win11["diskBus"], "sata")
        self.assertEqual(win11["nicModel"], "e1000e")
        self.assertEqual(win11["firmware"], "uefi")
        self.assertTrue(win11["tpm"])
        self.assertTrue(win11["isWindows"])
        self.assertTrue(any("VirtIO" in w for w in win11["warnings"]))

        win11_no_caps = wiz_mod.recommended_defaults_for_os("win11", family="winnt", uefi_available=False, swtpm_available=False)
        self.assertEqual(win11_no_caps["firmware"], "bios")
        self.assertFalse(win11_no_caps["tpm"])
        self.assertTrue(any("UEFI" in w for w in win11_no_caps["warnings"]))
        self.assertTrue(any("TPM" in w for w in win11_no_caps["warnings"]))

    def test_diagnose_iso_path_acls_trailing_space_and_shlex(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            # Missing ISO
            d_miss = wiz_mod.diagnose_iso_path(str(root / "missing.iso"))
            self.assertFalse(d_miss["exists"])
            self.assertEqual(d_miss["severity"], "error")

            # Empty (0-byte) ISO
            empty_iso = root / "empty.iso"
            empty_iso.write_bytes(b"")
            os.chmod(empty_iso, 0o644)
            d_empty = wiz_mod.diagnose_iso_path(str(empty_iso))
            self.assertTrue(d_empty["exists"])
            self.assertEqual(d_empty["sizeBytes"], 0)
            self.assertEqual(d_empty["severity"], "error")

            # Trailing-space directory + ISO preserved verbatim + POSIX ACL mask denial + shlex.join hint
            spaced_dir = root / "ISO Dir "
            spaced_dir.mkdir(mode=0o755)
            os.chmod(spaced_dir, 0o755)
            iso_file = spaced_dir / "installer .iso"
            iso_file.write_bytes(b"CD001" * 1024)
            os.chmod(iso_file, 0o640)

            owning_gid = iso_file.stat().st_gid
            qemu_in_group = _make_confirmed_qemu_id(65530, owning_gid)
            setfacl = shutil.which("setfacl")
            getfacl = shutil.which("getfacl")
            if setfacl and getfacl:
                r = subprocess.run(
                    [setfacl, "-m", "u::rw-,g::---,u:65531:r--,m::r--,o::---", str(iso_file)],
                    capture_output=True,
                    text=True,
                )
                if r.returncode == 0:
                    d_acl = wiz_mod.diagnose_iso_path(str(iso_file), qemu_identity=qemu_in_group)
                    self.assertEqual(d_acl["path"], str(iso_file))
                    self.assertFalse(d_acl["accessibleByQemu"], msg=d_acl)
                    self.assertEqual(d_acl["accessCertainty"], "confirmed")
                    self.assertTrue(
                        any("setfacl" in rec and "ISO Dir " in rec and "installer .iso" in rec for rec in d_acl["recommendations"]),
                        msg=d_acl["recommendations"],
                    )

            # Readable ISO
            os.chmod(iso_file, 0o644)
            if setfacl:
                subprocess.run([setfacl, "-b", str(iso_file)], capture_output=True)
            if (stat.S_IMODE(root.stat().st_mode) & 1) == 1:
                d_ok = wiz_mod.diagnose_iso_path(str(iso_file), qemu_identity=_make_confirmed_qemu_id(os.getuid(), os.getgid()))
                self.assertTrue(d_ok["accessibleByQemu"], msg=d_ok)
                self.assertEqual(d_ok["severity"], "ok")

    def test_inspect_create_plan_valid_bios_and_uefi_tpm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "arch.iso"
            iso_file.write_bytes(b"\x00" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-valid-pool", pool_dir, active=True)

            spec = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="arch-new-01")
            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=_make_confirmed_qemu_id(65530, 65530)),
                _patch_virt_install_which(),
            ):
                managed = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                self.assertTrue(managed["canProceed"], managed["blockers"])
                self.assertEqual(managed["poolDiagnostics"]["severity"], "ok")
                pool_dir.chmod(0o700)
                blocked = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                self.assertFalse(blocked["canProceed"])
                self.assertIn(str(pool_dir.resolve()), blocked["poolDiagnostics"]["traversalBlockedAt"])
                pool_dir.chmod(0o755)
            with self.assertRaisesRegex(BackendError, "ubutnu24.04"):
                wiz_mod.inspect_create_vm_plan(TEST_URI, dict(spec, osVariant="ubutnu24.04"))
            self.assertFalse(list(pool_dir.iterdir()))
            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=_make_confirmed_qemu_id(os.getuid(), os.getgid())),
                _patch_virt_install_which(),
            ):
                plan = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
            self.assertTrue(plan["canProceed"], msg=plan)
            self.assertEqual(len(plan["planFingerprint"]), 64)
            self.assertEqual(plan["destDiskPath"], os.path.realpath(str(pool_dir / "arch-new-01.qcow2")))
            self.assertIn("--name=arch-new-01", plan["argvPreview"])
            self.assertNotIn("--boot=uefi", plan["argvPreview"])

            # UEFI + TPM plan when capabilities available
            spec_uefi = dict(spec, name="win11-new", osVariant="win11", firmware="uefi", tpm=True, diskBus="sata", nicModel="e1000e")
            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=_make_confirmed_qemu_id(os.getuid(), os.getgid())),
                mock.patch.object(wiz_mod, "detect_uefi_firmware", return_value=(True, "/usr/share/edk2/x64/OVMF_CODE.4m.fd")),
                mock.patch.object(wiz_mod, "detect_swtpm", return_value=True),
                _patch_virt_install_which(),
            ):
                plan_uefi = wiz_mod.inspect_create_vm_plan(TEST_URI, spec_uefi)
            self.assertTrue(plan_uefi["canProceed"], msg=plan_uefi)
            self.assertIn("--boot=uefi", plan_uefi["argvPreview"])
            self.assertTrue(any(a.startswith("--tpm=") for a in plan_uefi["argvPreview"]))

    def test_inspect_create_plan_blockers_and_strict_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            inactive_dir = root / "vms-inactive"
            inactive_dir.mkdir(mode=0o755)
            os.chmod(inactive_dir, 0o755)
            iso_file = root / "installer.iso"
            iso_file.write_bytes(b"\x01" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-blocker-pool", pool_dir, active=True)
            inactive_uuid = self._define_dir_pool("wiz-inactive-pool", inactive_dir, active=False)

            base = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file))

            # Strict bool/int validation
            for bad_patch in ({"tpm": "true"}, {"vcpus": True}, {"memoryMiB": 128}, {"diskSizeGiB": 0}):
                with self.assertRaises(BackendError) as ctx:
                    wiz_mod.inspect_create_vm_plan(TEST_URI, {**base, **bad_patch})
                self.assertEqual(ctx.exception.code, "INVALID_PARAM")

            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=_make_confirmed_qemu_id(os.getuid(), os.getgid())),
                _patch_virt_install_which(),
            ):
                # Duplicate VM name ("test" exists in test:///default)
                p_dup = wiz_mod.inspect_create_vm_plan(TEST_URI, {**base, "name": "test"})
                self.assertFalse(p_dup["canProceed"])
                self.assertTrue(any("already exists" in b for b in p_dup["blockers"]))

                # Host CPU & RAM exceeded (test:///default has 16 CPUs, 3072 MiB RAM)
                p_cap = wiz_mod.inspect_create_vm_plan(TEST_URI, {**base, "vcpus": 999, "memoryMiB": 999999})
                self.assertFalse(p_cap["canProceed"])
                self.assertTrue(any("vCPU" in b for b in p_cap["blockers"]))
                self.assertTrue(any("RAM" in b for b in p_cap["blockers"]))

                # Inactive pool blocked
                p_inact = wiz_mod.inspect_create_vm_plan(TEST_URI, {**base, "poolUuid": inactive_uuid})
                self.assertFalse(p_inact["canProceed"])
                self.assertTrue(any("inactive" in b.lower() for b in p_inact["blockers"]))

                # Pre-existing destination file blocked
                existing_disk = pool_dir / "existing-vm.qcow2"
                existing_disk.write_bytes(b"preexisting")
                p_exists = wiz_mod.inspect_create_vm_plan(TEST_URI, {**base, "name": "existing-vm"})
                self.assertFalse(p_exists["canProceed"])
                self.assertTrue(any("already exists" in b for b in p_exists["blockers"]))

                # Insufficient free space blocked (request 16000 GiB)
                p_space = wiz_mod.inspect_create_vm_plan(TEST_URI, {**base, "diskSizeGiB": 16000})
                self.assertFalse(p_space["canProceed"])
                self.assertTrue(any("Insufficient free space" in b for b in p_space["blockers"]))

                # Comma in ISO path blocked
                comma_iso = root / "bad,name.iso"
                comma_iso.write_bytes(b"\x01" * 1024)
                os.chmod(comma_iso, 0o644)
                p_comma = wiz_mod.inspect_create_vm_plan(TEST_URI, {**base, "isoPath": str(comma_iso)})
                self.assertFalse(p_comma["canProceed"])
                self.assertTrue(any("losslessly" in b.lower() for b in p_comma["blockers"]), msg=p_comma["blockers"])

                # Verbatim network name with trailing space
                net_xml = f"<network><name>lab </name><uuid>{uuid_mod.uuid4()}</uuid><bridge name='virbr9'/></network>"
                net_obj = self.conn.networkDefineXML(net_xml)
                net_obj.create()
                self._created_nets.append("lab ")
                p_space_net = wiz_mod.inspect_create_vm_plan(TEST_URI, {**base, "networkSource": "lab "})
                self.assertTrue(p_space_net["canProceed"], msg=p_space_net)
                p_wrong_net = wiz_mod.inspect_create_vm_plan(TEST_URI, {**base, "networkSource": "lab"})
                self.assertFalse(p_wrong_net["canProceed"])

            # Fail-closed when host getInfo() fails
            real_open = wiz_mod.open_connection

            def _open_no_info(uri: str, *, require_write: bool = False):
                c, st, err = real_open(uri, require_write=require_write)
                if c is None:
                    return c, st, err

                class _CW:
                    def __getattr__(self, k: str) -> Any:
                        return getattr(c, k)

                    def getInfo(self) -> Any:
                        raise RuntimeError("simulated host info failure")

                return _CW(), st, err

            with (
                mock.patch.object(wiz_mod, "open_connection", side_effect=_open_no_info),
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=_make_confirmed_qemu_id(os.getuid(), os.getgid())),
                _patch_virt_install_which(),
            ):
                p_noinfo = wiz_mod.inspect_create_vm_plan(TEST_URI, base)
            self.assertFalse(p_noinfo["canProceed"])
            self.assertTrue(any("Host CPU/RAM limits" in b for b in p_noinfo["blockers"]))

    def test_ipc_and_stream_create_uri_restrictions(self) -> None:
        resp_mock = backend_main.handle_request({"id": "m1", "action": "mock_wizard_capabilities", "params": {}})
        self.assertTrue(resp_mock["ok"])
        self.assertIn("osVariants", resp_mock["data"])

        resp_caps = backend_main.handle_request(
            {"id": "c1", "action": "wizard_capabilities", "params": {"uri": TEST_URI}},
            default_uri=TEST_URI,
            allow_test_uri=True,
        )
        self.assertTrue(resp_caps["ok"])

        # CLI --stream-create rejects arbitrary URIs and rejects test:///default without --allow-test-uri
        for bad_uri in ("qemu+ssh://root@example/system", TEST_URI):
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "backend" / "main.py"), "--stream-create"],
                input=json.dumps({"id": "u1", "params": {"uri": bad_uri, "spec": {}, "planFingerprint": "a" * 64}}),
                capture_output=True,
                text=True,
                check=False,
            )
            lines = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
            self.assertTrue(lines)
            self.assertFalse(lines[-1]["ok"])
            self.assertEqual(lines[-1]["error"]["code"], "INVALID_URI")

    def test_run_create_vm_job_end_to_end_and_verification_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "arch.iso"
            iso_file.write_bytes(b"\x02" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-run-pool", pool_dir, active=True)

            spec = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="created-vm-1")
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())

            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                _patch_virt_install_which(),
            ):
                plan = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                self.assertTrue(plan["canProceed"], msg=plan)
                dest_disk = Path(plan["destDiskPath"])

                # 1. Happy path: fake virt-install creates real qcow2 + defines domain in test:///default
                events: list[dict[str, Any]] = []

                def _fake_success_popen(cmd: Any, *args: Any, **kwargs: Any) -> Any:
                    subprocess.run(["qemu-img", "create", "-f", "qcow2", str(dest_disk), "1G"], check=True, capture_output=True)
                    dom_xml = f"""
                    <domain type='test'>
                      <name>created-vm-1</name>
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
                    </domain>
                    """
                    self.conn.defineXML(dom_xml)
                    self._created_domains.append("created-vm-1")
                    return subprocess.Popen(
                        [sys.executable, "-c", "print('Starting install...'); print('Domain creation completed.')"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        start_new_session=True,
                    )

                with _patch_virt_install_popen(_fake_success_popen):
                    res = wiz_mod.run_create_vm_job(
                        TEST_URI,
                        spec,
                        expected_plan_fingerprint=plan["planFingerprint"],
                        emit=events.append,
                    )
                self.assertEqual(res["name"], "created-vm-1")
                self.assertEqual(res["diskPath"], str(dest_disk))
                self.assertTrue(any(e.get("event") == "log" and "Domain creation completed." in e.get("line", "") for e in events))

                # 2. PLAN_CHANGED when ISO changes between inspect and run
                spec2 = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="created-vm-2")
                plan2 = wiz_mod.inspect_create_vm_plan(TEST_URI, spec2)
                iso_file.write_bytes(b"\x03" * 8192)
                with self.assertRaises(BackendError) as ctx_changed:
                    wiz_mod.run_create_vm_job(
                        TEST_URI,
                        spec2,
                        expected_plan_fingerprint=plan2["planFingerprint"],
                        emit=lambda _e: None,
                    )
                self.assertEqual(ctx_changed.exception.code, "PLAN_CHANGED")

                # 3. Verification rejects empty/raw destination file and reports partialArtifacts (never deletes)
                plan3 = wiz_mod.inspect_create_vm_plan(TEST_URI, spec2)
                dest_disk2 = Path(plan3["destDiskPath"])

                def _fake_bad_disk_popen(cmd: Any, *args: Any, **kwargs: Any) -> Any:
                    dest_disk2.write_bytes(b"")  # 0-byte raw file, NOT qcow2!
                    dom_xml = f"""
                    <domain type='test'>
                      <name>created-vm-2</name>
                      <uuid>{uuid_mod.uuid4()}</uuid>
                      <memory unit='MiB'>1024</memory>
                      <vcpu>2</vcpu>
                      <os><type arch='x86_64'>hvm</type></os>
                      <devices>
                        <disk type='file' device='disk'>
                          <driver name='qemu' type='qcow2'/>
                          <source file='{dest_disk2}'/>
                          <target dev='vda' bus='virtio'/>
                        </disk>
                      </devices>
                    </domain>
                    """
                    self.conn.defineXML(dom_xml)
                    self._created_domains.append("created-vm-2")
                    return subprocess.Popen(
                        [sys.executable, "-c", "print('fake done')"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        start_new_session=True,
                    )

                with _patch_virt_install_popen(_fake_bad_disk_popen):
                    with self.assertRaises(BackendError) as ctx_bad:
                        wiz_mod.run_create_vm_job(
                            TEST_URI,
                            spec2,
                            expected_plan_fingerprint=plan3["planFingerprint"],
                            emit=lambda _e: None,
                        )
                self.assertEqual(ctx_bad.exception.code, "CREATE_VERIFICATION_FAILED")
                self.assertTrue(dest_disk2.exists(), "Failed verification must preserve partial disk")
                self.assertTrue(ctx_bad.exception.details.get("partialArtifacts"))

    def test_run_create_vm_job_cancellation_early_leader_exit_and_verification_stage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "arch.iso"
            iso_file.write_bytes(b"\x04" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-cancel-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())

            # 1. Early leader exit with SIGTERM-ignoring descendant that writes marker after 0.6s
            ready_file = root / "desc_ready"
            marker_file = root / "desc_wrote_after_cancel"
            spec = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="cancel-vm-1")

            desc_script = (
                "import signal, time, pathlib; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                f"pathlib.Path({str(ready_file)!r}).write_text('ready'); "
                "time.sleep(0.7); "
                f"pathlib.Path({str(marker_file)!r}).write_text('LEAKED')"
            )
            leader_script = (
                "import subprocess, sys, time; "
                f"subprocess.Popen([sys.executable, '-c', {desc_script!r}]); "
                "time.sleep(0.05)"
            )

            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                _patch_virt_install_which(),
            ):
                plan = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                self.assertTrue(plan["canProceed"], msg=plan)

                # A busy child that keeps logging must not reset the overall deadline.
                dest = Path(plan["destDiskPath"])
                script = (
                    "import pathlib, time\n"
                    f"pathlib.Path({str(dest)!r}).write_bytes(b'partial')\n"
                    "for i in range(500): print(i, flush=True); time.sleep(0.02)"
                )
                with _patch_virt_install_popen(lambda argv, **kw: subprocess.Popen(
                    [sys.executable, "-c", script], **kw
                )), self.assertRaises(BackendError) as timed:
                    wiz_mod.run_create_vm_job(
                        TEST_URI, spec, expected_plan_fingerprint=plan["planFingerprint"],
                        emit=lambda ev: None, timeout=1, cancel_grace_seconds=0.1,
                    )
                self.assertEqual(timed.exception.code, "OPERATION_TIMEOUT")
                self.assertEqual(dest.read_bytes(), b"partial")
                self.assertTrue(any(str(dest) in a for a in timed.exception.details["partialArtifacts"]))
                dest.unlink()

                cancel_flag = {"set": False}

                def _trigger_after_ready() -> None:
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and not ready_file.exists():
                        time.sleep(0.02)
                    cancel_flag["set"] = True

                t = threading.Thread(target=_trigger_after_ready, daemon=True)
                t.start()

                def _spawn_early_exit(cmd: Any, *args: Any, **kwargs: Any) -> Any:
                    return subprocess.Popen(
                        [sys.executable, "-c", leader_script],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        start_new_session=True,
                    )

                with _patch_virt_install_popen(_spawn_early_exit):
                    with self.assertRaises(BackendError) as ctx_can:
                        wiz_mod.run_create_vm_job(
                            TEST_URI,
                            spec,
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                            cancel_check=lambda: cancel_flag["set"],
                            cancel_grace_seconds=0.12,
                            kill_wait_seconds=1.0,
                        )
                t.join(timeout=2.0)
                self.assertEqual(ctx_can.exception.code, "CREATE_CANCELLED")
                time.sleep(0.75)
                self.assertFalse(marker_file.exists(), "SIGTERM-ignoring descendant survived cancellation!")

                # 2. Simulated SIGKILL delivery failure -> CREATE_TERMINATION_UNCONFIRMED
                launched = {"flag": False}

                def _spawn_sleep(cmd: Any, *a: Any, **kw: Any) -> Any:
                    launched["flag"] = True
                    return subprocess.Popen(
                        [sys.executable, "-c", "import time; time.sleep(0.3)"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        start_new_session=True,
                    )

                with (
                    mock.patch.object(wiz_mod, "_ensure_pgid_terminated", return_value=False),
                    _patch_virt_install_popen(_spawn_sleep),
                ):
                    with self.assertRaises(BackendError) as ctx_unconf:
                        wiz_mod.run_create_vm_job(
                            TEST_URI,
                            spec,
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                            cancel_check=lambda: launched["flag"],
                            cancel_grace_seconds=0.05,
                            kill_wait_seconds=0.1,
                        )
                    self.assertEqual(ctx_unconf.exception.code, "CREATE_TERMINATION_UNCONFIRMED")

                # 3. Verification-stage cancellation with surviving SIGTERM-ignoring descendant
                v_ready = root / "verify_desc_ready"
                v_marker = root / "verify_desc_leaked"
                spec_v = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="cancel-verify-vm")
                plan_v = wiz_mod.inspect_create_vm_plan(TEST_URI, spec_v)
                self.assertTrue(plan_v["canProceed"], msg=plan_v)
                dest_v = Path(plan_v["destDiskPath"])

                v_desc_script = (
                    "import signal, time, pathlib; "
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    f"pathlib.Path({str(v_ready)!r}).write_text('ready'); "
                    "time.sleep(0.7); "
                    f"pathlib.Path({str(v_marker)!r}).write_text('LEAKED')"
                )
                v_leader_script = (
                    "import subprocess, sys, time, pathlib; "
                    f"subprocess.Popen([sys.executable, '-c', {v_desc_script!r}]); "
                    "deadline = time.monotonic() + 2.0\n"
                    f"while time.monotonic() < deadline and not pathlib.Path({str(v_ready)!r}).exists(): time.sleep(0.01)\n"
                    "print('leader done')"
                )

                v_cancel = {"set": False}
                real_verify = wiz_mod.verify_created_domain

                def _cancel_during_verify(*a: Any, **kw: Any) -> Any:
                    v_cancel["set"] = True
                    return real_verify(*a, **kw)

                def _spawn_verify_cancel(cmd: Any, *a: Any, **kw: Any) -> Any:
                    subprocess.run(["qemu-img", "create", "-f", "qcow2", str(dest_v), "1G"], check=True, capture_output=True)
                    dom_xml = f"""
                    <domain type='test'>
                      <name>cancel-verify-vm</name>
                      <uuid>{uuid_mod.uuid4()}</uuid>
                      <memory unit='MiB'>1024</memory>
                      <vcpu>2</vcpu>
                      <os><type arch='x86_64'>hvm</type></os>
                      <devices>
                        <disk type='file' device='disk'>
                          <driver name='qemu' type='qcow2'/>
                          <source file='{dest_v}'/>
                          <target dev='vda' bus='virtio'/>
                        </disk>
                        <interface type='network'>
                          <source network='default'/>
                          <model type='virtio'/>
                        </interface>
                      </devices>
                    </domain>
                    """
                    self.conn.defineXML(dom_xml)
                    self._created_domains.append("cancel-verify-vm")
                    return subprocess.Popen(
                        [sys.executable, "-c", v_leader_script],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        start_new_session=True,
                    )

                with (
                    mock.patch.object(wiz_mod, "verify_created_domain", side_effect=_cancel_during_verify),
                    _patch_virt_install_popen(_spawn_verify_cancel),
                ):
                    with self.assertRaises(BackendError) as ctx_vc:
                        wiz_mod.run_create_vm_job(
                            TEST_URI,
                            spec_v,
                            expected_plan_fingerprint=plan_v["planFingerprint"],
                            emit=lambda _e: None,
                            cancel_check=lambda: v_cancel["set"],
                            cancel_grace_seconds=0.12,
                            kill_wait_seconds=1.0,
                        )
                self.assertEqual(ctx_vc.exception.code, "CREATE_CANCELLED")
                self.assertTrue(ctx_vc.exception.details.get("partialArtifacts"))
                time.sleep(0.75)
                self.assertFalse(v_marker.exists(), "Verification-stage cancellation left surviving descendant!")

    def test_verify_created_domain_rejects_peer_shared_disk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "arch.iso"
            iso_file.write_bytes(b"\x05" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-peer-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())

            spec = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="shared-created-vm")
            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                _patch_virt_install_which(),
            ):
                plan = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                self.assertTrue(plan["canProceed"], msg=plan)
                dest_disk = Path(plan["destDiskPath"])

                def _spawn_shared_peer(cmd: Any, *a: Any, **kw: Any) -> Any:
                    subprocess.run(["qemu-img", "create", "-f", "qcow2", str(dest_disk), "1G"], check=True, capture_output=True)
                    # Define both the created VM AND a peer VM referencing the exact same disk!
                    for nm in ("shared-created-vm", "sneaky-peer-vm"):
                        self.conn.defineXML(
                            f"""<domain type='test'><name>{nm}</name><uuid>{uuid_mod.uuid4()}</uuid>
                            <memory unit='MiB'>1024</memory><vcpu>2</vcpu><os><type arch='x86_64'>hvm</type></os>
                            <devices><disk type='file' device='disk'><driver name='qemu' type='qcow2'/>
                            <source file='{dest_disk}'/><target dev='vda' bus='virtio'/></disk>
                            <interface type='network'><source network='default'/><model type='virtio'/></interface>
                            </devices></domain>"""
                        )
                        self._created_domains.append(nm)
                    return subprocess.Popen(
                        [sys.executable, "-c", "print('done')"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        start_new_session=True,
                    )

                with _patch_virt_install_popen(_spawn_shared_peer):
                    with self.assertRaises(BackendError) as ctx_peer:
                        wiz_mod.run_create_vm_job(
                            TEST_URI,
                            spec,
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                        )
                self.assertEqual(ctx_peer.exception.code, "CREATE_VERIFICATION_FAILED")
                self.assertIn("another VM", ctx_peer.exception.message)
                self.assertTrue(dest_disk.exists(), "Peer-shared disk must be preserved")

    def test_phase51_p1_1_virt_install_compound_option_safety_and_real_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            ok_pool_dir = root / "VM Images "
            ok_pool_dir.mkdir(mode=0o755)
            os.chmod(ok_pool_dir, 0o755)
            ok_pool_uuid = self._define_dir_pool("wiz-space-pool", ok_pool_dir, active=True)

            iso_dir = root / "ISO Dir "
            iso_dir.mkdir(mode=0o755)
            os.chmod(iso_dir, 0o755)
            ok_iso = iso_dir / "arch .iso "
            ok_iso.write_bytes(b"\x01" * 4096)
            os.chmod(ok_iso, 0o644)

            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())
            base = self._base_spec(pool_uuid=ok_pool_uuid, iso_path=str(ok_iso), name="dryrun-vm")

            # 1. Quotes and backslashes in pool paths, ISO paths, and network names are rejected in preflight
            for label, bad_dir_name in [
                ("squote", "VM's images"),
                ("dquote", 'VM "Lab"'),
                ("bslash", "VM\\images"),
            ]:
                bad_dir = root / bad_dir_name
                bad_dir.mkdir(mode=0o755)
                os.chmod(bad_dir, 0o755)
                bad_pool_uuid = self._define_dir_pool(f"wiz-bad-{label}", bad_dir, active=True)
                with (
                    mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                    _patch_virt_install_which(),
                ):
                    p = wiz_mod.inspect_create_vm_plan(TEST_URI, {**base, "poolUuid": bad_pool_uuid})
                self.assertFalse(p["canProceed"], msg=f"Pool path {bad_dir_name!r} should be blocked")
                self.assertTrue(any("losslessly" in b for b in p["blockers"]), msg=p["blockers"])

            for bad_iso_name in ("iso's.iso", 'iso "q".iso', "iso\\x.iso"):
                bad_iso = root / bad_iso_name
                bad_iso.write_bytes(b"\x01" * 4096)
                os.chmod(bad_iso, 0o644)
                with (
                    mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                    _patch_virt_install_which(),
                ):
                    p = wiz_mod.inspect_create_vm_plan(TEST_URI, {**base, "isoPath": str(bad_iso)})
                self.assertFalse(p["canProceed"], msg=f"ISO {bad_iso_name!r} should be blocked")
                self.assertTrue(any("losslessly" in b for b in p["blockers"]), msg=p["blockers"])

            for bad_net in ('lab"west"', "lab'west'", "lab\\west", "lab,west"):
                with (
                    mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                    _patch_virt_install_which(),
                ):
                    p = wiz_mod.inspect_create_vm_plan(TEST_URI, {**base, "networkSource": bad_net})
                self.assertFalse(p["canProceed"], msg=f"Network {bad_net!r} should be blocked")
                self.assertTrue(any("losslessly" in b for b in p["blockers"]), msg=p["blockers"])

            # 2. Real virt-install --dry-run --print-xml=all preserves spaces & trailing spaces losslessly
            if shutil.which("virt-install") is not None:
                with mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id):
                    plan = wiz_mod.inspect_create_vm_plan(TEST_URI, base)
                self.assertTrue(plan["canProceed"], msg=plan)
                dry_cmd = list(plan["argvPreview"]) + ["--dry-run", "--print-xml=all"]
                r = subprocess.run(dry_cmd, capture_output=True, text=True, timeout=15, check=False)
                self.assertEqual(r.returncode, 0, msg=r.stderr or r.stdout)
                # --print-xml=all prints install + post-install XML docs; verify both preserve disk & network
                docs = [chunk + "</domain>" for chunk in r.stdout.split("</domain>") if "<domain" in chunk]
                self.assertGreaterEqual(len(docs), 1, msg=r.stdout)
                root_install = ET.fromstring(docs[0])
                disks = wiz_mod.extract_disks_config(root_install)
                hd = next((d for d in disks if d["device"] == "disk"), None)
                cd = next((d for d in disks if d["device"] == "cdrom"), None)
                self.assertIsNotNone(hd)
                self.assertEqual(hd["source"], plan["destDiskPath"])
                self.assertEqual(hd["bus"], "virtio")
                self.assertIsNotNone(cd)
                self.assertEqual(cd["source"], plan["isoDiagnostics"]["canonicalPath"])
                ifaces = wiz_mod.extract_interfaces_config(root_install)
                self.assertTrue(any(i["type"] == "network" and i["source"] == "default" and i["model"] == "virtio" for i in ifaces))

    def test_phase51_p1_2_unreadable_and_uncertain_iso_always_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            pool_uuid = self._define_dir_pool("wiz-iso-block-pool", pool_dir, active=True)

            iso_file = root / "locked.iso"
            iso_file.write_bytes(b"\x01" * 4096)
            os.chmod(iso_file, 0o000)

            # 1. Mode 000 with INFERRED (non-confirmed) QEMU identity MUST still block canProceed!
            inferred_qemu = {
                "user": "libvirt-qemu",
                "uid": 65530,
                "group": "kvm",
                "gid": 65530,
                "gids": [65530],
                "source": "system-default",
                "userConfirmed": False,
                "groupConfirmed": False,
                "confirmed": False,
                "setfaclAvailable": shutil.which("setfacl") is not None,
            }
            spec = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="locked-iso-vm")
            try:
                with (
                    mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=inferred_qemu),
                    _patch_virt_install_which(),
                ):
                    plan = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                self.assertFalse(plan["isoDiagnostics"]["accessibleByQemu"])
                self.assertFalse(plan["isoDiagnostics"]["identityConfirmed"])
                self.assertEqual(plan["isoDiagnostics"]["accessCertainty"], "inferred")
                self.assertFalse(plan["canProceed"], msg=plan)
                self.assertTrue(any("inferred" in b.lower() for b in plan["blockers"]), msg=plan["blockers"])

                # 2. Uncertain ACL inspection (extended ACL present, getfacl unavailable) MUST block canProceed!
                os.chmod(iso_file, 0o644)
                setfacl = shutil.which("setfacl")
                if setfacl:
                    r = subprocess.run([setfacl, "-m", "u:65531:r--", str(iso_file)], capture_output=True, text=True)
                    if r.returncode == 0:
                        real_which = shutil.which

                        def without_getfacl(name: str, *args: Any, **kwargs: Any) -> str | None:
                            return None if name == "getfacl" else real_which(name, *args, **kwargs)

                        with (
                            mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=inferred_qemu),
                            mock.patch.object(stor_mod.shutil, "which", side_effect=without_getfacl),
                            _patch_virt_install_which(),
                        ):
                            plan_unc = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                        self.assertEqual(plan_unc["isoDiagnostics"]["accessCertainty"], "uncertain")
                        self.assertFalse(plan_unc["canProceed"], msg=plan_unc)
                        self.assertTrue(plan_unc["blockers"])
            finally:
                os.chmod(iso_file, 0o644)

    def test_phase51_p1_3_iso_replacement_during_second_preflight_returns_plan_changed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "installer.iso"
            iso_file.write_bytes(b"A" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-iso-race-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())
            spec = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="iso-race-vm")

            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                _patch_virt_install_which(),
            ):
                plan = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                self.assertTrue(plan["canProceed"], msg=plan)

                # Replace ISO during peer-storage scan inside run_create_vm_job's second preflight
                real_collect = wiz_mod._collect_all_existing_storage_identities
                popen_called = {"flag": False}

                def _swap_iso_during_peer_scan(*a: Any, **kw: Any) -> Any:
                    replacement = root / "evil.iso"
                    replacement.write_bytes(b"B" * 8192)
                    os.chmod(replacement, 0o644)
                    os.replace(replacement, iso_file)
                    return real_collect(*a, **kw)

                def _fail_if_popen(*a: Any, **kw: Any) -> Any:
                    popen_called["flag"] = True
                    raise AssertionError("Popen should never be invoked after ISO drift")

                with (
                    mock.patch.object(wiz_mod, "_collect_all_existing_storage_identities", side_effect=_swap_iso_during_peer_scan),
                    _patch_virt_install_popen(_fail_if_popen),
                ):
                    with self.assertRaises(BackendError) as ctx:
                        wiz_mod.run_create_vm_job(
                            TEST_URI,
                            spec,
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                        )
                self.assertEqual(ctx.exception.code, "PLAN_CHANGED")
                self.assertFalse(popen_called["flag"])

    def test_phase51_p1_4_verify_created_domain_rejects_mismatched_vm_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "arch.iso"
            iso_file.write_bytes(b"\x01" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-verify-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())

            def _run_case(
                case_name: str,
                *,
                spec_overrides: dict[str, Any] | None = None,
                disk_size_arg: str = "1G",
                xml_vcpus: int = 2,
                xml_mem_mib: int = 1024,
                xml_bus: str = "virtio",
                xml_iface: str = "<interface type='network'><source network='default'/><model type='virtio'/></interface>",
                xml_os: str = "<os><type arch='x86_64'>hvm</type></os>",
                xml_tpm: str = "",
                extra_disk_xml: str = "",
                expect_ok: bool = False,
                patch_corrupt: bool = False,
            ) -> None:
                spec = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name=case_name)
                if spec_overrides:
                    spec.update(spec_overrides)
                with (
                    mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                    mock.patch.object(wiz_mod, "detect_uefi_firmware", return_value=(True, "/usr/share/edk2/x64/OVMF_CODE.4m.fd")),
                    mock.patch.object(wiz_mod, "detect_swtpm", return_value=True),
                    _patch_virt_install_which(),
                ):
                    plan = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                    self.assertTrue(plan["canProceed"], msg=plan)
                    dest = Path(plan["destDiskPath"])

                    def _spawn(cmd: Any, *a: Any, **kw: Any) -> Any:
                        subprocess.run(["qemu-img", "create", "-f", "qcow2", str(dest), disk_size_arg], check=True, capture_output=True)
                        self.conn.defineXML(
                            f"""<domain type='test'>
                              <name>{case_name}</name>
                              <uuid>{uuid_mod.uuid4()}</uuid>
                              <memory unit='MiB'>{xml_mem_mib}</memory>
                              <vcpu>{xml_vcpus}</vcpu>
                              {xml_os}
                              <devices>
                                <disk type='file' device='disk'>
                                  <driver name='qemu' type='qcow2'/>
                                  <source file='{dest}'/>
                                  <target dev='vda' bus='{xml_bus}'/>
                                </disk>
                                {extra_disk_xml}
                                {xml_iface}
                                {xml_tpm}
                              </devices>
                            </domain>"""
                        )
                        self._created_domains.append(case_name)
                        return subprocess.Popen(
                            [sys.executable, "-c", "print('done')"],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT,
                            text=True,
                            start_new_session=True,
                        )

                    real_info = wiz_mod._run_qemu_img_single_json

                    def _corrupt_info(path_str: str) -> dict[str, Any]:
                        d = real_info(path_str)
                        d["corrupt"] = True
                        return d

                    info_ctx = mock.patch.object(wiz_mod, "_run_qemu_img_single_json", side_effect=_corrupt_info) if patch_corrupt else mock.MagicMock()
                    with _patch_virt_install_popen(_spawn), info_ctx:
                        if expect_ok:
                            res = wiz_mod.run_create_vm_job(TEST_URI, spec, expected_plan_fingerprint=plan["planFingerprint"], emit=lambda _e: None)
                            self.assertEqual(res["name"], case_name)
                        else:
                            with self.assertRaises(BackendError) as ctx:
                                wiz_mod.run_create_vm_job(TEST_URI, spec, expected_plan_fingerprint=plan["planFingerprint"], emit=lambda _e: None)
                            self.assertEqual(ctx.exception.code, "CREATE_VERIFICATION_FAILED", msg=case_name)
                            self.assertTrue(dest.exists(), msg=f"{case_name} must preserve disk on verification failure")
                            self.assertTrue(ctx.exception.details.get("partialArtifacts"), msg=case_name)

            # All individual mismatches must fail closed & preserve artifacts
            _run_case("bad-vcpu", xml_vcpus=1)
            _run_case("bad-ram", xml_mem_mib=512)
            _run_case("bad-disk-size", disk_size_arg="2M")
            _run_case("bad-disk-bus", xml_bus="sata")
            _run_case("missing-nic", xml_iface="")
            _run_case("wrong-nic-model", xml_iface="<interface type='network'><source network='default'/><model type='e1000e'/></interface>")
            _run_case("bad-firmware", spec_overrides={"firmware": "uefi"}, xml_os="<os><type arch='x86_64'>hvm</type></os>")
            _run_case(
                "missing-tpm",
                spec_overrides={"firmware": "uefi", "tpm": True},
                xml_os="<os firmware='efi'><type arch='x86_64'>hvm</type></os>",
                xml_tpm="",
            )
            _run_case(
                "unexpected-tpm",
                spec_overrides={"firmware": "bios", "tpm": False},
                xml_tpm="<tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm>",
            )
            _run_case("corrupt-img", patch_corrupt=True)

            # Full UEFI + TPM 2.0 happy path passes
            _run_case(
                "good-uefi-tpm",
                spec_overrides={"firmware": "uefi", "tpm": True, "diskBus": "sata", "nicModel": "e1000e"},
                xml_bus="sata",
                xml_iface="<interface type='network'><source network='default'/><model type='e1000e'/></interface>",
                xml_os="<os firmware='efi'><type arch='x86_64'>hvm</type></os>",
                xml_tpm="<tpm model='tpm-crb'><backend type='emulator' version='2.0'/></tpm>",
                expect_ok=True,
            )

    def test_phase51_p1_5_network_uuid_binding_and_active_requirement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "arch.iso"
            iso_file.write_bytes(b"\x01" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-netuuid-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())

            net1_uuid = str(uuid_mod.uuid4())
            net1 = self.conn.networkDefineXML(
                f"<network><name>rot-net</name><uuid>{net1_uuid}</uuid><bridge name='virbr11'/></network>"
            )
            net1.create()
            self._created_nets.append("rot-net")

            spec = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="net-bound-vm")
            spec["networkSource"] = "rot-net"

            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                _patch_virt_install_which(),
            ):
                plan1 = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                self.assertTrue(plan1["canProceed"], msg=plan1)
                self.assertEqual(plan1["networkUuid"], net1_uuid.lower())

                # 1. Stopping the network blocks preflight
                net1.destroy()
                plan_stopped = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                self.assertFalse(plan_stopped["canProceed"], msg=plan_stopped)
                self.assertTrue(any("inactive" in b.lower() for b in plan_stopped["blockers"]))

                # 2. Delete and recreate same network name with a DIFFERENT UUID -> different fingerprint!
                net1.undefine()
                net2_uuid = str(uuid_mod.uuid4())
                net2 = self.conn.networkDefineXML(
                    f"<network><name>rot-net</name><uuid>{net2_uuid}</uuid><bridge name='virbr11'/></network>"
                )
                net2.create()
                plan2 = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                self.assertTrue(plan2["canProceed"], msg=plan2)
                self.assertEqual(plan2["networkUuid"], net2_uuid.lower())
                self.assertNotEqual(plan1["planFingerprint"], plan2["planFingerprint"])

                # Submitting plan1's fingerprint against recreated network fails with PLAN_CHANGED!
                with self.assertRaises(BackendError) as ctx_rot:
                    wiz_mod.run_create_vm_job(
                        TEST_URI,
                        spec,
                        expected_plan_fingerprint=plan1["planFingerprint"],
                        emit=lambda _e: None,
                    )
                self.assertEqual(ctx_rot.exception.code, "PLAN_CHANGED")

                # 3. Pre-launch bridge check rejects disappeared host bridge with PLAN_CHANGED
                fake_bridge_plan = {
                    **plan2,
                    "networkType": "bridge",
                    "networkSource": "br-nonexistent-999",
                }
                with self.assertRaises(BackendError) as ctx_br:
                    wiz_mod._revalidate_prelaunch_plan_identities(
                        TEST_URI,
                        fake_bridge_plan,
                        expected_dir_identity=(plan2["destDirCanonical"], plan2["destDirDev"], plan2["destDirIno"]),
                    )
                self.assertEqual(ctx_br.exception.code, "PLAN_CHANGED")

    def test_phase51_p2_7_win11_manual_override_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "win11.iso"
            iso_file.write_bytes(b"\x01" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-win11-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())

            spec = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="win11-bios-vm")
            spec.update({"osVariant": "win11", "firmware": "bios", "tpm": False, "diskBus": "sata", "nicModel": "e1000e"})

            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                mock.patch.object(wiz_mod, "detect_uefi_firmware", return_value=(True, "/usr/share/edk2/x64/OVMF_CODE.4m.fd")),
                mock.patch.object(wiz_mod, "detect_swtpm", return_value=True),
                _patch_virt_install_which(),
            ):
                plan = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
            self.assertTrue(plan["canProceed"], msg=plan)
            self.assertTrue(any("UEFI" in w for w in plan["warnings"]), msg=plan["warnings"])
            self.assertTrue(any("TPM" in w for w in plan["warnings"]), msg=plan["warnings"])

    def test_phase52_p1_1_uefi_without_tpm_passes_tpm_none(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "arch.iso"
            iso_file.write_bytes(b"\x01" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-tpm-none-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())

            # Default Linux UEFI without TPM MUST explicitly pass --tpm=none
            spec_uefi_no_tpm = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="linux-uefi-notpm")
            spec_uefi_no_tpm.update({"firmware": "uefi", "tpm": False})
            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                mock.patch.object(wiz_mod, "detect_uefi_firmware", return_value=(True, "/usr/share/edk2/x64/OVMF_CODE.4m.fd")),
                mock.patch.object(wiz_mod, "detect_swtpm", return_value=True),
                _patch_virt_install_which(),
            ):
                plan = wiz_mod.inspect_create_vm_plan(TEST_URI, spec_uefi_no_tpm)
            self.assertTrue(plan["canProceed"], msg=plan)
            self.assertIn("--boot=uefi", plan["argvPreview"])
            self.assertIn("--tpm=none", plan["argvPreview"])

            # UEFI with TPM enabled passes emulator TPM and NOT --tpm=none
            spec_uefi_tpm = dict(spec_uefi_no_tpm, name="linux-uefi-tpm", tpm=True)
            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                mock.patch.object(wiz_mod, "detect_uefi_firmware", return_value=(True, "/usr/share/edk2/x64/OVMF_CODE.4m.fd")),
                mock.patch.object(wiz_mod, "detect_swtpm", return_value=True),
                _patch_virt_install_which(),
            ):
                plan_tpm = wiz_mod.inspect_create_vm_plan(TEST_URI, spec_uefi_tpm)
            self.assertTrue(plan_tpm["canProceed"], msg=plan_tpm)
            self.assertNotIn("--tpm=none", plan_tpm["argvPreview"])
            self.assertTrue(any(a.startswith("--tpm=backend.type=emulator") for a in plan_tpm["argvPreview"]))

            # Real virt-install dry-run with --tpm=none emits zero <tpm> device
            if shutil.which("virt-install") is not None:
                spec_bios = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="bios-notpm-dry")
                with mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id):
                    plan_bios = wiz_mod.inspect_create_vm_plan(TEST_URI, spec_bios)
                self.assertIn("--tpm=none", plan_bios["argvPreview"])
                r = subprocess.run(
                    list(plan_bios["argvPreview"]) + ["--dry-run", "--print-xml=all"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(r.returncode, 0, msg=r.stderr or r.stdout)
                self.assertNotIn("<tpm", r.stdout)

    def test_phase52_p1_2_cancellation_during_final_network_lookup_never_launches_installer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "arch.iso"
            iso_file.write_bytes(b"\x01" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-prelaunch-cancel-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())
            spec = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="prelaunch-cancel-vm")

            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                _patch_virt_install_which(),
            ):
                plan = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                self.assertTrue(plan["canProceed"], msg=plan)

                real_open = wiz_mod.open_connection
                popen_called = {"flag": False}

                def _open_sending_sigterm_on_net_lookup(uri: str, *, require_write: bool = False):
                    c, st, err = real_open(uri, require_write=require_write)
                    if c is None:
                        return c, st, err

                    class _CW:
                        def __getattr__(self, k: str) -> Any:
                            return getattr(c, k)

                        def networkLookupByUUIDString(self, u: str) -> Any:
                            os.kill(os.getpid(), signal.SIGTERM)
                            return c.networkLookupByUUIDString(u)

                    return _CW(), st, err

                def _fail_if_popen(*a: Any, **kw: Any) -> Any:
                    popen_called["flag"] = True
                    raise AssertionError("Installer must NOT be launched after SIGTERM in final preflight")

                with (
                    mock.patch.object(wiz_mod, "open_connection", side_effect=_open_sending_sigterm_on_net_lookup),
                    _patch_virt_install_popen(_fail_if_popen),
                ):
                    with self.assertRaises(BackendError) as ctx:
                        wiz_mod.run_create_vm_job(
                            TEST_URI,
                            spec,
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                        )
                self.assertEqual(ctx.exception.code, "CREATE_CANCELLED")
                self.assertEqual(ctx.exception.details.get("partialArtifacts"), [])
                self.assertFalse(popen_called["flag"])

    def test_phase52_p1_3_storage_and_iso_drift_during_network_revalidation_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "arch.iso"
            iso_file.write_bytes(b"A" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-netrace-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())
            spec = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="netrace-vm")

            with (
                mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                _patch_virt_install_which(),
            ):
                plan = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                self.assertTrue(plan["canProceed"], msg=plan)
                dest_disk = Path(plan["destDiskPath"])

                real_open = wiz_mod.open_connection

                # Case A: Destination disk appears during final network lookup -> DESTINATION_EXISTS, zero Popen
                popen_a = {"flag": False}

                def _open_creating_dest_on_net_lookup(uri: str, *, require_write: bool = False):
                    c, st, err = real_open(uri, require_write=require_write)

                    class _CW:
                        def __getattr__(self, k: str) -> Any:
                            return getattr(c, k)

                        def networkLookupByUUIDString(self, u: str) -> Any:
                            dest_disk.write_bytes(b"appeared-concurrently")
                            return c.networkLookupByUUIDString(u)

                    return _CW(), st, err

                with (
                    mock.patch.object(wiz_mod, "open_connection", side_effect=_open_creating_dest_on_net_lookup),
                    _patch_virt_install_popen(lambda *a, **kw: popen_a.__setitem__("flag", True)),
                ):
                    with self.assertRaises(BackendError) as ctx_a:
                        wiz_mod.run_create_vm_job(
                            TEST_URI,
                            spec,
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                        )
                self.assertEqual(ctx_a.exception.code, "DESTINATION_EXISTS")
                self.assertFalse(popen_a["flag"])
                dest_disk.unlink()

                # Case B: ISO shrinks from 4096 bytes to 13 bytes during final network lookup -> PLAN_CHANGED, zero Popen
                popen_b = {"flag": False}

                def _open_mutating_iso_on_net_lookup(uri: str, *, require_write: bool = False):
                    c, st, err = real_open(uri, require_write=require_write)

                    class _CW:
                        def __getattr__(self, k: str) -> Any:
                            return getattr(c, k)

                        def networkLookupByUUIDString(self, u: str) -> Any:
                            iso_file.write_bytes(b"changed-media")
                            return c.networkLookupByUUIDString(u)

                    return _CW(), st, err

                with (
                    mock.patch.object(wiz_mod, "open_connection", side_effect=_open_mutating_iso_on_net_lookup),
                    _patch_virt_install_popen(lambda *a, **kw: popen_b.__setitem__("flag", True)),
                ):
                    with self.assertRaises(BackendError) as ctx_b:
                        wiz_mod.run_create_vm_job(
                            TEST_URI,
                            spec,
                            expected_plan_fingerprint=plan["planFingerprint"],
                            emit=lambda _e: None,
                        )
                self.assertEqual(ctx_b.exception.code, "PLAN_CHANGED")
                self.assertFalse(popen_b["flag"])

                # Case C (Phase 5.2 P2): Destination appears during final log emit -> caught BEFORE Popen
                iso_file.write_bytes(b"A" * 4096)
                plan_c = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                popen_c = {"flag": False}

                def _emit_creating_dest(ev: dict[str, Any]) -> None:
                    if ev.get("event") == "log":
                        dest_disk.write_bytes(b"appeared-during-emit")

                with _patch_virt_install_popen(lambda *a, **kw: popen_c.__setitem__("flag", True)):
                    with self.assertRaises(BackendError) as ctx_c:
                        wiz_mod.run_create_vm_job(
                            TEST_URI,
                            spec,
                            expected_plan_fingerprint=plan_c["planFingerprint"],
                            emit=_emit_creating_dest,
                        )
                self.assertEqual(ctx_c.exception.code, "DESTINATION_EXISTS")
                self.assertFalse(popen_c["flag"])
                dest_disk.unlink()

    def test_phase52_p1_4_verify_created_domain_rejects_extra_nic_writable_lun_and_rotated_network_uuid(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "vms"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "arch.iso"
            iso_file.write_bytes(b"\x01" * 4096)
            os.chmod(iso_file, 0o644)
            pool_uuid = self._define_dir_pool("wiz-strict-verify-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())

            net_orig_uuid = str(uuid_mod.uuid4())
            net_orig = self.conn.networkDefineXML(
                f"<network><name>verify-net</name><uuid>{net_orig_uuid}</uuid><bridge name='virbr15'/></network>"
            )
            net_orig.create()
            self._created_nets.append("verify-net")

            def _run_strict(
                case_name: str,
                *,
                extra_devices_xml: str = "",
                rotate_network: bool = False,
                expect_ok: bool = False,
            ) -> None:
                spec = self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name=case_name)
                spec["networkSource"] = "verify-net"
                with (
                    mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                    _patch_virt_install_which(),
                ):
                    plan = wiz_mod.inspect_create_vm_plan(TEST_URI, spec)
                    self.assertTrue(plan["canProceed"], msg=plan)
                    dest = Path(plan["destDiskPath"])

                    def _spawn(cmd: Any, *a: Any, **kw: Any) -> Any:
                        subprocess.run(["qemu-img", "create", "-f", "qcow2", str(dest), "1G"], check=True, capture_output=True)
                        if rotate_network:
                            n = self.conn.networkLookupByName("verify-net")
                            if n.isActive():
                                n.destroy()
                            n.undefine()
                            n_new = self.conn.networkDefineXML(
                                f"<network><name>verify-net</name><uuid>{uuid_mod.uuid4()}</uuid><bridge name='virbr15'/></network>"
                            )
                            n_new.create()
                        self.conn.defineXML(
                            f"""<domain type='test'>
                              <name>{case_name}</name>
                              <uuid>{uuid_mod.uuid4()}</uuid>
                              <memory unit='MiB'>1024</memory>
                              <vcpu>2</vcpu>
                              <os><type arch='x86_64'>hvm</type></os>
                              <devices>
                                <disk type='file' device='disk'>
                                  <driver name='qemu' type='qcow2'/>
                                  <source file='{dest}'/>
                                  <target dev='vda' bus='virtio'/>
                                </disk>
                                <interface type='network'>
                                  <source network='verify-net'/>
                                  <model type='virtio'/>
                                </interface>
                                {extra_devices_xml}
                              </devices>
                            </domain>"""
                        )
                        self._created_domains.append(case_name)
                        return subprocess.Popen(
                            [sys.executable, "-c", "print('done')"],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT,
                            text=True,
                            start_new_session=True,
                        )

                    with _patch_virt_install_popen(_spawn):
                        if expect_ok:
                            res = wiz_mod.run_create_vm_job(TEST_URI, spec, expected_plan_fingerprint=plan["planFingerprint"], emit=lambda _e: None)
                            self.assertEqual(res["name"], case_name)
                        else:
                            with self.assertRaises(BackendError) as ctx:
                                wiz_mod.run_create_vm_job(TEST_URI, spec, expected_plan_fingerprint=plan["planFingerprint"], emit=lambda _e: None)
                            self.assertEqual(ctx.exception.code, "CREATE_VERIFICATION_FAILED", msg=case_name)
                            self.assertTrue(dest.exists(), msg=f"{case_name} must preserve disk")
                            self.assertTrue(ctx.exception.details.get("partialArtifacts"), msg=case_name)

            # 1. Valid readonly installation CDROM alongside single writable disk + single NIC passes
            _run_strict(
                "strict-ok-with-cdrom",
                extra_devices_xml=(
                    f"<disk type='file' device='cdrom'><driver name='qemu' type='raw'/>"
                    f"<source file='{iso_file}'/><target dev='sda' bus='sata'/><readonly/></disk>"
                ),
                expect_ok=True,
            )
            # 2. Extra NIC attached to another bridge -> rejected
            _run_strict(
                "strict-extra-nic",
                extra_devices_xml="<interface type='bridge'><source bridge='br0'/><model type='virtio'/></interface>",
            )
            # 3. Extra writable block-backed LUN -> rejected
            _run_strict(
                "strict-writable-lun",
                extra_devices_xml=(
                    "<disk type='block' device='lun'><driver name='qemu' type='raw'/>"
                    "<source dev='/dev/null'/><target dev='sda' bus='scsi'/></disk>"
                ),
            )
            # 4. Replacement virtual network recreated under same name with different UUID -> rejected
            _run_strict("strict-rotated-net-uuid", rotate_network=True)

    def test_backend_state_js_create_job_reducer_and_plan_matching(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node binary not installed")
        js_code = f"""
        const fs = require('fs');
        const vm = require('vm');
        const src = fs.readFileSync({str(REPO_ROOT / 'BackendState.js')!r}, 'utf8');
        const ctx = {{}};
        vm.createContext(ctx);
        vm.runInContext(src, ctx);

        const spec = {{
          name: 'arch-dev', osVariant: 'archlinux', vcpus: 2, memoryMiB: 2048,
          firmware: 'uefi', tpm: false, poolUuid: '11111111-1111-4111-8111-111111111111',
          diskSizeGiB: 20, diskBus: 'virtio', isoPath: '/tmp/ISO Dir /arch.iso',
          networkType: 'network', networkSource: 'default', nicModel: 'virtio'
        }};
        const parsed = ctx.parseCreatePlanResponse(
          {{ id: 'create-plan-1', spec }},
          false,
          JSON.stringify({{ id: 'create-plan-1', ok: true, data: Object.assign({{}}, spec, {{ canProceed: true, planFingerprint: 'a'.repeat(64) }}) }}),
          '', 'timeout', 'invalid'
        );
        if (parsed.ignored || !parsed.plan) throw new Error('Expected valid parsed plan');
        if (!ctx.canCommitCreatePlan('create-plan-1', spec, parsed.plan, false, '')) {{
          throw new Error('Expected canCommitCreatePlan=true');
        }}
        for (const [path, expected] of [
          ['/tmp//./ISO Dir /arch.iso', true],
          ['/tmp/ISO Dir/arch.iso', false],
          ['/tmp/ISO Dir /arch.iso ', false],
          ['/tmp/other/../ISO Dir /arch.iso', false]
        ]) {{
          const draft = Object.assign({{}}, spec, {{ isoPath: path }});
          if (ctx.canCommitCreatePlan('create-plan-1', draft, parsed.plan, false, '') !== expected)
            throw new Error('Wrong ISO path match: ' + path);
        }}
        // Changing any field invalidates plan match
        const edited = Object.assign({{}}, spec, {{ vcpus: 4 }});
        if (ctx.canCommitCreatePlan('create-plan-1', edited, parsed.plan, false, '')) {{
          throw new Error('Edited spec must not match stale plan');
        }}
        // Streaming job reducer transitions
        let job = ctx.startCreateVmJobState('arch-dev', '/var/lib/libvirt/images/arch-dev.qcow2');
        if (!ctx.isCreateVmJobActive(job)) throw new Error('Job should be active');
        job = ctx.applyCreateVmStreamLine(job, JSON.stringify({{ event: 'log', line: 'Allocating disk...' }}));
        job = ctx.applyCreateVmStreamLine(job, JSON.stringify({{ event: 'stage', stage: 'verifying', message: 'Verifying...' }}));
        if (job.state !== 'verifying') throw new Error('Expected verifying state');
        job = ctx.applyCreateVmStreamLine(job, JSON.stringify({{ event: 'done', ok: true, data: {{ uuid: '22222222-2222-4222-8222-222222222222', diskPath: '/var/lib/libvirt/images/arch-dev.qcow2' }} }}));
        if (job.state !== 'succeeded' || ctx.isCreateVmJobActive(job)) throw new Error('Expected succeeded inactive job');
        console.log('JS_WIZARD_OK');
        """
        proc = subprocess.run([node, "-e", js_code], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        self.assertIn("JS_WIZARD_OK", proc.stdout)

    def test_qt6_production_vm_wizard_and_bounded_panel_scroll(self) -> None:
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

            (commons_dir / "qmldir").write_text(
                "module qs.Commons\n"
                "singleton Color 1.0 Color.qml\n"
                "singleton Style 1.0 Style.qml\n"
                "Translations 1.0 Translations.qml\n",
                encoding="utf-8",
            )
            (commons_dir / "Color.qml").write_text(
                "pragma Singleton\nimport QtQuick\nQtObject {\n"
                "  readonly property color foreground: '#ffffff'\n"
                "  readonly property color accent: '#55aaff'\n"
                "  readonly property color warning: '#ffaa00'\n"
                "  readonly property color urgent: '#ff5555'\n"
                "}\n",
                encoding="utf-8",
            )
            (commons_dir / "Style.qml").write_text(
                "pragma Singleton\nimport QtQuick\nQtObject {\n"
                "  readonly property QtObject font: QtObject {\n"
                "    readonly property string family: 'Sans'\n"
                "    readonly property int title: 16\n"
                "    readonly property int subtitle: 14\n"
                "    readonly property int heading: 17\n"
                "    readonly property int display: 26\n"
                "    readonly property int body: 13\n"
                "    readonly property int bodySmall: 12\n"
                "    readonly property int caption: 11\n"
                "    readonly property int iconLarge: 20\n"
                "  }\n"
                "  readonly property QtObject spacing: QtObject {\n"
                "    readonly property int xxs: 2\n"
                "    readonly property int xs: 4\n"
                "    readonly property int sm: 6\n"
                "    readonly property int md: 8\n"
                "    readonly property int lg: 12\n"
                "    readonly property int xl: 14\n"
                "    readonly property int xxl: 16\n"
                "    readonly property int rowPaddingX: 12\n"
                "    readonly property int controlPaddingX: 10\n"
                "    readonly property int controlHeight: 28\n"
                "  }\n"
                "  readonly property real cornerRadius: 6\n"
                "  readonly property int normalBorderWidth: 1\n"
                "  readonly property int selectedBorderWidth: 1\n"
                "  readonly property color normalFill: '#1a2230'\n"
                "  readonly property color hoverFill: '#243044'\n"
                "  readonly property color selectedFill: '#2a3a54'\n"
                "  readonly property color normalBorderColor: '#334155'\n"
                "  readonly property color hoverBorderColor: '#64748b'\n"
                "  readonly property color selectedBorderColor: '#55aaff'\n"
                "  readonly property color focusBorderColor: '#55aaff'\n"
                "  function space(n) { return n }\n"
                "}\n",
                encoding="utf-8",
            )
            i18n_json = json.loads((REPO_ROOT / "i18n" / "en.json").read_text(encoding="utf-8"))
            (commons_dir / "Translations.qml").write_text(
                "import QtQuick\nQtObject {\n"
                f"  readonly property var _dict: ({json.dumps(i18n_json)})\n"
                "  property url directory\n"
                "  function t(k) { var v = _dict[k]; return (typeof v === 'string') ? v : String(k) }\n"
                "  function tn(k, n) {\n"
                "    var v = _dict[k];\n"
                "    if (v && typeof v === 'object') return String(Number(n) === 1 ? (v.one || v.other || k) : (v.other || v.one || k));\n"
                "    return t(k);\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )

            (ui_dir / "qmldir").write_text(
                "module qs.Ui\n"
                "Panel 1.0 Panel.qml\n"
                "KeyboardPanel 1.0 KeyboardPanel.qml\n"
                "PanelKeyCatcher 1.0 PanelKeyCatcher.qml\n"
                "FilterInput 1.0 FilterInput.qml\n"
                "PanelToolTip 1.0 PanelToolTip.qml\n",
                encoding="utf-8",
            )
            (ui_dir / "Panel.qml").write_text(
                "import QtQuick\nItem {\n"
                "  property string moduleName: ''\n"
                "  property string ipcTarget: ''\n"
                "  property bool manageIpc: false\n"
                "  property bool opened: true\n"
                "  property bool popoutSwitchClosing: false\n"
                "  property var bar: null\n"
                "  property var controller: ({ show: function(){}, hide: function(){} })\n"
                "}\n",
                encoding="utf-8",
            )
            (ui_dir / "KeyboardPanel.qml").write_text(
                "import QtQuick\nItem {\n"
                "  id: kp\n"
                "  property var anchorItem: null\n"
                "  property var owner: null\n"
                "  property var bar: null\n"
                "  property bool open: true\n"
                "  property bool yielding: false\n"
                "  property bool centerOnBar: false\n"
                "  property var focusTarget: null\n"
                "  property int padding: 0\n"
                "  property real maxHeightCap: 730\n"
                "  property real contentWidth: 400\n"
                "  property real contentHeight: 600\n"
                "  property Component content: null\n"
                "  readonly property var loadedContent: loader.item\n"
                "  readonly property real loadedContentHeight: loader.item ? loader.item.implicitHeight : 0\n"
                "  function fittedContentWidth(w) { return w }\n"
                "  function fittedContentHeight(h) { return Math.min(h + 2 * padding, maxHeightCap) }\n"
                "  width: contentWidth\n"
                "  height: contentHeight\n"
                "  Loader { id: loader; anchors.fill: parent; anchors.margins: kp.padding; sourceComponent: kp.content }\n"
                "}\n",
                encoding="utf-8",
            )
            (ui_dir / "PanelKeyCatcher.qml").write_text(
                "import QtQuick\nItem {\n"
                "  property bool blocked: false\n"
                "  signal closeRequested()\n"
                "  signal tabRequested(int direction)\n"
                "}\n",
                encoding="utf-8",
            )
            (ui_dir / "FilterInput.qml").write_text("import QtQuick\nTextInput {}\n", encoding="utf-8")
            (ui_dir / "PanelToolTip.qml").write_text("import QtQuick\nItem { property string text: '' }\n", encoding="utf-8")

            (qs_mod_dir / "qmldir").write_text("module Quickshell\nsingleton Quickshell 1.0 Quickshell.qml\n", encoding="utf-8")
            (qs_mod_dir / "Quickshell.qml").write_text(
                "pragma Singleton\nimport QtQuick\nQtObject { function execDetached(a) {} }\n",
                encoding="utf-8",
            )

            mock_caps = json.dumps(wiz_mod.inspect_wizard_capabilities(TEST_URI))
            mock_snap = json.dumps(backend_main.build_mock_snapshot(5))
            harness = stub_root / "test_wizard_qml.qml"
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
                  property string diagIsoSeen: ""
                  property var inspectSpecSeen: null
                  property var committedCall: null

                  Components.VmWizard {{
                    id: wiz
                    width: 400
                    strings: testStrings
                    capabilities: rootItem.capsData
                    mutationsAllowed: true
                    mockMode: false
                    filePickerAvailable: true
                    onDiagnoseIsoRequested: function(p) {{ rootItem.diagIsoSeen = p }}
                    onInspectPlanRequested: function(s) {{ rootItem.inspectSpecSeen = s }}
                    onStartCreateRequested: function(s, fp) {{ rootItem.committedCall = {{ spec: s, fp: fp }} }}
                  }}

                  QtObject {{
                    id: fakeHost
                    property string connectionState: "rw"
                    property string connectionUri: "qemu:///system"
                    property string connectionError: ""
                    property string libvirtVersion: "11.0"
                    property bool inLibvirtGroup: true
                    property var toolsMap: ({{ "virt-manager": true, "zenity": true }})
                    property var primaryNetwork: ({{ name: "default", bridge: "virbr0", active: true }})
                    property int runningCount: 2
                    property int totalCount: 5
                    property var domains: ({mock_snap}).domains
                    property bool hasInventory: true
                    property bool inventoryStale: false
                    property bool mutationsAllowed: true
                    property bool consoleAllowed: true
                    property bool actionBusy: false
                    property var pendingActions: ({{}})
                    property var reconcilingActions: ({{}})
                    property var hardwareReconciling: ({{}})
                    property string lastError: ""
                    property string statusNotice: ""
                    property string statusNoticeKind: "info"
                    property bool planLoading: false
                    property var undefinePlan: null
                    property string undefinePlanError: ""
                    property bool relinkPlanLoading: false
                    property var relinkPlan: null
                    property string relinkPlanError: ""
                    property bool clonePlanLoading: false
                    property var clonePlan: null
                    property string clonePlanError: ""
                    property var cloneJob: ({{ state: "idle" }})
                    property bool cloneActive: false
                    property bool filePickerAvailable: true
                    property bool filePickerActive: false
                    property var pickedDiskSelection: null
                    property var lastAppliedNetworkResult: null
                    property string expandedUuid: ""
                    property var expandedDetails: null
                    property var expandedStats: null
                    property var expandedSnapshots: null
                    property bool detailsLoading: false
                    property string detailsError: ""
                    property var hostNetworks: []
                    property var hostBridges: []
                    property var hostPrimaryNetwork: null
                    property var storagePools: []
                    property var preferredPool: null
                    property var qemuIdentity: null
                    property var poolVolumesByUuid: ({{}})
                    property string poolVolumesLoadingUuid: ""
                    property var pathDiagnostics: null
                    property var pickedStorageDir: null
                    property bool networkStopPlanLoading: false
                    property var networkStopPlan: null
                    property string networkStopPlanError: ""
                    property bool isMockMode: false
                    property var wizardCapabilities: rootItem.capsData
                    property bool wizardCapabilitiesLoading: false
                    property string wizardCapabilitiesError: ""
                    property var wizardOsVariants: []
                    property var isoDiagnostics: null
                    property bool isoDiagLoading: false
                    property var pickedIsoFile: null
                    property var createPlan: null
                    property string createPlanReqId: ""
                    property bool createPlanLoading: false
                    property string createPlanError: ""
                    property var createJob: ({{ state: "idle" }})
                    property bool createActive: false
                    function fetchWizardCapabilities() {{}}
                    function clearCreatePlan() {{}}
                  }}

                  App.KvmPanel {{
                    id: kvmPanel
                    hostWidget: fakeHost
                    wizardOpen: true
                  }}

                  Component.onCompleted: {{
                    // 1. Test step 0 validation & Windows 11 defaults
                    if (!wiz.visibleOsVariants.length) {{ console.error("FAIL: missing default choices"); Qt.quit(); return }}
                    wiz.draftOsSearch = "no-such-os"
                    wiz.osVariants = []
                    if (wiz.visibleOsVariants.length) {{ console.error("FAIL: empty results replaced by defaults"); Qt.quit(); return }}
                    wiz.draftOsSearch = ""
                    wiz.osVariants = null
                    if (!wiz.visibleOsVariants.length) {{ console.error("FAIL: no fallback catalog"); Qt.quit(); return }}
                    wiz.capabilities = Object.assign({{}}, rootItem.capsData, {{uefiAvailable:false, swtpmAvailable:false}})
                    wiz.draftName = "bad name!"
                    if (wiz.step0Valid) {{ console.error("FAIL: bad name accepted"); Qt.quit(); return }}
                    wiz.draftName = "win11-lab"
                    wiz.selectOsVariant("win11", "Windows 11", "winnt")
                    var expectedWarnings = ["wizard.win11Uefi", "wizard.win11Tpm", "wizard.windowsDrivers"].map(testStrings.t)
                    if (JSON.stringify(wiz.osDefaultsWarnings) !== JSON.stringify(expectedWarnings)) {{
                      console.error("FAIL: Windows warnings", wiz.osDefaultsWarnings); Qt.quit(); return
                    }}
                    wiz.capabilities = rootItem.capsData
                    if (!wiz.step0Valid || wiz.draftDiskBus !== "sata" || wiz.draftNicModel !== "e1000e") {{
                      console.error("FAIL: win11 defaults not applied", wiz.draftDiskBus, wiz.draftNicModel)
                      Qt.quit(); return
                    }}
                    // Switch to Linux
                    wiz.selectOsVariant("archlinux", "Arch Linux", "linux")
                    if (wiz.draftDiskBus !== "virtio" || wiz.draftNicModel !== "virtio") {{
                      console.error("FAIL: linux defaults not applied")
                      Qt.quit(); return
                    }}
                    // 2. Test verbatim ISO path with trailing space via pickedIsoFile
                    wiz.pickedIsoFile = {{ path: "/tmp/ISO Dir /arch .iso ", seq: 1 }}
                    if (wiz.draftIsoPath !== "/tmp/ISO Dir /arch .iso " || diagIsoSeen !== "/tmp/ISO Dir /arch .iso ") {{
                      console.error("FAIL: ISO path trimmed or not diagnosed verbatim:", JSON.stringify(wiz.draftIsoPath), JSON.stringify(diagIsoSeen))
                      Qt.quit(); return
                    }}
                    // 3. Test advancing to step 4 triggers inspectPlanRequested and enables commit when plan matches
                    wiz.isoDiagnostics = {{path: "/tmp/ISO Dir /arch .iso "}}
                    wiz.draftIsoPath = "/tmp//ISO Dir /./arch .iso "
                    if (!wiz.activeIsoDiag) {{ console.error("FAIL: lost normalized ISO diagnosis"); Qt.quit(); return }}
                    wiz.draftIsoPath = "/tmp/ISO Dir /arch .iso"
                    if (wiz.activeIsoDiag) {{ console.error("FAIL: ignored trailing space"); Qt.quit(); return }}
                    wiz.draftIsoPath = "/tmp/ISO Dir /arch .iso "
                    wiz.draftPoolUuid = "11111111-1111-4111-8111-111111111111"
                    wiz.draftNetSource = "default"
                    wiz.goToStep(4)
                    if (!inspectSpecSeen || inspectSpecSeen.isoPath !== "/tmp/ISO Dir /arch .iso ") {{
                      console.error("FAIL: inspectPlanRequested did not receive verbatim spec")
                      Qt.quit(); return
                    }}
                    wiz.createPlanReqId = "create-plan-7"
                    wiz.createPlan = Object.assign({{}}, wiz.currentSpec, {{
                      requestId: "create-plan-7",
                      canProceed: true,
                      planFingerprint: "b".repeat(64),
                      destDiskPath: "/var/lib/libvirt/images/win11-lab.qcow2",
                      spaceSummary: {{ requiredBytes: 20 * 1024 * 1024 * 1024, availableBytes: 418 * 1024 * 1024 * 1024 }},
                      blockers: [],
                      warnings: []
                    }})
                    if (!wiz.canCommitCreate) {{
                      console.error("FAIL: canCommitCreate should be true for matching plan")
                      Qt.quit(); return
                    }}
                    if (!wiz.hasSummarySpace || wiz.summarySpaceText.indexOf("20 GiB") < 0 || wiz.summarySpaceText.indexOf("418 GiB") < 0) {{
                      console.error("FAIL: summarySpaceText did not bind nested spaceSummary:", wiz.hasSummarySpace, wiz.summarySpaceText)
                      Qt.quit(); return
                    }}
                    // 4. Test KvmPanel bounded outer scrolling with wizard open at 768p (730px) & 1080p (1000px)
                    var kp = kvmPanel.children[0]
                    if (!kp || !kp.loadedContent || !kp.loadedContent.panelScroll) {{
                      console.error("FAIL: KvmPanel panelScroll not accessible")
                      Qt.quit(); return
                    }}
                    kp.maxHeightCap = 730
                    if (kp.contentHeight > 730) {{
                      console.error("FAIL: 768p panel height exceeded cap:", kp.contentHeight)
                      Qt.quit(); return
                    }}
                    kp.maxHeightCap = 1000
                    if (kp.contentHeight > 1000) {{
                      console.error("FAIL: 1080p panel height exceeded cap:", kp.contentHeight)
                      Qt.quit(); return
                    }}
                    console.log("QT6_WIZARD_AND_PANEL_OK:" + kp.loadedContent.panelScroll.contentHeight)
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

            proc = subprocess.run(
                [qml6, "-I", str(stub_root), str(harness)],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            self.assertEqual(proc.returncode, 0, msg=combined)
            self.assertIn("QT6_WIZARD_AND_PANEL_OK:", combined, msg=combined)
            self.assertNotIn("TypeError", combined, msg=combined)
            self.assertNotIn("ReferenceError", combined, msg=combined)
            self.assertNotIn("FAIL:", combined, msg=combined)

    def test_phase72_libvirt_volume_fallback_for_0600_created_disk(self) -> None:
        # When libvirtd creates a 0600 root/qemu volume on qemu:///system, unprivileged qemu-img lacks read access.
        # _verify_created_disk_via_libvirt must verify format=qcow2, exact virtual capacity, and no backingStore
        # via libvirt's storageVolLookupByPath + blockInfo, and fail closed on any mismatch or missing volume.
        class _FakeVol:
            def __init__(self, xml: str, cap: int) -> None:
                self._xml = xml
                self._cap = cap

            def XMLDesc(self, _flags: int = 0) -> str:
                return self._xml

            def info(self) -> list[int]:
                return [0, self._cap, 4096]

        class _FakeDom:
            def __init__(self, cap: int) -> None:
                self._cap = cap

            def blockInfo(self, _dev: str, _flags: int = 0) -> list[int]:
                return [self._cap, 4096, 4096]

        class _FakeConn:
            def __init__(self, vol: Any) -> None:
                self._vol = vol

            def storageVolLookupByPath(self, _path: str) -> Any:
                if self._vol is None:
                    raise RuntimeError("volume not found")
                return self._vol

        expected_bytes = 1024 * 1024 * 1024
        good_xml = "<volume><target><format type='qcow2'/></target></volume>"
        wiz_mod._verify_created_disk_via_libvirt(
            _FakeConn(_FakeVol(good_xml, expected_bytes)),
            _FakeDom(expected_bytes),
            disk_canon="/tmp/test.qcow2",
            target_dev="vda",
            expected_disk_bytes=expected_bytes,
        )

        # Wrong format -> fail closed
        raw_xml = "<volume><target><format type='raw'/></target></volume>"
        with self.assertRaises(BackendError) as ctx_fmt:
            wiz_mod._verify_created_disk_via_libvirt(
                _FakeConn(_FakeVol(raw_xml, expected_bytes)),
                _FakeDom(expected_bytes),
                disk_canon="/tmp/test.qcow2",
                target_dev="vda",
                expected_disk_bytes=expected_bytes,
            )
        self.assertEqual(ctx_fmt.exception.code, "CREATE_VERIFICATION_FAILED")

        # Unexpected backingStore -> fail closed
        backing_xml = "<volume><target><format type='qcow2'/></target><backingStore><path>/tmp/base.qcow2</path></backingStore></volume>"
        with self.assertRaises(BackendError) as ctx_bk:
            wiz_mod._verify_created_disk_via_libvirt(
                _FakeConn(_FakeVol(backing_xml, expected_bytes)),
                _FakeDom(expected_bytes),
                disk_canon="/tmp/test.qcow2",
                target_dev="vda",
                expected_disk_bytes=expected_bytes,
            )
        self.assertEqual(ctx_bk.exception.code, "CREATE_VERIFICATION_FAILED")

        # Capacity mismatch -> fail closed
        with self.assertRaises(BackendError) as ctx_cap:
            wiz_mod._verify_created_disk_via_libvirt(
                _FakeConn(_FakeVol(good_xml, expected_bytes * 2)),
                _FakeDom(expected_bytes * 2),
                disk_canon="/tmp/test.qcow2",
                target_dev="vda",
                expected_disk_bytes=expected_bytes,
            )
        self.assertEqual(ctx_cap.exception.code, "CREATE_VERIFICATION_FAILED")

        # Missing volume -> fail closed
        with self.assertRaises(BackendError) as ctx_miss:
            wiz_mod._verify_created_disk_via_libvirt(
                _FakeConn(None),
                _FakeDom(expected_bytes),
                disk_canon="/tmp/test.qcow2",
                target_dev="vda",
                expected_disk_bytes=expected_bytes,
            )
        self.assertEqual(ctx_miss.exception.code, "CREATE_VERIFICATION_FAILED")

    def test_phase751_p1_2_unreadable_libvirt_managed_peer_disk_allows_second_vm_while_untracked_fails_closed(self) -> None:
        from backend import cloning as clone_mod
        from backend import importer as imp_mod

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            pool_dir = root / "pool"
            pool_dir.mkdir(mode=0o755)
            os.chmod(pool_dir, 0o755)
            iso_file = root / "install.iso"
            iso_file.write_bytes(b"I" * 4096)
            os.chmod(iso_file, 0o644)
            src_vmdk = root / "src.vmdk"
            subprocess.run(["qemu-img", "create", "-f", "vmdk", str(src_vmdk), "4M"], check=True, capture_output=True)

            pool_uuid = self._define_dir_pool("wiz-p751-pool", pool_dir, active=True)
            qemu_id = _make_confirmed_qemu_id(os.getuid(), os.getgid())

            # VM 1 disk is chmod 000 (simulating libvirtd 0600 root/qemu volume unreadable by desktop user)
            vm1_disk = pool_dir / "first-vm.qcow2"
            subprocess.run(["qemu-img", "create", "-f", "qcow2", str(vm1_disk), "4M"], check=True, capture_output=True)
            base_disk = pool_dir / "base-backing.qcow2"
            subprocess.run(["qemu-img", "create", "-f", "qcow2", str(base_disk), "4M"], check=True, capture_output=True)
            os.chmod(vm1_disk, 0o000)
            try:
                self.conn.defineXML(
                    f"""<domain type='test'>
                      <name>first-vm</name>
                      <uuid>{uuid_mod.uuid4()}</uuid>
                      <memory unit='MiB'>512</memory>
                      <vcpu>1</vcpu>
                      <os><type arch='x86_64'>hvm</type></os>
                      <devices>
                        <disk type='file' device='disk'>
                          <driver name='qemu' type='qcow2'/>
                          <source file='{vm1_disk}'/>
                          <target dev='vda' bus='virtio'/>
                        </disk>
                      </devices>
                    </domain>"""
                )
                self._created_domains.append("first-vm")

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

                real_open_wiz = wiz_mod.open_connection
                real_open_imp = imp_mod.open_connection
                standalone_map = {str(vm1_disk): "<volume><target><format type='qcow2'/></target></volume>"}

                # Case A: Unreadable VM 1 disk IS tracked by libvirt as standalone qcow2 -> VM 2 Wizard & Pool Importer ALLOWED!
                with (
                    mock.patch.object(wiz_mod, "detect_qemu_identity", return_value=qemu_id),
                    mock.patch.object(imp_mod, "detect_qemu_identity", return_value=qemu_id),
                    mock.patch.object(
                        wiz_mod,
                        "open_connection",
                        side_effect=lambda u, **kw: (_VolConnProxy(real_open_wiz(u, **kw)[0], standalone_map), "rw", None),
                    ),
                    mock.patch.object(
                        imp_mod,
                        "open_connection",
                        side_effect=lambda u, **kw: (_VolConnProxy(real_open_imp(u, **kw)[0], standalone_map), "rw", None),
                    ),
                ):
                    plan_vm2 = wiz_mod.inspect_create_vm_plan(
                        TEST_URI,
                        self._base_spec(pool_uuid=pool_uuid, iso_path=str(iso_file), name="second-vm"),
                    )
                    self.assertTrue(plan_vm2["canProceed"], msg=plan_vm2)

                    plan_imp2 = imp_mod.inspect_import_plan(
                        TEST_URI,
                        {
                            "convertOnly": True,
                            "name": "second-imp",
                            "sourcePath": str(src_vmdk),
                            "poolUuid": pool_uuid,
                        },
                    )
                    self.assertTrue(plan_imp2["canProceed"], msg=plan_imp2)

                # Case B: Unreadable VM 1 disk has <backingStore><path>base_disk</path></backingStore> -> backing dependency recorded!
                backed_map = {
                    str(vm1_disk): f"<volume><target><format type='qcow2'/></target><backingStore><path>{base_disk}</path></backingStore></volume>"
                }
                paths_b, devinos_b = clone_mod._collect_all_existing_storage_identities(
                    _VolConnProxy(self.conn, backed_map), libvirt
                )
                self.assertIn(str(vm1_disk), paths_b)
                self.assertIn(str(base_disk), paths_b)
                st_base = os.stat(base_disk)
                self.assertIn((int(st_base.st_dev), int(st_base.st_ino)), devinos_b)

                # Case C: Arbitrary unreadable 000 disk NOT tracked by libvirt -> STILL fails closed!
                with self.assertRaises(BackendError) as ctx_untracked:
                    clone_mod._collect_all_existing_storage_identities(
                        _VolConnProxy(self.conn, {}), libvirt
                    )
                self.assertEqual(ctx_untracked.exception.code, "DEPENDENCY_CHECK_FAILED")
            finally:
                os.chmod(vm1_disk, 0o644)


if __name__ == "__main__":
    unittest.main()
