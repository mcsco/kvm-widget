"""Phase 4 host networking, storage pools, preferred pool persistence, and QEMU permission diagnostics tests."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
import uuid as uuid_mod
from pathlib import Path
from typing import Any
from unittest import mock

import libvirt  # type: ignore[import-not-found]

from backend import networks as net_mod
from backend import storage as stor_mod
from backend.main import handle_request
from backend.mock_data import (
    build_mock_host_networks,
    build_mock_storage_pools,
    generate_mock_domains,
)
from backend.validation import BackendError, TEST_URI

REPO_ROOT = Path(__file__).resolve().parent.parent


class HostNetworkingTests(unittest.TestCase):
    def setUp(self) -> None:
        libvirt.registerErrorHandler(lambda _ctx, _err: None, None)
        self.conn = libvirt.open(TEST_URI)
        self._created_domains: list[str] = []
        self._created_nets: list[str] = []

    def tearDown(self) -> None:
        for dname in reversed(self._created_domains):
            try:
                dom = self.conn.lookupByName(dname)
                if dom.isActive():
                    dom.destroy()
                if dom.isPersistent():
                    dom.undefine()
            except libvirt.libvirtError:
                pass
        for nname in reversed(self._created_nets):
            try:
                net = self.conn.networkLookupByName(nname)
                if net.isActive():
                    net.destroy()
                if net.isPersistent():
                    net.undefine()
            except libvirt.libvirtError:
                pass
        try:
            self.conn.close()
        except libvirt.libvirtError:
            pass

    def _define_net(self, name: str, bridge: str, ip: str, *, active: bool = True) -> tuple[str, Any]:
        net_uuid = str(uuid_mod.uuid4())
        xml = f"""
<network>
  <name>{name}</name>
  <uuid>{net_uuid}</uuid>
  <forward mode='nat'/>
  <bridge name='{bridge}' stp='on' delay='0'/>
  <ip address='{ip}' netmask='255.255.255.0'>
    <dhcp>
      <range start='{ip[:-1]}10' end='{ip[:-1]}200'/>
    </dhcp>
  </ip>
</network>
""".strip()
        net = self.conn.networkDefineXML(xml)
        self._created_nets.append(name)
        if active:
            net.create()
        return net_uuid, net

    def _define_vm_on_net(self, name: str, net_name: str, *, active: bool = True) -> tuple[str, Any]:
        dom_uuid = str(uuid_mod.uuid4())
        xml = f"""
<domain type='test'>
  <name>{name}</name>
  <uuid>{dom_uuid}</uuid>
  <memory unit='MiB'>512</memory>
  <vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <interface type='network'>
      <mac address='52:54:00:41:00:{len(self._created_domains) + 10:02x}'/>
      <source network='{net_name}'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>
""".strip()
        dom = self.conn.defineXML(xml)
        self._created_domains.append(name)
        if active:
            dom.create()
        return dom_uuid, dom

    def test_dynamic_network_discovery_leases_and_bridge_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sys_net = Path(td)
            (sys_net / "br0" / "bridge").mkdir(parents=True)
            (sys_net / "br0" / "operstate").write_text("up\n", encoding="utf-8")
            (sys_net / "virbr99" / "bridge").mkdir(parents=True)
            (sys_net / "virbr99" / "operstate").write_text("up\n", encoding="utf-8")

            net_uuid, _net = self._define_net("lab-net", "virbr99", "10.44.0.1", active=True)
            self._define_vm_on_net("net-vm-1", "lab-net", active=True)

            data = net_mod.list_host_networks(TEST_URI, sys_class_net=str(sys_net))
            nets_by_uuid = {n["uuid"]: n for n in data["networks"]}
            self.assertIn(net_uuid, nets_by_uuid)
            lab = nets_by_uuid[net_uuid]
            self.assertEqual(lab["name"], "lab-net")
            self.assertTrue(lab["active"])
            self.assertEqual(lab["bridge"], "virbr99")
            self.assertEqual(lab["runningDomainCount"], 1)
            self.assertTrue(lab["stopRequiresConfirmation"])
            self.assertEqual(len(lab["ipRanges"]), 1)
            self.assertEqual(lab["ipRanges"][0]["address"], "10.44.0.1")
            self.assertEqual(lab["ipRanges"][0]["dhcpRanges"][0]["start"], "10.44.0.10")
            # virbr99 is libvirt-managed so only external br0 appears under host bridges
            bridge_names = [b["name"] for b in data["bridges"]]
            self.assertEqual(bridge_names, ["br0"])
            self.assertIsNotNone(data["primaryNetwork"])

    def test_pre_stop_impact_confirmation_plan_changed_and_lifecycle(self) -> None:
        net_uuid, _net = self._define_net("stop-guard-net", "virbr77", "10.77.0.1", active=True)
        self._define_vm_on_net("stop-vm-a", "stop-guard-net", active=True)

        # 1. Inspect pre-stop impact lists running VM and returns planFingerprint
        plan = net_mod.inspect_network_stop_plan(TEST_URI, net_uuid)
        self.assertTrue(plan["requiresConfirmation"])
        self.assertEqual([d["name"] for d in plan["affectedRunningDomains"]], ["stop-vm-a"])
        self.assertEqual(len(plan["planFingerprint"]), 64)

        # 2. Unconfirmed stop is blocked with NETWORK_IN_USE (network stays active!)
        with self.assertRaises(BackendError) as ctx_block:
            net_mod.stop_host_network(TEST_URI, net_uuid, confirm_affected=False)
        self.assertEqual(ctx_block.exception.code, "NETWORK_IN_USE")
        self.assertTrue(self.conn.networkLookupByUUIDString(net_uuid).isActive())

        # 3. A second VM starts attaching to the network -> stale planFingerprint rejected with PLAN_CHANGED!
        self._define_vm_on_net("stop-vm-b", "stop-guard-net", active=True)
        with self.assertRaises(BackendError) as ctx_drift:
            net_mod.stop_host_network(
                TEST_URI,
                net_uuid,
                confirm_affected=True,
                expected_plan_fingerprint=plan["planFingerprint"],
            )
        self.assertEqual(ctx_drift.exception.code, "PLAN_CHANGED")
        self.assertTrue(self.conn.networkLookupByUUIDString(net_uuid).isActive())

        # 4. Fresh confirmation succeeds and stops network; start & autostart toggle work cleanly
        plan2 = net_mod.inspect_network_stop_plan(TEST_URI, net_uuid)
        self.assertEqual(len(plan2["affectedRunningDomains"]), 2)
        res_stop = net_mod.stop_host_network(
            TEST_URI,
            net_uuid,
            confirm_affected=True,
            expected_plan_fingerprint=plan2["planFingerprint"],
        )
        self.assertFalse(res_stop["active"])
        self.assertTrue(res_stop["changed"])

        res_auto = net_mod.set_host_network_autostart(TEST_URI, net_uuid, enabled=True)
        self.assertTrue(res_auto["autostart"])
        self.assertTrue(res_auto["changed"])

        res_start = net_mod.start_host_network(TEST_URI, net_uuid)
        self.assertTrue(res_start["active"])
        self.assertTrue(res_start["changed"])

    def test_network_ipc_dispatch_through_handle_request(self) -> None:
        resp = handle_request(
            {"id": "net-1", "action": "host_networks_list", "params": {"uri": TEST_URI}},
            default_uri=TEST_URI,
            allow_test_uri=True,
        )
        self.assertTrue(resp["ok"], msg=resp)
        self.assertIsInstance(resp["data"]["networks"], list)

    def test_phase41_network_stop_strict_bool_and_mandatory_fingerprint(self) -> None:
        net_uuid, _net = self._define_net("strict-stop-net", "virbr78", "10.78.0.1", active=True)
        self._define_vm_on_net("strict-vm", "strict-stop-net", active=True)

        # 1. String "false" MUST be rejected as INVALID_PARAM (never coerced to True!)
        resp_str = handle_request(
            {
                "id": "net-str",
                "action": "network_stop",
                "params": {"uri": TEST_URI, "uuid": net_uuid, "confirmAffected": "false"},
            },
            default_uri=TEST_URI,
            allow_test_uri=True,
        )
        self.assertFalse(resp_str["ok"])
        self.assertEqual(resp_str["error"]["code"], "INVALID_PARAM")
        self.assertTrue(self.conn.networkLookupByUUIDString(net_uuid).isActive())

        # 2. confirmAffected=True WITHOUT planFingerprint MUST be rejected with INVALID_FINGERPRINT!
        resp_nofp = handle_request(
            {
                "id": "net-nofp",
                "action": "network_stop",
                "params": {"uri": TEST_URI, "uuid": net_uuid, "confirmAffected": True},
            },
            default_uri=TEST_URI,
            allow_test_uri=True,
        )
        self.assertFalse(resp_nofp["ok"])
        self.assertEqual(resp_nofp["error"]["code"], "INVALID_FINGERPRINT")
        self.assertTrue(self.conn.networkLookupByUUIDString(net_uuid).isActive())

        # 3. storage_pool_create also enforces strict booleans
        resp_pool_bool = handle_request(
            {
                "id": "pool-bool",
                "action": "storage_pool_create",
                "params": {
                    "uri": TEST_URI,
                    "name": "bad-bool-pool",
                    "path": "/tmp",
                    "autostart": "false",
                },
            },
            default_uri=TEST_URI,
            allow_test_uri=True,
        )
        self.assertFalse(resp_pool_bool["ok"])
        self.assertEqual(resp_pool_bool["error"]["code"], "INVALID_PARAM")

    def test_phase41_network_impact_detects_direct_managed_bridge_and_preserves_external_bridge(self) -> None:
        # 1. Libvirt-managed NAT network owning virbr88
        nat_uuid, _nat = self._define_net("managed-nat", "virbr88", "10.88.0.1", active=True)

        # Attach VM directly to bridge virbr88 (NOT via type='network')
        br_vm_uuid = str(uuid_mod.uuid4())
        br_vm_xml = f"""
<domain type='test'>
  <name>direct-bridge-vm</name>
  <uuid>{br_vm_uuid}</uuid>
  <memory unit='MiB'>512</memory><vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <interface type='bridge'>
      <mac address='52:54:00:41:88:01'/>
      <source bridge='virbr88'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>
""".strip()
        br_dom = self.conn.defineXML(br_vm_xml)
        self._created_domains.append("direct-bridge-vm")
        br_dom.create()

        # Also attach a VM with BOTH type='network' and type='bridge' to verify UUID deduplication
        dual_uuid = str(uuid_mod.uuid4())
        dual_xml = f"""
<domain type='test'>
  <name>dual-attach-vm</name>
  <uuid>{dual_uuid}</uuid>
  <memory unit='MiB'>512</memory><vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <interface type='network'>
      <mac address='52:54:00:41:88:02'/>
      <source network='managed-nat'/>
      <model type='virtio'/>
    </interface>
    <interface type='bridge'>
      <mac address='52:54:00:41:88:03'/>
      <source bridge='virbr88'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>
""".strip()
        dual_dom = self.conn.defineXML(dual_xml)
        self._created_domains.append("dual-attach-vm")
        dual_dom.create()

        plan = net_mod.inspect_network_stop_plan(TEST_URI, nat_uuid)
        self.assertTrue(plan["managesBridge"])
        self.assertTrue(plan["requiresConfirmation"])
        names = sorted(d["name"] for d in plan["affectedRunningDomains"])
        self.assertEqual(names, ["direct-bridge-vm", "dual-attach-vm"])

        # Unconfirmed stop MUST be blocked with NETWORK_IN_USE
        with self.assertRaises(BackendError) as ctx:
            net_mod.stop_host_network(TEST_URI, nat_uuid, confirm_affected=False)
        self.assertEqual(ctx.exception.code, "NETWORK_IN_USE")
        self.assertTrue(self.conn.networkLookupByUUIDString(nat_uuid).isActive())

        # 2. Externally bridged libvirt network (<forward mode='bridge'/>) does NOT own br_ext!
        ext_uuid = str(uuid_mod.uuid4())
        ext_xml = f"""
<network>
  <name>ext-bridge-net</name>
  <uuid>{ext_uuid}</uuid>
  <forward mode='bridge'/>
  <bridge name='br_ext'/>
</network>
""".strip()
        ext_net = self.conn.networkDefineXML(ext_xml)
        self._created_nets.append("ext-bridge-net")
        ext_net.create()

        ext_vm_uuid = str(uuid_mod.uuid4())
        ext_vm_xml = f"""
<domain type='test'>
  <name>ext-bridge-vm</name>
  <uuid>{ext_vm_uuid}</uuid>
  <memory unit='MiB'>512</memory><vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <interface type='bridge'>
      <mac address='52:54:00:41:88:04'/>
      <source bridge='br_ext'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>
""".strip()
        ext_dom = self.conn.defineXML(ext_vm_xml)
        self._created_domains.append("ext-bridge-vm")
        ext_dom.create()

        ext_plan = net_mod.inspect_network_stop_plan(TEST_URI, ext_uuid)
        self.assertFalse(ext_plan["managesBridge"])
        self.assertEqual(ext_plan["affectedRunningDomains"], [])

    def test_phase50_network_stop_fails_closed_when_metadata_unreadable(self) -> None:
        nat_uuid, _nat = self._define_net("meta-fail-net", "virbr79", "10.79.0.1", active=True)

        fake_net = mock.Mock()
        fake_net.name.return_value = "meta-fail-net"
        fake_net.isActive.return_value = True
        fake_net.isPersistent.return_value = True
        fake_net.XMLDesc.side_effect = RuntimeError("simulated XMLDesc error")
        fake_net.bridgeName.side_effect = RuntimeError("simulated bridgeName error")

        with mock.patch.object(net_mod, "_lookup_network_by_uuid", return_value=fake_net):
            with self.assertRaises(BackendError) as ctx_insp:
                net_mod.inspect_network_stop_plan(TEST_URI, nat_uuid)
            self.assertEqual(ctx_insp.exception.code, "DEPENDENCY_CHECK_FAILED")

            with self.assertRaises(BackendError) as ctx_stop:
                net_mod.stop_host_network(TEST_URI, nat_uuid, confirm_affected=False)
            self.assertEqual(ctx_stop.exception.code, "DEPENDENCY_CHECK_FAILED")
        # Network MUST remain active!
        self.assertTrue(self.conn.networkLookupByUUIDString(nat_uuid).isActive())


class HostStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        libvirt.registerErrorHandler(lambda _ctx, _err: None, None)
        self.conn = libvirt.open(TEST_URI)
        self._created_pools: list[str] = []
        self._created_domains: list[str] = []

    def tearDown(self) -> None:
        for dname in reversed(self._created_domains):
            try:
                dom = self.conn.lookupByName(dname)
                if dom.isActive():
                    dom.destroy()
                if dom.isPersistent():
                    dom.undefine()
            except libvirt.libvirtError:
                pass
        for pname in reversed(self._created_pools):
            try:
                p = self.conn.storagePoolLookupByName(pname)
                if p.isActive():
                    p.destroy()
                if p.isPersistent():
                    p.undefine()
            except libvirt.libvirtError:
                pass
        try:
            self.conn.close()
        except libvirt.libvirtError:
            pass

    def test_create_directory_pool_refresh_volumes_and_preferred_pool_0600(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pool_dir = root / "vms-pool"
            pool_dir.mkdir(mode=0o755)
            settings_file = root / "cfg" / "settings.json"

            # 1. Create directory pool
            created = stor_mod.create_directory_pool(
                TEST_URI,
                name="phase4-pool",
                path=str(pool_dir),
                autostart=True,
                start=True,
                set_as_preferred=True,
                settings_path=settings_file,
            )
            self._created_pools.append("phase4-pool")
            pool = created["pool"]
            pool_uuid = pool["uuid"]
            self.assertEqual(pool["name"], "phase4-pool")
            self.assertTrue(pool["active"])
            self.assertTrue(pool["autostart"])
            self.assertTrue(pool["isPreferred"])

            # Verify settings.json created with strict 0600 permissions
            self.assertTrue(settings_file.exists())
            self.assertEqual(stat.S_IMODE(settings_file.stat().st_mode), 0o600)

            # 2. Duplicate pool name and duplicate path are rejected
            with self.assertRaises(BackendError) as ctx_dup:
                stor_mod.create_directory_pool(TEST_URI, name="phase4-pool", path=str(pool_dir))
            self.assertEqual(ctx_dup.exception.code, "POOL_EXISTS")

            with self.assertRaises(BackendError) as ctx_path:
                stor_mod.create_directory_pool(TEST_URI, name="phase4-pool-2", path=str(pool_dir))
            self.assertEqual(ctx_path.exception.code, "POOL_PATH_EXISTS")

            # 3. list_storage_pools honors persisted preferred pool and sorts it first
            listed = stor_mod.list_storage_pools(TEST_URI, settings_path=settings_file)
            self.assertIsNotNone(listed["preferredPool"])
            self.assertEqual(listed["preferredPool"]["uuid"], pool_uuid)
            self.assertEqual(listed["pools"][0]["uuid"], pool_uuid)

            # 4. Refresh & list volumes
            ref = stor_mod.refresh_storage_pool(TEST_URI, pool_uuid)
            self.assertEqual(ref["pool"]["uuid"], pool_uuid)
            vols = stor_mod.list_pool_volumes(TEST_URI, pool_uuid)
            self.assertTrue(vols["active"])
            self.assertIsInstance(vols["volumes"], list)

            # 5. Stop pool blocked if running VM references a file inside pool_dir
            dom_uuid = str(uuid_mod.uuid4())
            dom_xml = f"""
<domain type='test'>
  <name>pool-user-vm</name>
  <uuid>{dom_uuid}</uuid>
  <memory unit='MiB'>512</memory><vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='{pool_dir / "vm.qcow2"}'/>
      <target dev='vda' bus='virtio'/>
    </disk>
  </devices>
</domain>
""".strip()
            dom = self.conn.defineXML(dom_xml)
            self._created_domains.append("pool-user-vm")
            dom.create()

            with self.assertRaises(BackendError) as ctx_in_use:
                stor_mod.stop_storage_pool(TEST_URI, pool_uuid)
            self.assertEqual(ctx_in_use.exception.code, "POOL_IN_USE")

            dom.destroy()
            stopped = stor_mod.stop_storage_pool(TEST_URI, pool_uuid)
            self.assertFalse(stopped["pool"]["active"])
            started = stor_mod.start_storage_pool(TEST_URI, pool_uuid)
            self.assertTrue(started["pool"]["active"])

    def test_managed_pool_only_requires_qemu_traversal(self) -> None:
        qemu = {"user": "libvirt-qemu", "uid": 65530, "gids": [65530], "confirmed": True}
        with tempfile.TemporaryDirectory() as td, mock.patch.object(stor_mod, "detect_qemu_identity", return_value=qemu):
            root = Path(td)
            root.chmod(0o711)
            target = root / "VM Images"
            target.mkdir()
            target.chmod(0o711)
            created = stor_mod.create_directory_pool(TEST_URI, name="traverse-pool", path=str(target))
            self._created_pools.append("traverse-pool")
            listed = stor_mod.list_storage_pools(TEST_URI, settings_path=root / "settings.json")
            pool = next(p for p in listed["pools"] if p["uuid"] == created["pool"]["uuid"])
            for diag in (created["diagnostics"], pool["diagnostics"]):
                self.assertEqual(diag["severity"], "ok", diag)
                self.assertTrue(diag["accessibleByQemu"])
                self.assertEqual(diag["issues"], [])
                self.assertEqual(diag["recommendations"], [])

            def inspect_pool() -> dict[str, Any]:
                response = handle_request(
                    {"action": "storage_diagnose_pool_path", "params": {"path": str(target)}},
                    default_uri=TEST_URI, allow_test_uri=True,
                )
                self.assertTrue(response["ok"], response)
                return response["data"]

            self.assertEqual(inspect_pool()["severity"], "ok")
            for write in (False, True):
                direct = stor_mod.diagnose_storage_path(str(target), qemu_identity=qemu, require_write=write)
                self.assertFalse(direct["accessibleByQemu"])

            for blocked in (target, root):
                blocked.chmod(0o700)
                diag = inspect_pool()
                self.assertEqual(diag["severity"], "warning")
                self.assertEqual(diag["traversalBlockedAt"], [str(blocked.resolve())])
                hints = [hint for hint in diag["recommendations"] if "setfacl" in hint]
                self.assertEqual(len(hints), 1)
                self.assertIn("u:libvirt-qemu:x ", hints[0])
                self.assertEqual(hints[0].count("setfacl"), 1)
                self.assertEqual(stat.S_IMODE(blocked.stat().st_mode), 0o700)
                blocked.chmod(0o711)

    def test_managed_pool_acl_mask_and_inferred_identity(self) -> None:
        qemu = {"user": "libvirt-qemu", "uid": 65530, "gids": [65530], "confirmed": False}
        with tempfile.TemporaryDirectory() as td:
            target = Path(td)
            target.chmod(0o775)
            acl = {"owner": 7, "owningGroup": 5, "other": 5, "mask": 7, "namedUsers": {65531: 7}, "namedGroups": {}}
            with (
                mock.patch.object(stor_mod, "_has_posix_acl_xattr", side_effect=lambda p: p == str(target.resolve())),
                mock.patch.object(stor_mod, "_parse_numeric_posix_acl", return_value=acl) as read_acl,
            ):
                diag = stor_mod.diagnose_pool_path(td, qemu_identity=qemu)
                self.assertEqual(diag["severity"], "ok", diag)
                self.assertEqual(diag["accessCertainty"], "inferred")
                self.assertEqual(diag["recommendations"], [])
                acl["namedUsers"][65530] = 7
                self.assertEqual(stor_mod.diagnose_pool_path(td, qemu_identity=qemu)["severity"], "ok")
                acl["mask"] = 6
                denied = stor_mod.diagnose_pool_path(td, qemu_identity=qemu)
                self.assertFalse(denied["accessibleByQemu"])
                self.assertEqual(denied["severity"], "warning")
                self.assertFalse(any("setfacl" in hint for hint in denied["recommendations"]))
                qemu["confirmed"] = True
                read_acl.return_value = None
                uncertain = stor_mod.diagnose_pool_path(td, qemu_identity=qemu)
                self.assertEqual(uncertain["accessCertainty"], "uncertain")
                self.assertFalse(uncertain["accessibleByQemu"])
                self.assertFalse(any("setfacl" in hint for hint in uncertain["recommendations"]))

    def test_qemu_identity_detection_and_readonly_permission_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            conf = root / "qemu.conf"
            conf.write_text('# comment\nuser = "nobody"\ngroup = "nogroup"\n', encoding="utf-8")
            qid = stor_mod.detect_qemu_identity(qemu_conf_path=str(conf))
            self.assertEqual(qid["user"], "nobody")
            self.assertEqual(qid["source"], "qemu.conf")

            # Construct a 0700 parent directory blocking traversal for a synthetic non-root QEMU UID
            fake_qemu = {
                "user": "libvirt-qemu",
                "uid": 65530,
                "group": "kvm",
                "gid": 65530,
                "gids": [65530],
                "source": "qemu.conf",
                "setfaclAvailable": True,
            }
            private_parent = root / "private_home"
            private_parent.mkdir(mode=0o700)
            os.chmod(private_parent, 0o700)
            target_dir = private_parent / "vms"
            target_dir.mkdir(mode=0o755)
            os.chmod(target_dir, 0o755)

            diag = stor_mod.diagnose_storage_path(str(target_dir), qemu_identity=fake_qemu, require_write=True)
            self.assertFalse(diag["accessibleByQemu"])
            self.assertEqual(diag["severity"], "warning")
            self.assertIn(str(private_parent.resolve()), diag["traversalBlockedAt"])
            self.assertTrue(any("blocks traversal" in i.lower() for i in diag["issues"]))
            self.assertTrue(any("setfacl" in r for r in diag["recommendations"]))
            # CRITICAL: diagnose_storage_path MUST NEVER chmod the parent directory!
            self.assertEqual(stat.S_IMODE(private_parent.stat().st_mode), 0o700)

            # World-accessible directory reports OK
            open_parent = root / "open_dir"
            open_parent.mkdir(mode=0o755)
            os.chmod(open_parent, 0o755)
            open_target = open_parent / "images"
            open_target.mkdir(mode=0o777)
            os.chmod(open_target, 0o777)
            # Note: root tmpdir itself might be 0700 on some hosts, so check target directly via mock stat if needed
            if (stat.S_IMODE(root.stat().st_mode) & 1) == 1:
                diag_ok = stor_mod.diagnose_storage_path(str(open_target), qemu_identity=fake_qemu, require_write=True)
                self.assertTrue(diag_ok["accessibleByQemu"], msg=diag_ok)
                self.assertEqual(diag_ok["severity"], "ok")

    def test_storage_ipc_dispatch_and_mock_host_resources(self) -> None:
        resp = handle_request(
            {"id": "st-1", "action": "storage_pools_list", "params": {"uri": TEST_URI}},
            default_uri=TEST_URI,
            allow_test_uri=True,
        )
        self.assertTrue(resp["ok"], msg=resp)
        self.assertIn("qemuIdentity", resp["data"])
        self.assertIsInstance(resp["data"]["pools"], list)

        mock_resp = handle_request(
            {"id": "mk-1", "action": "mock_host_resources", "params": {}},
            default_uri=TEST_URI,
            allow_test_uri=True,
        )
        self.assertTrue(mock_resp["ok"], msg=mock_resp)
        self.assertGreaterEqual(len(mock_resp["data"]["networks"]["networks"]), 2)
        self.assertGreaterEqual(len(mock_resp["data"]["storage"]["pools"]), 2)

    def test_qt6_production_phase4_cards_render_and_bindings(self) -> None:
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
  readonly property var font: ({ family: "sans-serif", caption: 11, bodySmall: 12, body: 13, subtitle: 14, title: 15 })
  readonly property var spacing: ({ xxs: 2, xs: 4, sm: 6, md: 8, lg: 12, xl: 14, xxl: 16, rowPaddingX: 12, controlPaddingX: 10, controlHeight: 28 })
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
            (ui_dir / "PanelToolTip.qml").write_text("import QtQuick\nItem { property string text: '' }\n", encoding="utf-8")

            comp_dir = (REPO_ROOT / "components").as_uri()
            mock_nets = build_mock_host_networks()
            mock_stor = build_mock_storage_pools()
            driver_path = stub_root / "test_phase4_cards.qml"
            driver_path.write_text(
                f"""
import QtQuick
import QtQuick.Layouts
import "{comp_dir}" as Prod

Item {{
  width: 380
  height: 900

  QtObject {{
    id: mockStrings
    function t(k) {{ return k }}
  }}

  ColumnLayout {{
    width: 360

    Prod.NetworkCard {{
      id: netCard
      network: {json.dumps(mock_nets["primaryNetwork"])}
      strings: mockStrings
      mutationsAllowed: true
      actionBusy: false
    }}

    Prod.StorageCard {{
      id: storCard
      pools: {json.dumps(mock_stor["pools"])}
      preferredPool: {json.dumps(mock_stor["preferredPool"])}
      qemuIdentity: {json.dumps(mock_stor["qemuIdentity"])}
      strings: mockStrings
      mutationsAllowed: true
      actionBusy: false
      expanded: true
      createOpen: true
    }}

    Prod.PoolsNetworksCard {{
      id: pnCard
      pools: {json.dumps(mock_stor["pools"])}
      networks: {json.dumps(mock_nets["networks"])}
      bridges: {json.dumps(mock_nets["bridges"])}
      strings: mockStrings
      mutationsAllowed: true
      actionBusy: false
      expanded: true
    }}
  }}

  Component.onCompleted: {{
    var ok = true
    if (!netCard.hasNetwork || !netCard.isActive || netCard.runningVms !== 2) ok = false
    if (storCard.preferredPath !== "/var/lib/libvirt/images") ok = false
    if (storCard.canSubmitCreate !== false) ok = false
    storCard.draftPoolName = "fast-nvme"
    storCard.draftPoolPath = "/tmp/VM Images "
    if (storCard.canSubmitCreate !== true) ok = false
    var emittedDiag = ""
    var emittedCreatePath = ""
    storCard.diagnosePathRequested.connect(function(p) {{ emittedDiag = p }})
    storCard.createPoolRequested.connect(function(n, p, a, c, s) {{ emittedCreatePath = p }})
    storCard.diagnosePathRequested(storCard.draftPoolPath)
    storCard.createPoolRequested(storCard.draftPoolName.trim(), storCard.draftPoolPath, true, false, false)
    if (emittedDiag !== "/tmp/VM Images " || emittedCreatePath !== "/tmp/VM Images ") ok = false
    storCard.draftPoolName = "../bad"
    if (storCard.canSubmitCreate !== false) ok = false
    if (pnCard.poolCount !== 2 || pnCard.netCount !== 2) ok = false
    console.log("PHASE4_QML_OK=" + ok)
    Qt.quit()
  }}
}}
""".strip(),
                encoding="utf-8",
            )

            env = os.environ.copy()
            env["QT_QPA_PLATFORM"] = "offscreen"
            env["QT_FORCE_STDERR_LOGGING"] = "1"
            env["QML_IMPORT_PATH"] = str(stub_root)
            env["QT_LOGGING_RULES"] = "qml.debug=true;qt.qml.binding.removal.info=true"
            proc = subprocess.run(
                [qml6, str(driver_path)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            self.assertEqual(proc.returncode, 0, msg=combined)
            self.assertIn("PHASE4_QML_OK=true", combined, msg=combined)
            self.assertNotIn("TypeError", combined, msg=combined)
            self.assertNotIn("ReferenceError", combined, msg=combined)

    def test_phase41_pool_stop_protects_backing_chain_netfs_trailing_space_nvram_and_unsupported_type(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Directory pool with trailing space in path!
            space_dir = root / "pool trailing "
            space_dir.mkdir(mode=0o755)
            created_sp = stor_mod.create_directory_pool(
                TEST_URI,
                name="space-pool",
                path=str(space_dir),
                autostart=False,
                start=True,
            )
            self._created_pools.append("space-pool")
            sp_uuid = created_sp["pool"]["uuid"]

            # Guest overlay OUTSIDE pool backed by qcow2 base INSIDE trailing-space pool!
            base_in_pool = space_dir / "base.qcow2"
            subprocess.run(["qemu-img", "create", "-f", "qcow2", str(base_in_pool), "1M"], check=True, capture_output=True)
            outside_ov = root / "outside-overlay.qcow2"
            subprocess.run(
                ["qemu-img", "create", "-f", "qcow2", "-b", str(base_in_pool), "-F", "qcow2", str(outside_ov), "1M"],
                check=True,
                capture_output=True,
            )
            ov_dom = self.conn.defineXML(
                f"""<domain type='test'><name>ov-user-vm</name><uuid>{uuid_mod.uuid4()}</uuid>
                <memory unit='MiB'>512</memory><vcpu>1</vcpu><os><type arch='x86_64'>hvm</type></os>
                <devices><disk type='file' device='disk'><driver name='qemu' type='qcow2'/>
                <source file='{outside_ov}'/><target dev='vda' bus='virtio'/></disk></devices></domain>"""
            )
            self._created_domains.append("ov-user-vm")
            ov_dom.create()

            with self.assertRaises(BackendError) as ctx_ov:
                stor_mod.stop_storage_pool(TEST_URI, sp_uuid)
            self.assertEqual(ctx_ov.exception.code, "POOL_IN_USE")
            ov_dom.destroy()

            # 2. Running guest UEFI NVRAM inside trailing-space pool -> blocked!
            nvram_in_pool = space_dir / "guest_VARS.fd"
            nvram_in_pool.write_bytes(b"\x00" * 4096)
            outside_disk = root / "standalone.qcow2"
            subprocess.run(["qemu-img", "create", "-f", "qcow2", str(outside_disk), "1M"], check=True, capture_output=True)
            nv_dom = self.conn.defineXML(
                f"""<domain type='test'><name>nvram-user-vm</name><uuid>{uuid_mod.uuid4()}</uuid>
                <memory unit='MiB'>512</memory><vcpu>1</vcpu>
                <os><type arch='x86_64'>hvm</type><loader readonly='yes' type='pflash'>/usr/share/edk2/x64/OVMF_CODE.4m.fd</loader><nvram>{nvram_in_pool}</nvram></os>
                <devices><disk type='file' device='disk'><driver name='qemu' type='qcow2'/>
                <source file='{outside_disk}'/><target dev='vda' bus='virtio'/></disk></devices></domain>"""
            )
            self._created_domains.append("nvram-user-vm")
            nv_dom.create()
            with self.assertRaises(BackendError) as ctx_nv:
                stor_mod.stop_storage_pool(TEST_URI, sp_uuid)
            self.assertEqual(ctx_nv.exception.code, "POOL_IN_USE")
            nv_dom.destroy()

            # 3. netfs pool with running guest disk inside its target -> blocked!
            netfs_dir = root / "netfs-mount"
            netfs_dir.mkdir(mode=0o755)
            netfs_disk = netfs_dir / "vm.qcow2"
            subprocess.run(["qemu-img", "create", "-f", "qcow2", str(netfs_disk), "1M"], check=True, capture_output=True)
            netfs_dom = self.conn.defineXML(
                f"""<domain type='test'><name>netfs-user-vm</name><uuid>{uuid_mod.uuid4()}</uuid>
                <memory unit='MiB'>512</memory><vcpu>1</vcpu><os><type arch='x86_64'>hvm</type></os>
                <devices><disk type='file' device='disk'><driver name='qemu' type='qcow2'/>
                <source file='{netfs_disk}'/><target dev='vda' bus='virtio'/></disk></devices></domain>"""
            )
            self._created_domains.append("netfs-user-vm")
            netfs_dom.create()

            fake_netfs_pool = mock.Mock()
            fake_netfs_pool.name.return_value = "nfs-pool"
            fake_netfs_pool.isActive.return_value = True
            fake_netfs_pool.isPersistent.return_value = True
            fake_netfs_pool.XMLDesc.return_value = f"<pool type='netfs'><name>nfs-pool</name><target><path>{netfs_dir}</path></target></pool>"
            fake_netfs_pool.listAllVolumes.return_value = []
            with mock.patch.object(stor_mod, "_lookup_pool_by_uuid", return_value=fake_netfs_pool):
                with self.assertRaises(BackendError) as ctx_nfs:
                    stor_mod.stop_storage_pool(TEST_URI, str(uuid_mod.uuid4()))
            self.assertEqual(ctx_nfs.exception.code, "POOL_IN_USE")
            netfs_dom.destroy()

            # 4. Unsupported pool type (e.g. logical) -> rejected with UNSUPPORTED_POOL_TYPE!
            fake_lvm = mock.Mock()
            fake_lvm.name.return_value = "vg-pool"
            fake_lvm.isActive.return_value = True
            fake_lvm.isPersistent.return_value = True
            fake_lvm.XMLDesc.return_value = "<pool type='logical'><name>vg-pool</name><target><path>/dev/vg0</path></target></pool>"
            with mock.patch.object(stor_mod, "_lookup_pool_by_uuid", return_value=fake_lvm):
                with self.assertRaises(BackendError) as ctx_lvm:
                    stor_mod.stop_storage_pool(TEST_URI, str(uuid_mod.uuid4()))
            self.assertEqual(ctx_lvm.exception.code, "UNSUPPORTED_POOL_TYPE")

    def test_phase41_posix_acl_precedence_effective_mask_uncertainty_and_shlex_quoting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.chmod(root, 0o755)
            spaced = root / "VM Images"
            spaced.mkdir(mode=0o750)
            os.chmod(spaced, 0o750)

            owning_gid = spaced.stat().st_gid
            # Synthetic QEMU user in the owning group, NOT the file owner
            qemu_in_group = {
                "user": "libvirt-qemu",
                "uid": 65530,
                "group": "kvm",
                "gid": owning_gid,
                "gids": [owning_gid],
                "source": "qemu.conf",
                "confirmed": True,
                "setfaclAvailable": True,
            }

            # 1. Extended ACL: user::rwx, group::---, mask::rwx, other::---
            #    POSIX st_mode group bits show rwx (from mask!), but owning group has --- -> MUST be False!
            setfacl = shutil.which("setfacl")
            getfacl = shutil.which("getfacl")
            if setfacl and getfacl:
                acl_set = subprocess.run(
                    [setfacl, "-m", "u::rwx,g::---,u:65531:rwx,m::rwx,o::---", str(spaced)],
                    capture_output=True,
                    text=True,
                )
                if acl_set.returncode == 0:
                    diag_mask = stor_mod.diagnose_storage_path(str(spaced), qemu_identity=qemu_in_group, require_write=True)
                    self.assertFalse(diag_mask["accessibleByQemu"], msg=diag_mask)
                    self.assertEqual(diag_mask["accessCertainty"], "confirmed")
                    # Copyable setfacl recommendation MUST shell-quote "VM Images"!
                    acl_recs = [r for r in diag_mask["recommendations"] if "setfacl" in r]
                    self.assertTrue(acl_recs, msg=diag_mask["recommendations"])
                    self.assertTrue(any("'/" in r and "VM Images'" in r for r in acl_recs), msg=acl_recs)

                    # 2. Restrictive named user ACL user:65530:--- overrides group::rwx (POSIX precedence!)
                    subprocess.run(
                        [setfacl, "-m", "u::rwx,g::rwx,u:65530:---,m::rwx,o::rwx", str(spaced)],
                        check=True,
                        capture_output=True,
                    )
                    diag_named_deny = stor_mod.diagnose_storage_path(str(spaced), qemu_identity=qemu_in_group, require_write=True)
                    self.assertFalse(diag_named_deny["accessibleByQemu"], msg=diag_named_deny)

                    # 3. Missing getfacl while extended ACL exists -> uncertain (never false-positive!)
                    with mock.patch.object(stor_mod.shutil, "which", return_value=None):
                        diag_unc = stor_mod.diagnose_storage_path(str(spaced), qemu_identity=qemu_in_group, require_write=True)
                    self.assertFalse(diag_unc["accessibleByQemu"])
                    self.assertEqual(diag_unc["accessCertainty"], "uncertain")

            # 4. Inferred QEMU identity reports identityConfirmed=False and accessCertainty="inferred"
            open_dir = root / "open-inferred"
            open_dir.mkdir(mode=0o777)
            os.chmod(open_dir, 0o777)
            inferred_qemu = {**qemu_in_group, "source": "system-default", "confirmed": False}
            if (stat.S_IMODE(root.stat().st_mode) & 1) == 1:
                diag_inf = stor_mod.diagnose_storage_path(str(open_dir), qemu_identity=inferred_qemu, require_write=True)
                self.assertFalse(diag_inf["identityConfirmed"])
                self.assertEqual(diag_inf["accessCertainty"], "inferred")

    def test_phase41_pool_create_warnings_do_not_set_failed_pool_preferred(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pool_dir = root / "fail-start-pool"
            pool_dir.mkdir(mode=0o755)
            settings_file = root / "cfg" / "settings.json"

            real_open = stor_mod.open_connection

            def _open_fail_pool_start(uri: str, *, require_write: bool = False):
                c, st, err = real_open(uri, require_write=require_write)
                if c is None:
                    return c, st, err

                class _PW:
                    def __init__(self, inner: Any) -> None:
                        self._inner = inner

                    def __getattr__(self, item: str) -> Any:
                        return getattr(self._inner, item)

                    def create(self, flags: int = 0) -> None:
                        raise RuntimeError("simulated permission denied on pool start")

                class _CW:
                    def __getattr__(self, item: str) -> Any:
                        return getattr(c, item)

                    def storagePoolDefineXML(self, xml: str, flags: int = 0) -> Any:
                        return _PW(c.storagePoolDefineXML(xml, flags))

                return _CW(), st, err

            with mock.patch.object(stor_mod, "open_connection", side_effect=_open_fail_pool_start):
                res = stor_mod.create_directory_pool(
                    TEST_URI,
                    name="warn-pool",
                    path=str(pool_dir),
                    autostart=True,
                    start=True,
                    set_as_preferred=True,
                    settings_path=settings_file,
                )
            self._created_pools.append("warn-pool")
            self.assertFalse(res["pool"]["active"])
            self.assertFalse(res["preferredApplied"])
            self.assertFalse(res["pool"]["isPreferred"])
            self.assertGreaterEqual(len(res["warnings"]), 2, msg=res["warnings"])
            self.assertFalse(settings_file.exists(), msg="Failed-to-start pool must not be persisted as preferred")

    def test_qt6_production_panel_bounded_scroll_768p_and_1080p_5_20_50_vms(self) -> None:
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
                "module qs.Commons\nsingleton Style 1.0 Style.qml\nsingleton Color 1.0 Color.qml\nTranslations 1.0 Translations.qml\n",
                encoding="utf-8",
            )
            (commons_dir / "Style.qml").write_text(
                """
pragma Singleton
import QtQuick
QtObject {
  readonly property var font: ({ family: "sans-serif", caption: 11, bodySmall: 12, body: 13, subtitle: 14, title: 15, iconLarge: 18, heading: 17, display: 26 })
  readonly property var spacing: ({ xxs: 2, xs: 4, sm: 6, md: 8, lg: 12, xl: 14, xxl: 16, rowPaddingX: 12, controlPaddingX: 10, controlHeight: 28 })
  readonly property int cornerRadius: 4
  readonly property int normalBorderWidth: 1
  readonly property int selectedBorderWidth: 1
  readonly property color normalFill: "#222222"
  readonly property color hoverFill: "#333333"
  readonly property color selectedFill: "#444444"
  readonly property color normalBorderColor: "#555555"
  readonly property color hoverBorderColor: "#777777"
  readonly property color selectedBorderColor: "#55aaff"
  readonly property color focusBorderColor: "#55aaff"
  function space(v) { return v }
}
""".strip(),
                encoding="utf-8",
            )
            (commons_dir / "Color.qml").write_text(
                """
pragma Singleton
import QtQuick
QtObject {
  readonly property color foreground: "#ffffff"
  readonly property color accent: "#55aaff"
  readonly property color warning: "#ffaa00"
  readonly property color urgent: "#ff5555"
}
""".strip(),
                encoding="utf-8",
            )
            (commons_dir / "Translations.qml").write_text(
                "import QtQuick\nQtObject { property url directory; function t(k) { return k } function tn(k, n) { return k } }\n",
                encoding="utf-8",
            )
            (ui_dir / "qmldir").write_text(
                "module qs.Ui\nPanel 1.0 Panel.qml\nKeyboardPanel 1.0 KeyboardPanel.qml\nPanelKeyCatcher 1.0 PanelKeyCatcher.qml\nFilterInput 1.0 FilterInput.qml\nPanelToolTip 1.0 PanelToolTip.qml\n",
                encoding="utf-8",
            )
            (ui_dir / "Panel.qml").write_text(
                """
import QtQuick
Item {
  property string moduleName: ""
  property string ipcTarget: ""
  property bool manageIpc: false
  property var bar: null
  property var settings: null
  property bool opened: true
  property bool popoutSwitchClosing: false
  readonly property var controller: QtObject { function show() {} function hide() {} }
}
""".strip(),
                encoding="utf-8",
            )
            (ui_dir / "KeyboardPanel.qml").write_text(
                """
import QtQuick
Item {
  id: kp
  property var anchorItem: null
  property var owner: null
  property var bar: null
  property bool open: true
  property bool yielding: false
  property bool centerOnBar: false
  property var focusTarget: null
  property int padding: 0
  property real contentWidth: 400
  property real contentHeight: 730
  property real maxPanelHeight: 730
  property Component content: null
  readonly property var loadedContent: loader.item
  readonly property real loadedContentHeight: loader.item ? loader.item.implicitHeight : 0
  function fittedContentWidth(w) { return w }
  function fittedContentHeight(h) { return Math.min(h + 2 * padding, maxPanelHeight) }
  width: contentWidth
  height: contentHeight
  Loader {
    id: loader
    anchors.fill: parent
    anchors.margins: kp.padding
    sourceComponent: kp.content
  }
}
""".strip(),
                encoding="utf-8",
            )
            (ui_dir / "PanelKeyCatcher.qml").write_text(
                "import QtQuick\nItem { property bool blocked: false; signal closeRequested(); signal tabRequested(int direction) }\n",
                encoding="utf-8",
            )
            (ui_dir / "FilterInput.qml").write_text("import QtQuick\nTextInput {}\n", encoding="utf-8")
            (ui_dir / "PanelToolTip.qml").write_text("import QtQuick\nItem { property string text: '' }\n", encoding="utf-8")
            (qs_mod_dir / "qmldir").write_text("module Quickshell\nsingleton Quickshell 1.0 Quickshell.qml\n", encoding="utf-8")
            (qs_mod_dir / "Quickshell.qml").write_text(
                "pragma Singleton\nimport QtQuick\nQtObject { function execDetached(cmd) {} }\n",
                encoding="utf-8",
            )

            repo_uri = REPO_ROOT.as_uri()
            mock_nets = build_mock_host_networks()
            mock_stor = build_mock_storage_pools()
            many_affected = [{"uuid": f"00000000-0000-4000-8000-{i:012x}", "name": f"vm-{i:02d}", "state": "running"} for i in range(25)]
            datasets = {
                5: generate_mock_domains(5),
                20: generate_mock_domains(20),
                50: generate_mock_domains(50),
            }

            # Verify no duplicate network stop confirmation text exists inside Environment card source
            panel_src = (REPO_ROOT / "KvmPanel.qml").read_text(encoding="utf-8")
            self.assertEqual(panel_src.count('confirm.netStopAffectedHeader'), 1)

            driver_path = stub_root / "test_panel_geometry.qml"
            driver_path.write_text(
                f"""
import QtQuick
import "{repo_uri}" as Repo

Item {{
  width: 440
  height: 1100

  QtObject {{
    id: hostStub
    property string connectionState: "rw"
    property string connectionUri: "qemu:///system"
    property string connectionError: ""
    property string libvirtVersion: "12.1.0"
    property bool inLibvirtGroup: true
    property var toolsMap: ({{ "virt-manager": true, "zenity": true }})
    property var primaryNetwork: {json.dumps(mock_nets["primaryNetwork"])}
    property var hostPrimaryNetwork: {json.dumps(mock_nets["primaryNetwork"])}
    property var hostNetworks: {json.dumps(mock_nets["networks"])}
    property var hostBridges: {json.dumps(mock_nets["bridges"])}
    property var storagePools: {json.dumps(mock_stor["pools"])}
    property var preferredPool: {json.dumps(mock_stor["preferredPool"])}
    property var qemuIdentity: {json.dumps(mock_stor["qemuIdentity"])}
    property var poolVolumesByUuid: ({{}})
    property string poolVolumesLoadingUuid: ""
    property var pathDiagnostics: null
    property var pickedStorageDir: null
    property bool networkStopPlanLoading: false
    property var networkStopPlan: ({{
      uuid: "{mock_nets['primaryNetwork']['uuid']}",
      name: "default",
      active: true,
      persistent: true,
      transientWarning: false,
      affectedRunningDomains: {json.dumps(many_affected)},
      planFingerprint: "{'a' * 64}"
    }})
    property string networkStopPlanError: ""
    property int runningCount: 2
    property int totalCount: 5
    property var domains: {json.dumps(datasets[5])}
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
    property var cloneJob: null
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
    property string committedAction: ""
    function runDomainAction(u, n, a) {{ committedAction = u + "/" + a }}
    function clearUndefinePlan() {{ undefinePlan = null }}
    function clearRelinkPlan() {{}}
    function clearClonePlan() {{}}
    function clearNetworkStopPlan() {{}}
    function fetchNetworkStopPlan(u) {{}}
  }}

  Repo.KvmPanel {{
    id: prodPanel
    hostWidget: hostStub
  }}

  property var allDatasets: ({json.dumps(datasets)})
  property var cases: [
    {{ h: 730, count: 5 }},
    {{ h: 730, count: 20 }},
    {{ h: 730, count: 50 }},
    {{ h: 1000, count: 5 }},
    {{ h: 1000, count: 20 }},
    {{ h: 1000, count: 50 }}
  ]
  property int idx: 0
  property bool allPassed: true

  Timer {{
    id: stepTimer
    interval: 40
    repeat: true
    running: true
    onTriggered: {{
      var kp = prodPanel.children[0]
      if (!kp || !kp.loadedContent) return
      var kc = kp.loadedContent
      if (idx === 0) {{
        prodPanel.requestDestructiveConfirm("B", "beta", "undefine", true)
        var oldId = prodPanel.pendingConfirm.planRequestId
        prodPanel.requestDestructiveConfirm("B", "beta", "undefine", true)
        var newId = prodPanel.pendingConfirm.planRequestId
        for (var stale of [
          {{uuid: "B", requestId: oldId, canProceed: true, deleteStorage: false}},
          {{uuid: "A", requestId: newId, canProceed: true, deleteStorage: false}},
          {{uuid: "B", requestId: newId, canProceed: true, deleteStorage: true}}
        ]) {{
          hostStub.undefinePlan = stale
          if (prodPanel.undefinePlan !== null || prodPanel.confirmCanCommit) allPassed = false
        }}
        hostStub.undefinePlan = {{uuid: "B", requestId: newId, canProceed: true, deleteStorage: false}}
        hostStub.mutationsAllowed = false
        prodPanel.commitDestructiveConfirm()
        if (hostStub.committedAction !== "") allPassed = false
        hostStub.mutationsAllowed = true
        prodPanel.commitDestructiveConfirm()
        if (hostStub.committedAction !== "B/undefine" || prodPanel.undefinePlan !== null) allPassed = false

        kc.storageCard.expanded = true
        kc.storageCard.createOpen = true
        kc.poolsNetsCard.expanded = true
        prodPanel.pendingConfirm = {{
          uuid: "{mock_nets['primaryNetwork']['uuid']}",
          name: "default",
          action: "host_net_stop",
          persistent: true,
          snapName: ""
        }}
      }}
      if (idx >= cases.length) {{
        stepTimer.stop()
        console.log("PANEL_GEOM_ALL_OK=" + allPassed)
        Qt.quit()
        return
      }}
      var c = cases[idx]
      kp.maxPanelHeight = c.h
      hostStub.domains = allDatasets[String(c.count)]
      hostStub.totalCount = c.count
      var scroll = kc.panelScroll
      if (scroll.height + 2 * kp.padding > c.h + 1) {{
        console.log("FAIL_HEIGHT cap=" + c.h + " actual=" + scroll.height)
        allPassed = false
      }}
      if (scroll.contentHeight > scroll.height + 1) {{
        if (!scroll.interactive) {{
          console.log("FAIL_NOT_INTERACTIVE cap=" + c.h + " count=" + c.count)
          allPassed = false
        }}
        scroll.contentY = scroll.contentHeight - scroll.height
        var bottomVisible = scroll.contentY + scroll.height
        if (bottomVisible + 1 < scroll.contentHeight) {{
          console.log("FAIL_UNREACHABLE bottom=" + bottomVisible + " contentH=" + scroll.contentHeight)
          allPassed = false
        }}
      }}
      console.log("CASE_OK cap=" + c.h + " vms=" + c.count + " h=" + Math.round(scroll.height) + " contentH=" + Math.round(scroll.contentHeight))
      idx += 1
    }}
  }}
}}
""".strip(),
                encoding="utf-8",
            )

            env = os.environ.copy()
            env["QT_QPA_PLATFORM"] = "offscreen"
            env["QT_FORCE_STDERR_LOGGING"] = "1"
            env["QML_IMPORT_PATH"] = str(stub_root)
            env["QT_LOGGING_RULES"] = "qml.debug=true;qt.qml.binding.removal.info=true"
            proc = subprocess.run(
                [qml6, str(driver_path)],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            self.assertEqual(proc.returncode, 0, msg=combined)
            self.assertIn("PANEL_GEOM_ALL_OK=true", combined, msg=combined)
            self.assertNotIn("TypeError", combined, msg=combined)
            self.assertNotIn("ReferenceError", combined, msg=combined)

    def test_phase50_pool_stop_dir_disk_filesystem_vol_failure_fallback_and_qemu_conf(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pool_dir = root / "share-pool"
            pool_dir.mkdir(mode=0o755)
            sub_dir = pool_dir / "guest-dir"
            sub_dir.mkdir(mode=0o755)

            # 1. Directory-backed disk (<disk type='dir'><source dir='...'/>) inside netfs pool -> POOL_IN_USE!
            dir_dom = self.conn.defineXML(
                f"""<domain type='test'><name>dir-disk-vm</name><uuid>{uuid_mod.uuid4()}</uuid>
                <memory unit='MiB'>512</memory><vcpu>1</vcpu><os><type arch='x86_64'>hvm</type></os>
                <devices><disk type='dir' device='disk'><source dir='{sub_dir}'/><target dev='vda' bus='virtio'/></disk></devices></domain>"""
            )
            self._created_domains.append("dir-disk-vm")
            dir_dom.create()

            fake_netfs = mock.Mock()
            fake_netfs.name.return_value = "nfs-share"
            fake_netfs.isActive.return_value = True
            fake_netfs.isPersistent.return_value = True
            fake_netfs.XMLDesc.return_value = f"<pool type='netfs'><name>nfs-share</name><target><path>{pool_dir}</path></target></pool>"
            fake_netfs.listAllVolumes.return_value = []
            with mock.patch.object(stor_mod, "_lookup_pool_by_uuid", return_value=fake_netfs):
                with self.assertRaises(BackendError) as ctx_dir:
                    stor_mod.stop_storage_pool(TEST_URI, str(uuid_mod.uuid4()))
            self.assertEqual(ctx_dir.exception.code, "POOL_IN_USE")
            dir_dom.destroy()

            # 2. Filesystem passthrough (<filesystem type='mount'><source dir='...'/>) inside pool -> POOL_IN_USE!
            fs_dom = self.conn.defineXML(
                f"""<domain type='test'><name>fs-mount-vm</name><uuid>{uuid_mod.uuid4()}</uuid>
                <memory unit='MiB'>512</memory><vcpu>1</vcpu><os><type arch='x86_64'>hvm</type></os>
                <devices><filesystem type='mount'><source dir='{sub_dir}'/><target dir='hostshare'/></filesystem></devices></domain>"""
            )
            self._created_domains.append("fs-mount-vm")
            fs_dom.create()
            with mock.patch.object(stor_mod, "_lookup_pool_by_uuid", return_value=fake_netfs):
                with self.assertRaises(BackendError) as ctx_fs:
                    stor_mod.stop_storage_pool(TEST_URI, str(uuid_mod.uuid4()))
            self.assertEqual(ctx_fs.exception.code, "POOL_IN_USE")
            fs_dom.destroy()

            # 3. Simulated vol.path() failure during stop_storage_pool -> DEPENDENCY_CHECK_FAILED (pool stays active!)
            created = stor_mod.create_directory_pool(
                TEST_URI,
                name="volfail-pool",
                path=str(pool_dir),
                autostart=False,
                start=True,
            )
            self._created_pools.append("volfail-pool")
            vf_uuid = created["pool"]["uuid"]
            real_pool = self.conn.storagePoolLookupByUUIDString(vf_uuid)
            bad_vol = mock.Mock()
            bad_vol.path.side_effect = RuntimeError("simulated vol.path() failure")
            wrapped_pool = mock.Mock()
            wrapped_pool.name.return_value = "volfail-pool"
            wrapped_pool.isActive.return_value = True
            wrapped_pool.isPersistent.return_value = True
            wrapped_pool.XMLDesc.return_value = real_pool.XMLDesc(0)
            wrapped_pool.listAllVolumes.return_value = [bad_vol]
            with mock.patch.object(stor_mod, "_lookup_pool_by_uuid", return_value=wrapped_pool):
                with self.assertRaises(BackendError) as ctx_vf:
                    stor_mod.stop_storage_pool(TEST_URI, vf_uuid)
            self.assertEqual(ctx_vf.exception.code, "DEPENDENCY_CHECK_FAILED")
            self.assertTrue(self.conn.storagePoolLookupByUUIDString(vf_uuid).isActive())

            # 4. Automatic fallback prefers active pool over inactive 'default' pool!
            inactive_default = root / "inactive-def"
            inactive_default.mkdir(mode=0o755)
            p_def = stor_mod.create_directory_pool(
                TEST_URI,
                name="default",
                path=str(inactive_default),
                autostart=False,
                start=False,
            )
            self._created_pools.append("default")
            self.assertFalse(p_def["pool"]["active"])
            listed = stor_mod.list_storage_pools(TEST_URI, settings_path=root / "no-settings.json")
            self.assertIsNotNone(listed["preferredPool"])
            self.assertTrue(listed["preferredPool"]["active"], msg=listed["preferredPool"])
            self.assertNotEqual(listed["preferredPool"]["name"], "default")
            self.assertIsNotNone(listed["usableCreationPool"])
            self.assertTrue(listed["usableCreationPool"]["active"])

            # 5. qemu.conf with group-only (user omitted) MUST report confirmed=False (userConfirmed=False)!
            grp_only_conf = root / "qemu_grp_only.conf"
            grp_only_conf.write_text('group = "kvm"\n', encoding="utf-8")
            qid_grp = stor_mod.detect_qemu_identity(qemu_conf_path=str(grp_only_conf))
            self.assertFalse(qid_grp["userConfirmed"])
            self.assertFalse(qid_grp["confirmed"])


if __name__ == "__main__":
    unittest.main()
