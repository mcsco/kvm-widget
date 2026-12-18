"""Phase 3.1 persistent vCPU and RAM configuration tests."""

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

from backend import hardware as hw_mod
from backend import xml_config as xml_mod
from backend.main import handle_request
from backend.validation import BackendError, TEST_URI
from backend.xml_config import (
    compute_config_fingerprint,
    extract_hardware_config,
    read_inactive_domain_xml,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class PersistentHardwareTests(unittest.TestCase):
    def setUp(self) -> None:
        libvirt.registerErrorHandler(lambda _ctx, _err: None, None)
        self.conn = libvirt.open(TEST_URI)
        self._created: list[str] = []
        self._restore_default_test_domain()

    def tearDown(self) -> None:
        for name in reversed(self._created):
            try:
                dom = self.conn.lookupByName(name)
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

    def _define_vm(
        self,
        name: str,
        *,
        vcpus: int = 2,
        mem_kib: int = 1048576,
        extra_root_xml: str = "",
        extra_devices_xml: str = "",
        start: bool = False,
    ) -> tuple[str, Any]:
        dom_uuid = str(uuid_mod.uuid4())
        xml = f"""
<domain type='test'>
  <name>{name}</name>
  <uuid>{dom_uuid}</uuid>
  <memory unit='KiB'>{mem_kib}</memory>
  <currentMemory unit='KiB'>{mem_kib}</currentMemory>
  <vcpu placement='static'>{vcpus}</vcpu>
  {extra_root_xml}
  <os>
    <type arch='x86_64'>hvm</type>
    <boot dev='hd'/>
  </os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/tmp/{name}.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:aa:bb:cc'/>
      <source network='default'/>
      <model type='virtio'/>
    </interface>
    {extra_devices_xml}
  </devices>
</domain>
""".strip()
        dom = self.conn.defineXML(xml)
        self._created.append(name)
        if start:
            dom.create()
        return dom_uuid, dom

    def test_persistent_vcpu_and_ram_update_on_shutoff_vm_and_details_summary(self) -> None:
        dom_uuid, dom = self._define_vm(
            "hw-shutoff-vm",
            vcpus=2,
            mem_kib=1048576,
            extra_root_xml="<cpu mode='host-passthrough'/>",
        )

        details_resp = handle_request(
            {"action": "domain_details", "params": {"uri": TEST_URI, "uuid": dom_uuid}},
            allow_test_uri=True,
        )
        self.assertTrue(details_resp["ok"], msg=details_resp)
        phw = details_resp["data"]["persistentHardware"]
        self.assertTrue(phw["canEditPersistent"])
        self.assertTrue(phw["secureXmlAvailable"])
        self.assertEqual(phw["vcpusMax"], 2)
        self.assertEqual(phw["memoryMaxMiB"], 1024)
        self.assertTrue(phw["hints"]["hasVirtioDisk"])
        self.assertTrue(phw["hints"]["hasVirtioNic"])
        self.assertTrue(phw["hints"]["isHostPassthrough"])
        fp = phw["configFingerprint"]

        # Update to 4 vCPU, 2048 MiB
        upd = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {
                    "uri": TEST_URI,
                    "uuid": dom_uuid,
                    "vcpus": 4,
                    "memoryMiB": 2048,
                    "configFingerprint": fp,
                },
            },
            allow_test_uri=True,
        )
        self.assertTrue(upd["ok"], msg=upd)
        self.assertTrue(upd["data"]["changed"])
        self.assertEqual(upd["data"]["appliedScope"], "persistent")
        self.assertFalse(upd["data"]["effectiveOnNextBoot"])
        self.assertEqual(upd["data"]["vcpus"], 4)
        self.assertEqual(upd["data"]["memoryMiB"], 2048)
        self.assertNotEqual(upd["data"]["configFingerprint"], fp)

        # Verify persisted XML directly
        hw_after = extract_hardware_config(ET.fromstring(read_inactive_domain_xml(dom, libvirt)))
        self.assertEqual(hw_after["vcpusMax"], 4)
        self.assertEqual(hw_after["vcpusCurrent"], 4)
        self.assertEqual(hw_after["memoryMaxMiB"], 2048)
        self.assertEqual(hw_after["memoryCurrentMiB"], 2048)

        # Re-submitting old fingerprint MUST fail with CONFIG_CHANGED
        stale = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {
                    "uri": TEST_URI,
                    "uuid": dom_uuid,
                    "vcpus": 6,
                    "memoryMiB": 2048,
                    "configFingerprint": fp,
                },
            },
            allow_test_uri=True,
        )
        self.assertFalse(stale["ok"])
        self.assertEqual(stale["error"]["code"], "CONFIG_CHANGED")

        # Submitting unchanged values with fresh fingerprint short-circuits as changed=False
        noop = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {
                    "uri": TEST_URI,
                    "uuid": dom_uuid,
                    "vcpus": 4,
                    "memoryMiB": 2048,
                    "configFingerprint": upd["data"]["configFingerprint"],
                },
            },
            allow_test_uri=True,
        )
        self.assertTrue(noop["ok"], msg=noop)
        self.assertFalse(noop["data"]["changed"])

    def test_persistent_update_on_running_vm_applies_to_next_boot_only(self) -> None:
        dom_uuid, dom = self._define_vm("hw-running-vm", vcpus=2, mem_kib=1048576, start=True)
        fp = compute_config_fingerprint(dom_uuid, read_inactive_domain_xml(dom, libvirt))

        upd = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {
                    "uri": TEST_URI,
                    "uuid": dom_uuid,
                    "vcpus": 4,
                    "memoryMiB": 2048,
                    "configFingerprint": fp,
                },
            },
            allow_test_uri=True,
        )
        self.assertTrue(upd["ok"], msg=upd)
        self.assertTrue(upd["data"]["effectiveOnNextBoot"])
        # Live running config remains 2 vCPU / 1024 MiB; inactive persistent config is 4 vCPU / 2048 MiB
        live_hw = extract_hardware_config(ET.fromstring(dom.XMLDesc(0)))
        inactive_hw = extract_hardware_config(ET.fromstring(read_inactive_domain_xml(dom, libvirt)))
        self.assertEqual(live_hw["vcpusCurrent"], 2)
        self.assertEqual(inactive_hw["vcpusMax"], 4)
        self.assertEqual(inactive_hw["memoryMaxMiB"], 2048)

    def test_validation_bounds_host_limits_and_types(self) -> None:
        dom_uuid, dom = self._define_vm("hw-bounds-vm", vcpus=2, mem_kib=1048576)
        fp = compute_config_fingerprint(dom_uuid, read_inactive_domain_xml(dom, libvirt))

        bad_cases = [
            (True, 1024, "INVALID_PARAM"),
            (2, "2048", "INVALID_PARAM"),
            (0, 1024, "OUT_OF_RANGE"),
            (2, 64, "OUT_OF_RANGE"),
            (99, 1024, "OUT_OF_RANGE"),  # test:///default host has 16 CPUs
            (2, 99999, "OUT_OF_RANGE"),  # test:///default host has 3072 MiB
        ]
        for vcpus, mem, expected_code in bad_cases:
            with self.subTest(vcpus=vcpus, mem=mem):
                resp = handle_request(
                    {
                        "action": "domain_set_hardware_persistent",
                        "params": {
                            "uri": TEST_URI,
                            "uuid": dom_uuid,
                            "vcpus": vcpus,
                            "memoryMiB": mem,
                            "configFingerprint": fp,
                        },
                    },
                    allow_test_uri=True,
                )
                self.assertFalse(resp["ok"])
                self.assertEqual(resp["error"]["code"], expected_code)

    def test_topology_simple_update_vs_custom_topology_and_numa_rejection(self) -> None:
        # 1. Simple 1s/2c/1t topology updates cores cleanly when vcpus changes to 4
        simple_uuid, simple_dom = self._define_vm(
            "hw-simple-topo",
            vcpus=2,
            mem_kib=1048576,
            extra_root_xml="<cpu mode='host-passthrough'><topology sockets='1' cores='2' threads='1'/></cpu>",
        )
        fp_simple = compute_config_fingerprint(simple_uuid, read_inactive_domain_xml(simple_dom, libvirt))
        resp_simple = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {
                    "uri": TEST_URI,
                    "uuid": simple_uuid,
                    "vcpus": 4,
                    "memoryMiB": 1024,
                    "configFingerprint": fp_simple,
                },
            },
            allow_test_uri=True,
        )
        self.assertTrue(resp_simple["ok"], msg=resp_simple)
        topo_after = ET.fromstring(read_inactive_domain_xml(simple_dom, libvirt)).find("./cpu/topology")
        self.assertEqual(topo_after.attrib.get("cores"), "4")

        # 2. Custom multi-thread SMT topology (1s/2c/2t) rejects vCPU change with UNSUPPORTED_TOPOLOGY
        smt_uuid, smt_dom = self._define_vm(
            "hw-smt-topo",
            vcpus=4,
            mem_kib=1048576,
            extra_root_xml="<cpu mode='host-passthrough'><topology sockets='1' cores='2' threads='2'/></cpu>",
        )
        fp_smt = compute_config_fingerprint(smt_uuid, read_inactive_domain_xml(smt_dom, libvirt))
        resp_smt = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {
                    "uri": TEST_URI,
                    "uuid": smt_uuid,
                    "vcpus": 6,
                    "memoryMiB": 1024,
                    "configFingerprint": fp_smt,
                },
            },
            allow_test_uri=True,
        )
        self.assertFalse(resp_smt["ok"])
        self.assertEqual(resp_smt["error"]["code"], "UNSUPPORTED_TOPOLOGY")

        # Changing ONLY RAM on SMT topology still succeeds cleanly!
        resp_smt_ram = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {
                    "uri": TEST_URI,
                    "uuid": smt_uuid,
                    "vcpus": 4,
                    "memoryMiB": 2048,
                    "configFingerprint": fp_smt,
                },
            },
            allow_test_uri=True,
        )
        self.assertTrue(resp_smt_ram["ok"], msg=resp_smt_ram)

        # 3. NUMA topology rejects hardware changes with UNSUPPORTED_TOPOLOGY
        numa_uuid, numa_dom = self._define_vm(
            "hw-numa-vm",
            vcpus=2,
            mem_kib=1048576,
            extra_root_xml=(
                "<cpu><numa><cell id='0' cpus='0-1' memory='1048576' unit='KiB'/></numa></cpu>"
            ),
        )
        fp_numa = compute_config_fingerprint(numa_uuid, read_inactive_domain_xml(numa_dom, libvirt))
        resp_numa = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {
                    "uri": TEST_URI,
                    "uuid": numa_uuid,
                    "vcpus": 2,
                    "memoryMiB": 2048,
                    "configFingerprint": fp_numa,
                },
            },
            allow_test_uri=True,
        )
        self.assertFalse(resp_numa["ok"])
        self.assertEqual(resp_numa["error"]["code"], "UNSUPPORTED_TOPOLOGY")

    def test_managed_save_and_transient_vm_blocked(self) -> None:
        # 1. Transient domain has no persistent config -> INVALID_STATE
        tr_uuid = str(uuid_mod.uuid4())
        tr_xml = f"""
<domain type='test'>
  <name>hw-transient-vm</name>
  <uuid>{tr_uuid}</uuid>
  <memory unit='KiB'>524288</memory>
  <vcpu>2</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        tr_dom = self.conn.createXML(tr_xml, 0)
        try:
            resp_tr = handle_request(
                {
                    "action": "domain_set_hardware_persistent",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": tr_uuid,
                        "vcpus": 4,
                        "memoryMiB": 1024,
                        "configFingerprint": "a" * 64,
                    },
                },
                allow_test_uri=True,
            )
            self.assertFalse(resp_tr["ok"])
            self.assertEqual(resp_tr["error"]["code"], "INVALID_STATE")
        finally:
            try:
                tr_dom.destroy()
            except libvirt.libvirtError:
                pass

        # 2. Managed-save domain blocked with HAS_MANAGED_SAVE
        ms_uuid, ms_dom = self._define_vm("hw-managed-save-vm", vcpus=2, mem_kib=1048576, start=True)
        ms_dom.managedSave(0)
        try:
            fp_ms = compute_config_fingerprint(ms_uuid, read_inactive_domain_xml(ms_dom, libvirt))
            resp_ms = handle_request(
                {
                    "action": "domain_set_hardware_persistent",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": ms_uuid,
                        "vcpus": 4,
                        "memoryMiB": 2048,
                        "configFingerprint": fp_ms,
                    },
                },
                allow_test_uri=True,
            )
            self.assertFalse(resp_ms["ok"])
            self.assertEqual(resp_ms["error"]["code"], "HAS_MANAGED_SAVE")
        finally:
            try:
                ms_dom.managedSaveRemove(0)
            except libvirt.libvirtError:
                pass

    def test_partial_updates_preserve_untouched_resources_and_split_allocations(self) -> None:
        # Case 1: 4 max vCPUs, 2 enabled -> RAM-only edit must keep 4 max / 2 enabled
        u1 = str(uuid_mod.uuid4())
        xml1 = f"""
<domain type='test'>
  <name>hw-split-vcpu</name>
  <uuid>{u1}</uuid>
  <memory unit='KiB'>1048576</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        d1 = self.conn.defineXML(xml1)
        self._created.append("hw-split-vcpu")
        fp1 = compute_config_fingerprint(u1, read_inactive_domain_xml(d1, libvirt))

        r1 = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {"uri": TEST_URI, "uuid": u1, "memoryMiB": 2048, "configFingerprint": fp1},
            },
            allow_test_uri=True,
        )
        self.assertTrue(r1["ok"], msg=r1)
        hw1 = extract_hardware_config(ET.fromstring(read_inactive_domain_xml(d1, libvirt)))
        self.assertEqual(hw1["vcpusMax"], 4)
        self.assertEqual(hw1["vcpusCurrent"], 2)
        self.assertEqual(hw1["memoryMaxMiB"], 2048)
        self.assertEqual(hw1["memoryCurrentMiB"], 2048)

        # Split vCPU startup update within max (2 -> 3) preserves max=4; raising above max (6) rejected
        fp1b = r1["data"]["configFingerprint"]
        r1_ok = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {"uri": TEST_URI, "uuid": u1, "vcpus": 3, "configFingerprint": fp1b},
            },
            allow_test_uri=True,
        )
        self.assertTrue(r1_ok["ok"], msg=r1_ok)
        hw1b = extract_hardware_config(ET.fromstring(read_inactive_domain_xml(d1, libvirt)))
        self.assertEqual(hw1b["vcpusMax"], 4)
        self.assertEqual(hw1b["vcpusCurrent"], 3)

        r1_over = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {
                    "uri": TEST_URI,
                    "uuid": u1,
                    "vcpus": 6,
                    "configFingerprint": r1_ok["data"]["configFingerprint"],
                },
            },
            allow_test_uri=True,
        )
        self.assertFalse(r1_over["ok"])
        self.assertEqual(r1_over["error"]["code"], "SPLIT_ALLOCATION_UNSUPPORTED")

        # Case 2: 2048 MiB max, 512 MiB current -> vCPU-only edit preserves 2048 max / 512 current
        u2 = str(uuid_mod.uuid4())
        xml2 = f"""
<domain type='test'>
  <name>hw-split-ram-small</name>
  <uuid>{u2}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>524288</currentMemory>
  <vcpu placement='static'>2</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        d2 = self.conn.defineXML(xml2)
        self._created.append("hw-split-ram-small")
        fp2 = compute_config_fingerprint(u2, read_inactive_domain_xml(d2, libvirt))
        r2 = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {"uri": TEST_URI, "uuid": u2, "vcpus": 4, "configFingerprint": fp2},
            },
            allow_test_uri=True,
        )
        self.assertTrue(r2["ok"], msg=r2)
        hw2 = extract_hardware_config(ET.fromstring(read_inactive_domain_xml(d2, libvirt)))
        self.assertEqual(hw2["vcpusMax"], 4)
        self.assertEqual(hw2["memoryMaxMiB"], 2048)
        self.assertEqual(hw2["memoryCurrentMiB"], 512)

        # Case 3: 4096 MiB max, 1024 MiB current (host is 3072 MiB) -> vCPU-only edit keeps 1024 MiB current!
        u3 = str(uuid_mod.uuid4())
        xml3 = f"""
<domain type='test'>
  <name>hw-split-ram-overhost</name>
  <uuid>{u3}</uuid>
  <memory unit='KiB'>4194304</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static'>2</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        d3 = self.conn.defineXML(xml3)
        self._created.append("hw-split-ram-overhost")
        fp3 = compute_config_fingerprint(u3, read_inactive_domain_xml(d3, libvirt))
        r3 = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {"uri": TEST_URI, "uuid": u3, "vcpus": 4, "configFingerprint": fp3},
            },
            allow_test_uri=True,
        )
        self.assertTrue(r3["ok"], msg=r3)
        hw3 = extract_hardware_config(ET.fromstring(read_inactive_domain_xml(d3, libvirt)))
        self.assertEqual(hw3["vcpusMax"], 4)
        self.assertEqual(hw3["memoryMaxMiB"], 4096)
        self.assertEqual(hw3["memoryCurrentMiB"], 1024)

        # Raising split current RAM above host 3072 MiB (3584 <= max 4096) MUST be rejected with OUT_OF_RANGE
        fp3b = r3["data"]["configFingerprint"]
        r3_host = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {"uri": TEST_URI, "uuid": u3, "memoryMiB": 3584, "configFingerprint": fp3b},
            },
            allow_test_uri=True,
        )
        self.assertFalse(r3_host["ok"])
        self.assertEqual(r3_host["error"]["code"], "OUT_OF_RANGE")

        # Raising split current RAM within host (1024 -> 1536) updates ONLY currentMemory and keeps max=4096
        r3_ok = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {"uri": TEST_URI, "uuid": u3, "memoryMiB": 1536, "configFingerprint": fp3b},
            },
            allow_test_uri=True,
        )
        self.assertTrue(r3_ok["ok"], msg=r3_ok)
        hw3b = extract_hardware_config(ET.fromstring(read_inactive_domain_xml(d3, libvirt)))
        self.assertEqual(hw3b["memoryMaxMiB"], 4096)
        self.assertEqual(hw3b["memoryCurrentMiB"], 1536)

        # Omitting both vcpus and memoryMiB returns INVALID_PARAM
        r_empty = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {"uri": TEST_URI, "uuid": u3, "configFingerprint": r3_ok["data"]["configFingerprint"]},
            },
            allow_test_uri=True,
        )
        self.assertFalse(r_empty["ok"])
        self.assertEqual(r_empty["error"]["code"], "INVALID_PARAM")

    def test_vcpu_reduction_rejects_invalidated_cputune_pinning_and_preserves_valid_pins(self) -> None:
        # 1. 4-vCPU domain with vcpupin on vcpu=3 -> reducing to 2 MUST fail with UNSUPPORTED_TOPOLOGY
        u1, d1 = self._define_vm(
            "hw-cputune-pin3",
            vcpus=4,
            mem_kib=1048576,
            extra_root_xml="<cputune><vcpupin vcpu='3' cpuset='0'/></cputune>",
        )
        fp1 = compute_config_fingerprint(u1, read_inactive_domain_xml(d1, libvirt))
        resp_red = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {"uri": TEST_URI, "uuid": u1, "vcpus": 2, "configFingerprint": fp1},
            },
            allow_test_uri=True,
        )
        self.assertFalse(resp_red["ok"])
        self.assertEqual(resp_red["error"]["code"], "UNSUPPORTED_TOPOLOGY")
        # Pin MUST still exist in persistent XML
        after_root = ET.fromstring(read_inactive_domain_xml(d1, libvirt))
        self.assertEqual(after_root.findtext("vcpu"), "4")
        self.assertIsNotNone(after_root.find("./cputune/vcpupin[@vcpu='3']"))

        # Increasing to 6 vCPUs keeps pin vcpu=3 intact and verifies <cputune> survival
        resp_inc = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {"uri": TEST_URI, "uuid": u1, "vcpus": 6, "configFingerprint": fp1},
            },
            allow_test_uri=True,
        )
        self.assertTrue(resp_inc["ok"], msg=resp_inc)
        inc_root = ET.fromstring(read_inactive_domain_xml(d1, libvirt))
        self.assertEqual(inc_root.findtext("vcpu"), "6")
        self.assertIsNotNone(inc_root.find("./cputune/vcpupin[@vcpu='3']"))

        # 2. vcpusched covering 0-3 -> reducing to 2 MUST fail with UNSUPPORTED_TOPOLOGY
        u2, d2 = self._define_vm(
            "hw-cputune-sched",
            vcpus=4,
            mem_kib=1048576,
            extra_root_xml="<cputune><vcpusched vcpus='0-3' scheduler='fifo' priority='1'/></cputune>",
        )
        fp2 = compute_config_fingerprint(u2, read_inactive_domain_xml(d2, libvirt))
        resp_sched = handle_request(
            {
                "action": "domain_set_hardware_persistent",
                "params": {"uri": TEST_URI, "uuid": u2, "vcpus": 2, "configFingerprint": fp2},
            },
            allow_test_uri=True,
        )
        self.assertFalse(resp_sched["ok"])
        self.assertEqual(resp_sched["error"]["code"], "UNSUPPORTED_TOPOLOGY")

    def test_concurrent_managed_save_transition_before_define_aborts(self) -> None:
        dom_uuid, dom = self._define_vm("hw-concurrent-ms", vcpus=2, mem_kib=1048576, start=True)
        fp = compute_config_fingerprint(dom_uuid, read_inactive_domain_xml(dom, libvirt))

        orig_read = xml_mod.read_inactive_domain_xml
        call_count = {"n": 0, "triggered": False}

        def _read_and_trigger_managed_save(d: Any, lv: Any, *, require_secure: bool = False) -> str:
            res = orig_read(d, lv, require_secure=require_secure)
            call_count["n"] += 1
            # In mutate_inactive_domain_xml: Call 1 = step 1 backup read;
            # Call 2 = step 4 pre-define fingerprint recheck -> enter managed-save right here!
            if call_count["n"] == 2 and not d.hasManagedSaveImage(0):
                d.managedSave(0)
                call_count["triggered"] = True
            return res

        try:
            with mock.patch.object(xml_mod, "read_inactive_domain_xml", side_effect=_read_and_trigger_managed_save):
                with self.assertRaises(BackendError) as ctx:
                    hw_mod.set_hardware_persistent(
                        TEST_URI,
                        dom_uuid,
                        vcpus=4,
                        expected_fingerprint=fp,
                    )
            self.assertTrue(call_count["triggered"])
            self.assertEqual(ctx.exception.code, "HAS_MANAGED_SAVE")
            # Persistent XML MUST remain unchanged at vcpus=2
            self.assertEqual(ET.fromstring(orig_read(dom, libvirt)).findtext("vcpu"), "2")
        finally:
            try:
                if dom.hasManagedSaveImage(0):
                    dom.managedSaveRemove(0)
            except libvirt.libvirtError:
                pass

    def test_qt6_hardware_editor_binds_to_editing_baseline_fingerprint_and_partial_fields(self) -> None:
        qml6 = shutil.which("qml6")
        if qml6 is None:
            self.skipTest("qml6 is not installed")

        # Verify VmDetails.qml binds Apply strictly to _syncedHwFp, guards !configDrifted, and sends partial fields
        details_src = (REPO_ROOT / "components" / "VmDetails.qml").read_text(encoding="utf-8")
        self.assertIn("detailsRoot._syncedHwFp", details_src)
        self.assertIn("&& !configDrifted", details_src)
        self.assertIn("hwSection.vcpuChanged ? hwSection.parsedVcpus : -1", details_src)
        self.assertIn("hwSection.ramChanged ? hwSection.parsedRamMiB : -1", details_src)

        qml_harness = """
import QtQuick

QtObject {
  id: detailsRoot
  property var detailsData: null
  property string domainUuid: "550e8400-e29b-41d4-a716-446655440000"
  property string _syncedHwFp: ""
  property string _syncedHwUuid: ""
  property int _baseVcpus: 0
  property int _baseRamMiB: 0
  property string vcpuText: ""
  property string ramText: ""
  property bool vcpuFocus: false
  property bool ramFocus: false

  readonly property var phw: detailsData ? detailsData.persistentHardware : null
  readonly property int parsedVcpus: (/^\\d+$/.test(vcpuText.trim())) ? parseInt(vcpuText.trim(), 10) : -1
  readonly property int parsedRamMiB: (/^\\d+$/.test(ramText.trim())) ? parseInt(ramText.trim(), 10) : -1
  readonly property bool vcpuChanged: _baseVcpus > 0 && parsedVcpus !== _baseVcpus
  readonly property bool ramChanged: _baseRamMiB > 0 && parsedRamMiB !== _baseRamMiB
  readonly property bool isDirty: vcpuChanged || ramChanged
  readonly property bool configDrifted: phw !== null && String(phw.configFingerprint || "") !== ""
    && _syncedHwFp !== "" && String(phw.configFingerprint || "") !== _syncedHwFp
  readonly property bool canApply: phw !== null && phw.canEditPersistent === true
    && _syncedHwFp !== "" && !configDrifted && isDirty

  function _syncHardwareInputs(force) {
    if (!detailsData || !detailsData.persistentHardware) return
    var p = detailsData.persistentHardware
    var fp = String(p.configFingerprint || "")
    var curUuid = String(detailsData.uuid || domainUuid || "")
    var targetV = p.vcpusCurrent > 0 ? Number(p.vcpusCurrent) : Number(p.vcpusMax || 1)
    var targetR = p.memoryCurrentMiB > 0 ? Number(p.memoryCurrentMiB) : Number(p.memoryMaxMiB || 512)
    var changedDomain = (curUuid !== _syncedHwUuid)
    var firstSync = (_syncedHwFp === "" && fp !== "")
    var hasFocus = vcpuFocus || ramFocus
    var curTextV = vcpuText.trim()
    var curTextR = ramText.trim()
    var draftDirty = (_baseVcpus > 0 && curTextV !== String(_baseVcpus)) || (_baseRamMiB > 0 && curTextR !== String(_baseRamMiB))
    var draftMatchesFresh = (curTextV === String(targetV) && curTextR === String(targetR))

    if (force || changedDomain || firstSync || (!hasFocus && (!draftDirty || draftMatchesFresh))) {
      vcpuText = String(targetV)
      ramText = String(targetR)
      _baseVcpus = targetV
      _baseRamMiB = targetR
      _syncedHwUuid = curUuid
      _syncedHwFp = fp
    }
  }

  onDetailsDataChanged: _syncHardwareInputs(false)

  Component.onCompleted: {
    var fpA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    var fpB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

    // 1. Original: 2 vCPU, 1024 MiB, fpA
    detailsData = {
      uuid: domainUuid,
      persistentHardware: { canEditPersistent: true, vcpusCurrent: 2, vcpusMax: 2, memoryCurrentMiB: 1024, memoryMaxMiB: 1024, configFingerprint: fpA }
    }
    // 2. User edits vCPU to 4
    vcpuFocus = true
    vcpuText = "4"
    var canApplyBeforeDrift = canApply

    // 3. External client changes RAM to 2048 -> fpB arrives while user edits
    detailsData = {
      uuid: domainUuid,
      persistentHardware: { canEditPersistent: true, vcpusCurrent: 2, vcpusMax: 2, memoryCurrentMiB: 2048, memoryMaxMiB: 2048, configFingerprint: fpB }
    }
    var driftedWhileFocused = configDrifted
    var canApplyWhileDrifted = canApply
    var fpBoundWhileDrifted = _syncedHwFp

    // Focus drops before user reloads -> draft MUST still not silently overwrite with fpB
    vcpuFocus = false
    var driftedAfterBlur = configDrifted
    var canApplyAfterBlur = canApply

    // 4. User clicks Reload -> baseline resets to (2, 2048, fpB)
    _syncHardwareInputs(true)
    var driftedAfterReload = configDrifted
    var ramAfterReload = ramText
    var fpAfterReload = _syncedHwFp

    // 5. User re-applies vCPU=4 -> submits ONLY vcpu=4 (ram=-1) bound to fpB
    vcpuText = "4"
    var submitted = {
      vcpus: vcpuChanged ? parsedVcpus : -1,
      ram: ramChanged ? parsedRamMiB : -1,
      fp: _syncedHwFp,
      canApply: canApply
    }

    console.log("QML_HW_JSON:" + JSON.stringify({
      canApplyBeforeDrift: canApplyBeforeDrift,
      driftedWhileFocused: driftedWhileFocused,
      canApplyWhileDrifted: canApplyWhileDrifted,
      fpBoundWhileDrifted: fpBoundWhileDrifted,
      driftedAfterBlur: driftedAfterBlur,
      canApplyAfterBlur: canApplyAfterBlur,
      driftedAfterReload: driftedAfterReload,
      ramAfterReload: ramAfterReload,
      fpAfterReload: fpAfterReload,
      submitted: submitted
    }))
    Qt.quit()
  }
}
"""
        env = os.environ.copy()
        env["QT_QPA_PLATFORM"] = "offscreen"
        env["QT_FORCE_STDERR_LOGGING"] = "1"
        with tempfile.NamedTemporaryFile("w", suffix=".qml", delete=False, encoding="utf-8") as tmp:
            tmp.write(qml_harness)
            tmp_path = Path(tmp.name)
        try:
            proc = subprocess.run(
                [qml6, str(tmp_path)],
                capture_output=True,
                text=True,
                timeout=15,
                env=env,
            )
        finally:
            tmp_path.unlink(missing_ok=True)

        self.assertEqual(proc.returncode, 0, msg=f"qml6 failed:\n{proc.stderr}")
        marker = "QML_HW_JSON:"
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        payload_line = next((line for line in combined.splitlines() if marker in line), None)
        self.assertIsNotNone(payload_line, msg=f"Missing marker in qml6 output:\n{combined}")
        res = json.loads(payload_line.split(marker, 1)[1])

        self.assertTrue(res["canApplyBeforeDrift"])
        self.assertTrue(res["driftedWhileFocused"])
        self.assertFalse(res["canApplyWhileDrifted"])
        self.assertEqual(res["fpBoundWhileDrifted"], "a" * 64)
        self.assertTrue(res["driftedAfterBlur"])
        self.assertFalse(res["canApplyAfterBlur"])
        self.assertFalse(res["driftedAfterReload"])
        self.assertEqual(res["ramAfterReload"], "2048")
        self.assertEqual(res["fpAfterReload"], "b" * 64)
        self.assertTrue(res["submitted"]["canApply"])
        self.assertEqual(res["submitted"]["vcpus"], 4)
        self.assertEqual(res["submitted"]["ram"], -1)
        self.assertEqual(res["submitted"]["fp"], "b" * 64)

    # ---- Phase 3.2 Opening Carry-in & Live/Combined Hardware Tests ----

    def test_host_limits_unavailable_fails_closed_on_increase_but_allows_reduction(self) -> None:
        dom_uuid, dom = self._define_vm("hw-hostlimits-vm", vcpus=4, mem_kib=2097152)
        fp = compute_config_fingerprint(dom_uuid, read_inactive_domain_xml(dom, libvirt))

        with mock.patch.object(
            hw_mod,
            "get_host_hardware_limits",
            return_value={"hostMaxVcpus": None, "hostTotalMemoryMiB": None},
        ):
            # RAM increase MUST fail closed with HOST_LIMITS_UNAVAILABLE
            r_ram_inc = handle_request(
                {
                    "action": "domain_set_hardware",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "scope": "persistent",
                        "memoryMiB": 3584,
                        "configFingerprint": fp,
                    },
                },
                allow_test_uri=True,
            )
            self.assertFalse(r_ram_inc["ok"])
            self.assertEqual(r_ram_inc["error"]["code"], "HOST_LIMITS_UNAVAILABLE")

            # vCPU increase MUST fail closed with HOST_LIMITS_UNAVAILABLE
            r_cpu_inc = handle_request(
                {
                    "action": "domain_set_hardware",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "scope": "persistent",
                        "vcpus": 6,
                        "configFingerprint": fp,
                    },
                },
                allow_test_uri=True,
            )
            self.assertFalse(r_cpu_inc["ok"])
            self.assertEqual(r_cpu_inc["error"]["code"], "HOST_LIMITS_UNAVAILABLE")

            # Safe reduction (4 -> 2 vCPU, 2048 -> 1024 MiB) MUST still succeed
            r_red = handle_request(
                {
                    "action": "domain_set_hardware",
                    "params": {
                        "uri": TEST_URI,
                        "uuid": dom_uuid,
                        "scope": "persistent",
                        "vcpus": 2,
                        "memoryMiB": 1024,
                        "configFingerprint": fp,
                    },
                },
                allow_test_uri=True,
            )
            self.assertTrue(r_red["ok"], msg=r_red)
            self.assertEqual(r_red["data"]["outcome"], "applied")

    def test_explicit_vcpus_list_exposed_separately_and_allows_ram_only_on_split_vcpu(self) -> None:
        u = str(uuid_mod.uuid4())
        xml = f"""
<domain type='test'>
  <name>hw-vcpus-list-vm</name>
  <uuid>{u}</uuid>
  <memory unit='KiB'>1048576</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <vcpus>
    <vcpu id='0' enabled='yes' hotpluggable='no'/>
    <vcpu id='1' enabled='yes' hotpluggable='yes'/>
    <vcpu id='2' enabled='no' hotpluggable='yes'/>
    <vcpu id='3' enabled='no' hotpluggable='yes'/>
  </vcpus>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        dom = self.conn.defineXML(xml)
        self._created.append("hw-vcpus-list-vm")

        details = handle_request(
            {"action": "domain_details", "params": {"uri": TEST_URI, "uuid": u}},
            allow_test_uri=True,
        )
        self.assertTrue(details["ok"], msg=details)
        phw = details["data"]["persistentHardware"]
        self.assertTrue(phw["hasSplitVcpus"])
        self.assertTrue(phw["hasVcpusList"])
        self.assertFalse(phw["hasCustomTopology"])
        fp = phw["configFingerprint"]

        # vCPU change (2 -> 3) rejected with UNSUPPORTED_TOPOLOGY
        r_cpu = handle_request(
            {
                "action": "domain_set_hardware",
                "params": {
                    "uri": TEST_URI,
                    "uuid": u,
                    "scope": "persistent",
                    "vcpus": 3,
                    "configFingerprint": fp,
                },
            },
            allow_test_uri=True,
        )
        self.assertFalse(r_cpu["ok"])
        self.assertEqual(r_cpu["error"]["code"], "UNSUPPORTED_TOPOLOGY")

        # RAM-only change succeeds cleanly and preserves <vcpus>
        r_ram = handle_request(
            {
                "action": "domain_set_hardware",
                "params": {
                    "uri": TEST_URI,
                    "uuid": u,
                    "scope": "persistent",
                    "memoryMiB": 2048,
                    "configFingerprint": fp,
                },
            },
            allow_test_uri=True,
        )
        self.assertTrue(r_ram["ok"], msg=r_ram)
        after_xml = read_inactive_domain_xml(dom, libvirt)
        self.assertIsNotNone(ET.fromstring(after_xml).find("vcpus"))

    def test_live_only_and_combined_scopes_with_ceilings_and_balloon_guards(self) -> None:
        # Running VM with 4 max vCPUs (2 enabled), 2048 MiB max (1024 MiB current)
        u = str(uuid_mod.uuid4())
        xml = f"""
<domain type='test'>
  <name>hw-live-vm</name>
  <uuid>{u}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        dom = self.conn.defineXML(xml)
        self._created.append("hw-live-vm")
        dom.create()

        details = handle_request(
            {"action": "domain_details", "params": {"uri": TEST_URI, "uuid": u}},
            allow_test_uri=True,
        )
        self.assertTrue(details["ok"], msg=details)
        lhw = details["data"]["liveHardware"]
        phw = details["data"]["persistentHardware"]
        self.assertTrue(lhw["canEditLive"])
        self.assertEqual(lhw["vcpusLiveCurrent"], 2)
        self.assertEqual(lhw["vcpusLiveMax"], 4)
        self.assertEqual(lhw["memoryLiveCurrentMiB"], 1024)
        self.assertEqual(lhw["memoryLiveMaxMiB"], 2048)

        # 1. Live-only update (2 -> 3 vCPU, 1024 -> 1536 MiB) leaves persistent XML untouched!
        orig_persistent_xml = read_inactive_domain_xml(dom, libvirt)
        r_live = handle_request(
            {
                "action": "domain_set_hardware",
                "params": {
                    "uri": TEST_URI,
                    "uuid": u,
                    "scope": "live",
                    "vcpus": 3,
                    "memoryMiB": 1536,
                    "liveFingerprint": lhw["liveFingerprint"],
                },
            },
            allow_test_uri=True,
        )
        self.assertTrue(r_live["ok"], msg=r_live)
        self.assertEqual(r_live["data"]["outcome"], "applied")
        self.assertEqual(r_live["data"]["live"], {"vcpus": "applied", "memory": "applied"})
        self.assertEqual(r_live["data"]["persistent"], {"vcpus": "skipped", "memory": "skipped"})
        self.assertEqual(read_inactive_domain_xml(dom, libvirt), orig_persistent_xml)
        live_hw_after = extract_hardware_config(ET.fromstring(dom.XMLDesc(0)))
        self.assertEqual(live_hw_after["vcpusCurrent"], 3)
        self.assertEqual(live_hw_after["memoryCurrentMiB"], 1536)

        # 2. Stale liveFingerprint rejected with CONFIG_CHANGED
        r_stale_live = handle_request(
            {
                "action": "domain_set_hardware",
                "params": {
                    "uri": TEST_URI,
                    "uuid": u,
                    "scope": "live",
                    "vcpus": 4,
                    "liveFingerprint": lhw["liveFingerprint"],
                },
            },
            allow_test_uri=True,
        )
        self.assertFalse(r_stale_live["ok"])
        self.assertEqual(r_stale_live["error"]["code"], "CONFIG_CHANGED")

        # 3. Live increase exceeding live max ceiling (6 > 4) rejected BEFORE touching persistent XML
        fresh_live_fp = r_live["data"]["liveFingerprint"]
        r_ceil = handle_request(
            {
                "action": "domain_set_hardware",
                "params": {
                    "uri": TEST_URI,
                    "uuid": u,
                    "scope": "live_and_persistent",
                    "vcpus": 6,
                    "configFingerprint": phw["configFingerprint"],
                    "liveFingerprint": fresh_live_fp,
                },
            },
            allow_test_uri=True,
        )
        self.assertFalse(r_ceil["ok"])
        self.assertEqual(r_ceil["error"]["code"], "LIVE_CEILING_EXCEEDED")
        self.assertEqual(read_inactive_domain_xml(dom, libvirt), orig_persistent_xml)

        # 4. Combined scope (live_and_persistent) updates BOTH cleanly (vcpus=4, memoryMiB=2048)
        r_both = handle_request(
            {
                "action": "domain_set_hardware",
                "params": {
                    "uri": TEST_URI,
                    "uuid": u,
                    "scope": "live_and_persistent",
                    "vcpus": 4,
                    "memoryMiB": 2048,
                    "configFingerprint": phw["configFingerprint"],
                    "liveFingerprint": fresh_live_fp,
                },
            },
            allow_test_uri=True,
        )
        self.assertTrue(r_both["ok"], msg=r_both)
        self.assertEqual(r_both["data"]["outcome"], "applied")
        self.assertEqual(r_both["data"]["persistent"], {"vcpus": "applied", "memory": "applied"})
        self.assertEqual(r_both["data"]["live"], {"vcpus": "applied", "memory": "applied"})
        self.assertFalse(r_both["data"]["reconciliationRequired"])

        # 5. Memballoon model='none' blocks live memory with BALLOON_UNSUPPORTED while keeping live vCPU eligible
        u_nb = str(uuid_mod.uuid4())
        xml_nb = f"""
<domain type='test'>
  <name>hw-noballoon-vm</name>
  <uuid>{u_nb}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices><memballoon model='none'/></devices>
</domain>
""".strip()
        d_nb = self.conn.defineXML(xml_nb)
        self._created.append("hw-noballoon-vm")
        d_nb.create()
        det_nb = handle_request(
            {"action": "domain_details", "params": {"uri": TEST_URI, "uuid": u_nb}},
            allow_test_uri=True,
        )
        self.assertFalse(det_nb["data"]["liveHardware"]["canEditLiveMemory"])
        self.assertTrue(det_nb["data"]["liveHardware"]["canEditLiveVcpus"])
        r_nb = handle_request(
            {
                "action": "domain_set_hardware",
                "params": {
                    "uri": TEST_URI,
                    "uuid": u_nb,
                    "scope": "live",
                    "memoryMiB": 1536,
                    "liveFingerprint": det_nb["data"]["liveHardware"]["liveFingerprint"],
                },
            },
            allow_test_uri=True,
        )
        self.assertFalse(r_nb["ok"])
        self.assertEqual(r_nb["error"]["code"], "BALLOON_UNSUPPORTED")

        # Production URI without <memballoon> also reports balloon unsupported
        has_b, _m, reason = hw_mod._inspect_memballoon(ET.fromstring(xml), "qemu:///system")
        self.assertFalse(has_b)
        self.assertIn("memballoon", (reason or "").lower())

    def test_combined_partial_success_reports_per_resource_and_does_not_reverse_live_vcpu(self) -> None:
        u = str(uuid_mod.uuid4())
        xml = f"""
<domain type='test'>
  <name>hw-partial-vm</name>
  <uuid>{u}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        dom = self.conn.defineXML(xml)
        self._created.append("hw-partial-vm")
        dom.create()

        cfg_fp = compute_config_fingerprint(u, read_inactive_domain_xml(dom, libvirt))
        live_fp = compute_config_fingerprint(u, dom.XMLDesc(0))

        # Wrap dom lookup so persistent succeeds, live setVcpusFlags succeeds,
        # and live setMemoryFlags fails with a simulated guest/balloon error!
        real_lookup = hw_mod._lookup_domain_by_uuid

        class _PartialFailDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def setMemoryFlags(self, _kib: int, _flags: int) -> None:
                raise RuntimeError("guest balloon driver refused memory resize")

        with mock.patch.object(
            hw_mod,
            "_lookup_domain_by_uuid",
            side_effect=lambda c, uid, lv: _PartialFailDom(real_lookup(c, uid, lv)),
        ):
            result = hw_mod.set_hardware(
                TEST_URI,
                u,
                scope="live_and_persistent",
                vcpus=3,
                memory_mib=1536,
                expected_config_fingerprint=cfg_fp,
                expected_live_fingerprint=live_fp,
            )

        self.assertEqual(result["outcome"], "partial")
        self.assertTrue(result["reconciliationRequired"])
        self.assertEqual(result["persistent"], {"vcpus": "applied", "memory": "applied"})
        self.assertEqual(result["live"], {"vcpus": "applied", "memory": "failed"})
        self.assertEqual(len(result["errors"]), 1)
        self.assertEqual(result["errors"][0]["code"], "LIVE_MEMORY_FAILED")

        # Verify NO automatic reversal of successful live vCPU (stays 3) or persistent (3 / 1536)
        self.assertEqual(result["actual"]["live"]["vcpusCurrent"], 3)
        self.assertEqual(result["actual"]["live"]["memoryCurrentMiB"], 1024)
        self.assertEqual(result["actual"]["persistent"]["vcpusCurrent"], 3)
        self.assertEqual(result["actual"]["persistent"]["memoryCurrentMiB"], 1536)

    def test_qt6_vcpus_list_and_live_scope_fingerprint_drift(self) -> None:
        qml6 = shutil.which("qml6")
        if qml6 is None:
            self.skipTest("qml6 is not installed")

        details_src = (REPO_ROOT / "components" / "VmDetails.qml").read_text(encoding="utf-8")
        self.assertIn("phw.hasVcpusList === true", details_src)
        self.assertIn("!detailsRoot.hardwareReconciling", details_src)
        self.assertIn("detailsRoot._syncedLiveFp", details_src)

        qml_harness = """
import QtQuick

QtObject {
  property string hwScope: "persistent"
  property var phw: ({
    canEditPersistent: true,
    vcpusCurrent: 2,
    vcpusMax: 4,
    hasSplitVcpus: true,
    hasVcpusList: true,
    memoryCurrentMiB: 1024,
    memoryMaxMiB: 1024,
    hasSplitMemory: false,
    hostMaxVcpus: 16,
    hostTotalMemoryMiB: 32768,
    configFingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  })
  property var lhw: ({
    canEditLive: true,
    canEditLiveVcpus: false,
    liveVcpusBlockedReason: "explicit vcpus list",
    canEditLiveMemory: true,
    vcpusLiveCurrent: 2,
    vcpusLiveMax: 4,
    memoryLiveCurrentMiB: 1024,
    memoryLiveMaxMiB: 2048,
    hasVcpusList: true,
    liveFingerprint: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  })
  property int baseV: 2
  property int baseR: 1024
  property string vText: "2"
  property string rText: "1024"
  property string syncedLiveFp: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

  readonly property int pV: parseInt(vText, 10)
  readonly property int pR: parseInt(rText, 10)
  readonly property bool vChg: pV !== baseV
  readonly property bool rChg: pR !== baseR
  readonly property bool liveDrifted: hwScope !== "persistent" && lhw.liveFingerprint !== syncedLiveFp
  readonly property bool vBlocked: vChg && phw.hasVcpusList === true
  readonly property bool canApply: !liveDrifted && (vChg || rChg) && !vBlocked

  Component.onCompleted: {
    // 1. Split vCPU + explicit <vcpus> list: changing vCPU 2->3 MUST disable Apply
    vText = "3"
    var cpuBlockedOnSplitVcpusList = !canApply

    // 2. Reverting vCPU and changing RAM 1024->2048 MUST enable Apply
    vText = "2"
    rText = "2048"
    var ramAllowedOnVcpusList = canApply

    // 3. Switching to live scope and simulating external liveFingerprint drift MUST disable Apply
    hwScope = "live"
    lhw = Object.assign({}, lhw, { liveFingerprint: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" })
    var liveDriftBlocked = liveDrifted && !canApply

    console.log("QML_P32_JSON:" + JSON.stringify({
      cpuBlockedOnSplitVcpusList: cpuBlockedOnSplitVcpusList,
      ramAllowedOnVcpusList: ramAllowedOnVcpusList,
      liveDriftBlocked: liveDriftBlocked
    }))
    Qt.quit()
  }
}
"""
        env = os.environ.copy()
        env["QT_QPA_PLATFORM"] = "offscreen"
        env["QT_FORCE_STDERR_LOGGING"] = "1"
        with tempfile.NamedTemporaryFile("w", suffix=".qml", delete=False, encoding="utf-8") as tmp:
            tmp.write(qml_harness)
            tmp_path = Path(tmp.name)
        try:
            proc = subprocess.run([qml6, str(tmp_path)], capture_output=True, text=True, timeout=15, env=env)
        finally:
            tmp_path.unlink(missing_ok=True)

        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        line = next((l for l in combined.splitlines() if "QML_P32_JSON:" in l), None)
        self.assertIsNotNone(line, msg=combined)
        res = json.loads(line.split("QML_P32_JSON:", 1)[1])
        self.assertTrue(res["cpuBlockedOnSplitVcpusList"])
        self.assertTrue(res["ramAllowedOnVcpusList"])
        self.assertTrue(res["liveDriftBlocked"])

    # ---- Phase 3.2.1 Regression Tests ----

    def test_concurrent_live_ram_change_during_vcpu_update_is_preserved(self) -> None:
        u = str(uuid_mod.uuid4())
        xml = f"""
<domain type='test'>
  <name>hw-live-race-vm</name>
  <uuid>{u}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        dom = self.conn.defineXML(xml)
        self._created.append("hw-live-race-vm")
        dom.create()
        live_fp = compute_config_fingerprint(u, dom.XMLDesc(0))
        real_lookup = hw_mod._lookup_domain_by_uuid

        class _RacingLiveDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def setVcpusFlags(self, n: int, flags: int) -> None:
                self._inner.setVcpusFlags(n, flags)
                # External client changes live RAM to 1792 MiB during the vCPU step!
                self._inner.setMemoryFlags(1792 * 1024, libvirt.VIR_DOMAIN_AFFECT_LIVE)

        with mock.patch.object(
            hw_mod,
            "_lookup_domain_by_uuid",
            side_effect=lambda c, uid, lv: _RacingLiveDom(real_lookup(c, uid, lv)),
        ):
            res = hw_mod.set_hardware(
                TEST_URI,
                u,
                scope="live",
                vcpus=3,
                memory_mib=1536,
                expected_live_fingerprint=live_fp,
            )

        self.assertEqual(res["outcome"], "partial")
        self.assertTrue(res["reconciliationRequired"])
        self.assertEqual(res["live"], {"vcpus": "applied", "memory": "failed"})
        self.assertEqual(res["errors"][0]["code"], "CONFIG_CHANGED")
        # External 1792 MiB RAM MUST be preserved (NOT overwritten with 1536 MiB!)
        self.assertEqual(res["actual"]["live"]["memoryCurrentMiB"], 1792)
        self.assertEqual(extract_hardware_config(ET.fromstring(dom.XMLDesc(0)))["memoryCurrentMiB"], 1792)

    def test_post_mutation_xml_read_failure_preserves_partial_outcome_and_read_actual_never_raises(self) -> None:
        u = str(uuid_mod.uuid4())
        xml = f"""
<domain type='test'>
  <name>hw-readfail-vm</name>
  <uuid>{u}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        dom = self.conn.defineXML(xml)
        self._created.append("hw-readfail-vm")
        dom.create()
        cfg_fp = compute_config_fingerprint(u, read_inactive_domain_xml(dom, libvirt))
        live_fp = compute_config_fingerprint(u, dom.XMLDesc(0))
        real_lookup = hw_mod._lookup_domain_by_uuid

        class _PostVcpuReadFailDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner
                self._vcpu_done = False
                self._live_reads_after_vcpu = 0

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def setVcpusFlags(self, n: int, flags: int) -> None:
                self._inner.setVcpusFlags(n, flags)
                self._vcpu_done = True

            def XMLDesc(self, flags: int) -> str:
                if flags == 0 and self._vcpu_done:
                    self._live_reads_after_vcpu += 1
                    # Read 1 = live vCPU verification (succeeds); Read 2 = pre-RAM live read -> FAIL!
                    if self._live_reads_after_vcpu == 2:
                        raise RuntimeError("injected libvirt read failure before live RAM")
                return self._inner.XMLDesc(flags)

        with mock.patch.object(
            hw_mod,
            "_lookup_domain_by_uuid",
            side_effect=lambda c, uid, lv: _PostVcpuReadFailDom(real_lookup(c, uid, lv)),
        ):
            res = hw_mod.set_hardware(
                TEST_URI,
                u,
                scope="live_and_persistent",
                vcpus=3,
                memory_mib=1536,
                expected_config_fingerprint=cfg_fp,
                expected_live_fingerprint=live_fp,
            )

        self.assertEqual(res["outcome"], "partial")
        self.assertTrue(res["reconciliationRequired"])
        self.assertEqual(res["persistent"], {"vcpus": "applied", "memory": "applied"})
        self.assertEqual(res["live"], {"vcpus": "applied", "memory": "failed"})
        self.assertEqual(res["actual"]["persistent"]["memoryCurrentMiB"], 1536)
        self.assertEqual(res["actual"]["live"]["vcpusCurrent"], 3)
        self.assertEqual(res["actual"]["live"]["memoryCurrentMiB"], 1024)

        # Also verify _read_actual_allocations never raises even if isPersistent() throws
        class _BrokenDom:
            def isPersistent(self) -> int:
                raise RuntimeError("connection lost")

            def state(self) -> list[int]:
                raise RuntimeError("connection lost")

        info, failed = hw_mod._read_actual_allocations(_BrokenDom(), libvirt, u)
        self.assertTrue(failed)
        self.assertIsNone(info["persistent"])
        self.assertIsNone(info["live"])

    def test_delayed_live_convergence_and_verification_read_errors_distinguished_from_failures(self) -> None:
        u = str(uuid_mod.uuid4())
        xml = f"""
<domain type='test'>
  <name>hw-converge-vm</name>
  <uuid>{u}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        dom = self.conn.defineXML(xml)
        self._created.append("hw-converge-vm")
        dom.create()
        live_fp = compute_config_fingerprint(u, dom.XMLDesc(0))
        real_lookup = hw_mod._lookup_domain_by_uuid

        # Case A: Delayed RAM convergence -> 1st verification read still shows 1024 MiB, 2nd shows 1536 MiB
        stale_xml = dom.XMLDesc(0)

        class _DelayedMemDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner
                self._mem_set = False
                self._reads_after_mem = 0

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def setMemoryFlags(self, kib: int, flags: int) -> None:
                self._inner.setMemoryFlags(kib, flags)
                self._mem_set = True

            def XMLDesc(self, flags: int) -> str:
                if flags == 0 and self._mem_set:
                    self._reads_after_mem += 1
                    if self._reads_after_mem == 1:
                        return stale_xml
                return self._inner.XMLDesc(flags)

        with (
            mock.patch.object(hw_mod, "LIVE_VERIFY_POLL_SECONDS", 0.0),
            mock.patch.object(
                hw_mod,
                "_lookup_domain_by_uuid",
                side_effect=lambda c, uid, lv: _DelayedMemDom(real_lookup(c, uid, lv)),
            ),
        ):
            res_delayed = hw_mod.set_hardware(
                TEST_URI,
                u,
                scope="live",
                memory_mib=1536,
                expected_live_fingerprint=live_fp,
            )
        self.assertEqual(res_delayed["outcome"], "applied")
        self.assertEqual(res_delayed["live"]["memory"], "applied")
        self.assertEqual(res_delayed["errors"], [])
        self.assertEqual(res_delayed["actual"]["live"]["memoryCurrentMiB"], 1536)

        # Case B: Accepted live vCPU change whose ALL verification reads fail -> outcome="unverified",
        # status="unverified", code="LIVE_VERIFICATION_UNAVAILABLE" (NEVER misclassified as LIVE_VCPU_FAILED!)
        live_fp2 = compute_config_fingerprint(u, dom.XMLDesc(0))

        class _UnreadableAfterVcpuDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner
                self._vcpu_set = False

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def setVcpusFlags(self, n: int, flags: int) -> None:
                self._inner.setVcpusFlags(n, flags)
                self._vcpu_set = True

            def XMLDesc(self, flags: int) -> str:
                if flags == 0 and self._vcpu_set:
                    raise RuntimeError("transient read error after setVcpusFlags")
                return self._inner.XMLDesc(flags)

        with (
            mock.patch.object(hw_mod, "LIVE_VERIFY_POLL_SECONDS", 0.0),
            mock.patch.object(
                hw_mod,
                "_lookup_domain_by_uuid",
                side_effect=lambda c, uid, lv: _UnreadableAfterVcpuDom(real_lookup(c, uid, lv)),
            ),
        ):
            res_unv = hw_mod.set_hardware(
                TEST_URI,
                u,
                scope="live",
                vcpus=3,
                expected_live_fingerprint=live_fp2,
            )
        self.assertEqual(res_unv["outcome"], "unverified")
        self.assertTrue(res_unv["reconciliationRequired"])
        self.assertEqual(res_unv["live"]["vcpus"], "unverified")
        self.assertEqual(res_unv["errors"][0]["code"], "LIVE_VERIFICATION_UNAVAILABLE")

    def test_qt6_individual_vcpu_and_ram_inputs_disabled_when_unsupported(self) -> None:
        qml6 = shutil.which("qml6")
        if qml6 is None:
            self.skipTest("qml6 is not installed")

        # Verify production VmDetails.qml binds inputs individually to canEditVcpuField / canEditRamField
        details_src = (REPO_ROOT / "components" / "VmDetails.qml").read_text(encoding="utf-8")
        self.assertIn("enabled: hwSection.canEditVcpuField &&", details_src)
        self.assertIn("enabled: hwSection.canEditRamField &&", details_src)

        qml_harness = """
import QtQuick

QtObject {
  property string scope: "persistent"
  property var phw: ({ canEditPersistent: true, hasVcpusList: true, hasSplitVcpus: true, hasCustomTopology: false })
  property var lhw: ({ canEditLive: true, canEditLiveVcpus: true, canEditLiveMemory: false, hasVcpusList: false, liveMemoryBlockedReason: "no balloon" })

  readonly property bool wantsPersistent: scope === "persistent" || scope === "live_and_persistent"
  readonly property bool wantsLive: scope === "live" || scope === "live_and_persistent"
  readonly property bool scopeEligible: (scope === "persistent" && phw.canEditPersistent) || (scope === "live" && lhw.canEditLive)
  readonly property string vcpuBlocked: {
    if (!scopeEligible) return ""
    if ((wantsPersistent && phw.hasVcpusList === true) || (wantsLive && lhw.hasVcpusList === true)) return "vcpus_list"
    if (wantsLive && lhw.canEditLiveVcpus !== true) return "live_vcpu_blocked"
    return ""
  }
  readonly property string ramBlocked: {
    if (!scopeEligible) return ""
    if (wantsLive && lhw.canEditLiveMemory !== true) return String(lhw.liveMemoryBlockedReason || "no_balloon")
    return ""
  }
  readonly property bool vcpuEnabled: scopeEligible && vcpuBlocked === ""
  readonly property bool ramEnabled: scopeEligible && ramBlocked === ""

  Component.onCompleted: {
    // Persistent scope with hasVcpusList: vcpuInput disabled, ramInput enabled
    var persVcpu = vcpuEnabled
    var persRam = ramEnabled

    // Live scope with no memballoon: vcpuInput enabled, ramInput disabled
    scope = "live"
    var liveVcpu = vcpuEnabled
    var liveRam = ramEnabled

    console.log("QML_P321_JSON:" + JSON.stringify({
      persVcpu: persVcpu,
      persRam: persRam,
      liveVcpu: liveVcpu,
      liveRam: liveRam
    }))
    Qt.quit()
  }
}
"""
        env = os.environ.copy()
        env["QT_QPA_PLATFORM"] = "offscreen"
        env["QT_FORCE_STDERR_LOGGING"] = "1"
        with tempfile.NamedTemporaryFile("w", suffix=".qml", delete=False, encoding="utf-8") as tmp:
            tmp.write(qml_harness)
            tmp_path = Path(tmp.name)
        try:
            proc = subprocess.run([qml6, str(tmp_path)], capture_output=True, text=True, timeout=15, env=env)
        finally:
            tmp_path.unlink(missing_ok=True)

        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        line = next((l for l in combined.splitlines() if "QML_P321_JSON:" in l), None)
        self.assertIsNotNone(line, msg=combined)
        res = json.loads(line.split("QML_P321_JSON:", 1)[1])
        self.assertFalse(res["persVcpu"])
        self.assertTrue(res["persRam"])
        self.assertTrue(res["liveVcpu"])
        self.assertFalse(res["liveRam"])

    # ---- Phase 3.2.2 Regression Tests ----

    def test_post_define_state_query_failure_preserves_persistent_result(self) -> None:
        u = str(uuid_mod.uuid4())
        xml = f"""
<domain type='test'>
  <name>hw-statefail-vm</name>
  <uuid>{u}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        dom = self.conn.defineXML(xml)
        self._created.append("hw-statefail-vm")
        dom.create()
        cfg_fp = compute_config_fingerprint(u, read_inactive_domain_xml(dom, libvirt))
        live_fp = compute_config_fingerprint(u, dom.XMLDesc(0))

        orig_define = xml_mod._define_xml_validated
        defined_flag = {"done": False}
        real_lookup = hw_mod._lookup_domain_by_uuid

        def _wrapped_define(c: Any, x: str, lv: Any) -> Any:
            r = orig_define(c, x, lv)
            defined_flag["done"] = True
            return r

        class _StateFailAfterDefineDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def state(self) -> list[int]:
                if defined_flag["done"]:
                    raise RuntimeError("transient state query failure after defineXML")
                return self._inner.state()

        with (
            mock.patch.object(xml_mod, "_define_xml_validated", side_effect=_wrapped_define),
            mock.patch.object(
                hw_mod,
                "_lookup_domain_by_uuid",
                side_effect=lambda c, uid, lv: _StateFailAfterDefineDom(real_lookup(c, uid, lv)),
            ),
        ):
            res = hw_mod.set_hardware(
                TEST_URI,
                u,
                scope="live_and_persistent",
                vcpus=3,
                memory_mib=1536,
                expected_config_fingerprint=cfg_fp,
                expected_live_fingerprint=live_fp,
            )

        self.assertEqual(res["outcome"], "partial")
        self.assertTrue(res["reconciliationRequired"])
        self.assertEqual(res["persistent"], {"vcpus": "applied", "memory": "applied"})
        self.assertEqual(res["live"], {"vcpus": "failed", "memory": "failed"})

    def test_final_verification_detects_vcpu_drift_shutdown_and_kib_precision(self) -> None:
        # Case A: Concurrent external vCPU change (3 -> 4) during live RAM application
        u1 = str(uuid_mod.uuid4())
        xml1 = f"""
<domain type='test'>
  <name>hw-vcpu-drift-vm</name>
  <uuid>{u1}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        d1 = self.conn.defineXML(xml1)
        self._created.append("hw-vcpu-drift-vm")
        d1.create()
        live_fp1 = compute_config_fingerprint(u1, d1.XMLDesc(0))
        real_lookup = hw_mod._lookup_domain_by_uuid

        class _VcpuDriftDuringRamDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def setMemoryFlags(self, kib: int, flags: int) -> None:
                self._inner.setMemoryFlags(kib, flags)
                # External client changes vCPUs 3 -> 4 during RAM update!
                self._inner.setVcpusFlags(4, libvirt.VIR_DOMAIN_AFFECT_LIVE)

        with mock.patch.object(
            hw_mod,
            "_lookup_domain_by_uuid",
            side_effect=lambda c, uid, lv: _VcpuDriftDuringRamDom(real_lookup(c, uid, lv)),
        ):
            r_drift = hw_mod.set_hardware(
                TEST_URI,
                u1,
                scope="live",
                vcpus=3,
                memory_mib=1536,
                expected_live_fingerprint=live_fp1,
            )

        self.assertEqual(r_drift["outcome"], "partial")
        self.assertTrue(r_drift["reconciliationRequired"])
        self.assertEqual(r_drift["live"]["vcpus"], "drifted")
        self.assertEqual(r_drift["live"]["memory"], "applied")
        self.assertEqual(r_drift["actual"]["live"]["vcpusCurrent"], 4)
        self.assertTrue(any(e["code"] == "CONFIG_CHANGED" and e["resource"] == "vcpus" for e in r_drift["errors"]))

        # Case B: VM shuts down during combined RAM application -> inactive XML MUST NOT satisfy live check!
        u2 = str(uuid_mod.uuid4())
        xml2 = f"""
<domain type='test'>
  <name>hw-shutdown-mid-vm</name>
  <uuid>{u2}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        d2 = self.conn.defineXML(xml2)
        self._created.append("hw-shutdown-mid-vm")
        d2.create()
        cfg_fp2 = compute_config_fingerprint(u2, read_inactive_domain_xml(d2, libvirt))
        live_fp2 = compute_config_fingerprint(u2, d2.XMLDesc(0))

        class _ShutdownDuringLiveRamDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def setMemoryFlags(self, _kib: int, _flags: int) -> None:
                # VM shuts down immediately after live request accepted; XMLDesc(0) now returns inactive XML (1536 MiB)
                self._inner.destroy()

        with (
            mock.patch.object(hw_mod, "LIVE_VERIFY_POLL_SECONDS", 0.0),
            mock.patch.object(
                hw_mod,
                "_lookup_domain_by_uuid",
                side_effect=lambda c, uid, lv: _ShutdownDuringLiveRamDom(real_lookup(c, uid, lv)),
            ),
        ):
            r_shut = hw_mod.set_hardware(
                TEST_URI,
                u2,
                scope="live_and_persistent",
                memory_mib=1536,
                expected_config_fingerprint=cfg_fp2,
                expected_live_fingerprint=live_fp2,
            )

        self.assertEqual(r_shut["outcome"], "partial")
        self.assertTrue(r_shut["reconciliationRequired"])
        self.assertEqual(r_shut["persistent"]["memory"], "applied")
        self.assertEqual(r_shut["live"]["memory"], "unverified")
        self.assertIsNone(r_shut["actual"]["live"])
        self.assertTrue(any(e["code"] == "LIVE_STATE_LOST" for e in r_shut["errors"]))

        # Case C: KiB precision -> requested 1536 MiB (1572864 KiB), observed 1536.5 MiB (1573376 KiB)
        # MUST NOT be falsely promoted to "applied"!
        u3 = str(uuid_mod.uuid4())
        xml3 = f"""
<domain type='test'>
  <name>hw-kib-precision-vm</name>
  <uuid>{u3}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        d3 = self.conn.defineXML(xml3)
        self._created.append("hw-kib-precision-vm")
        d3.create()
        live_fp3 = compute_config_fingerprint(u3, d3.XMLDesc(0))

        class _HalfMibLiveDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def setMemoryFlags(self, _kib: int, flags: int) -> None:
                # Set 1536.5 MiB = 1573376 KiB instead of 1536 MiB = 1572864 KiB
                self._inner.setMemoryFlags(1573376, flags)

        with (
            mock.patch.object(hw_mod, "LIVE_VERIFY_POLL_SECONDS", 0.0),
            mock.patch.object(
                hw_mod,
                "_lookup_domain_by_uuid",
                side_effect=lambda c, uid, lv: _HalfMibLiveDom(real_lookup(c, uid, lv)),
            ),
        ):
            r_kib = hw_mod.set_hardware(
                TEST_URI,
                u3,
                scope="live",
                memory_mib=1536,
                expected_live_fingerprint=live_fp3,
            )

        self.assertEqual(r_kib["outcome"], "unverified")
        self.assertTrue(r_kib["reconciliationRequired"])
        self.assertEqual(r_kib["live"]["memory"], "pending")
        self.assertEqual(r_kib["actual"]["live"]["memoryCurrentKiB"], 1573376)

    def test_qt6_production_vm_details_component_bindings_directly(self) -> None:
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
            driver_path = stub_root / "test_prod_vmdetails.qml"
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

  function findByObj(rootItem, predicate) {{
    if (!rootItem) return null
    if (predicate(rootItem)) return rootItem
    var kids = rootItem.children || []
    for (var i = 0; i < kids.length; i++) {{
      var hit = findByObj(kids[i], predicate)
      if (hit) return hit
    }}
    return null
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
    hardwareReconcileInfo: null
    domainUuid: "550e8400-e29b-41d4-a716-446655440000"
    domainName: "prod-test-vm"
  }}

  Component.onCompleted: {{
    var fpA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    var fpB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    var liveFpA = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

    // Find the REAL production TextInput elements inside VmDetails.qml
    var vcpuIn = findByObj(prodDetails, function(o) {{ return o.maximumLength === 4 && o.validator !== undefined }})
    var ramIn = findByObj(prodDetails, function(o) {{ return o.maximumLength === 8 && o.validator !== undefined }})

    // 1. Explicit <vcpus> list on split-vCPU guest: vcpuInput MUST be disabled, ramInput enabled
    prodDetails.detailsData = {{
      uuid: prodDetails.domainUuid,
      name: "prod-test-vm",
      state: "running",
      persistent: true,
      autostart: false,
      vcpus: 2,
      currentMemoryMiB: 1024,
      maxMemoryMiB: 1024,
      firmware: "bios",
      tpm: {{ present: false }},
      disks: [],
      interfaces: [],
      ipStatus: "unavailable",
      ipAddresses: [],
      persistentHardware: {{
        configFingerprint: fpA,
        canEditPersistent: true,
        vcpusCurrent: 2,
        vcpusMax: 4,
        hasSplitVcpus: true,
        hasVcpusList: true,
        hasCustomTopology: false,
        memoryCurrentMiB: 1024,
        memoryMaxMiB: 1024,
        hasSplitMemory: false,
        hostMaxVcpus: 16,
        hostTotalMemoryMiB: 32768
      }},
      liveHardware: {{
        isActive: true,
        liveFingerprint: liveFpA,
        canEditLive: true,
        canEditLiveVcpus: true,
        canEditLiveMemory: false,
        liveMemoryBlockedReason: "memballoon none",
        vcpusLiveCurrent: 2,
        vcpusLiveMax: 4,
        memoryLiveCurrentKiB: 1048576,
        memoryLiveCurrentMiB: 1024,
        memoryLiveMaxMiB: 2048,
        hasVcpusList: false,
        hostMaxVcpus: 16,
        hostTotalMemoryMiB: 32768
      }}
    }}

    var vcpuDisabledOnList = vcpuIn && !vcpuIn.enabled
    var ramEnabledOnList = ramIn && ramIn.enabled

    // 2. Switch real production VmDetails scope to "live" where balloon is disabled -> ramInput disabled, vcpuInput enabled
    prodDetails.hwScope = "live"
    prodDetails._syncHardwareInputs(true)
    var liveVcpuEnabled = vcpuIn && vcpuIn.enabled
    var liveRamDisabled = ramIn && !ramIn.enabled

    // 3. Activate pending convergence lock -> BOTH production inputs MUST be disabled
    prodDetails.hardwareReconcileInfo = {{ mode: "convergence", phase: "pending", pendingLiveMemKiB: 1572864 }}
    var lockedVcpuDisabled = vcpuIn && !vcpuIn.enabled
    var lockedRamDisabled = ramIn && !ramIn.enabled
    var isConverging = prodDetails.hardwareConverging

    // 4. Transition to unresolved deadline -> hardwareUnresolved true, still locked
    prodDetails.hardwareReconcileInfo = {{ mode: "convergence", phase: "unresolved", pendingLiveMemKiB: 1572864 }}
    var isUnresolved = prodDetails.hardwareUnresolved
    var unresolvedStillLocked = vcpuIn && !vcpuIn.enabled

    // 5. Clear lock, switch back to persistent, edit RAM, then inject external fpB -> drift detected
    prodDetails.hardwareReconcileInfo = null
    prodDetails.hwScope = "persistent"
    prodDetails._syncHardwareInputs(true)
    ramIn.text = "2048"
    var nextData = Object.assign({{}}, prodDetails.detailsData, {{
      persistentHardware: Object.assign({{}}, prodDetails.detailsData.persistentHardware, {{ configFingerprint: fpB, memoryCurrentMiB: 1536, memoryMaxMiB: 1536 }})
    }})
    prodDetails.detailsData = nextData
    var syncedFpKeptOnDrift = prodDetails._syncedHwFp === fpA

    console.log("QML_PROD_VM_DETAILS:" + JSON.stringify({{
      foundInputs: !!(vcpuIn && ramIn),
      vcpuDisabledOnList: vcpuDisabledOnList,
      ramEnabledOnList: ramEnabledOnList,
      liveVcpuEnabled: liveVcpuEnabled,
      liveRamDisabled: liveRamDisabled,
      lockedVcpuDisabled: lockedVcpuDisabled,
      lockedRamDisabled: lockedRamDisabled,
      isConverging: isConverging,
      isUnresolved: isUnresolved,
      unresolvedStillLocked: unresolvedStillLocked,
      syncedFpKeptOnDrift: syncedFpKeptOnDrift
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

        self.assertEqual(proc.returncode, 0, msg=f"qml6 failed:\nstdout={proc.stdout}\nstderr={proc.stderr}")
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        line = next((l for l in combined.splitlines() if "QML_PROD_VM_DETAILS:" in l), None)
        self.assertIsNotNone(line, msg=combined)
        res = json.loads(line.split("QML_PROD_VM_DETAILS:", 1)[1])
        for k, v in res.items():
            self.assertTrue(v, msg=f"Production VmDetails assertion failed for {k}: {res}")

    def test_phase71_runtime_restart_midread_shutdown_and_concurrent_undefine(self) -> None:
        real_lookup = hw_mod._lookup_domain_by_uuid

        # Case A: VM shuts down & restarts during live verification (runtime ID changes 2 -> 3 and new instance
        # inherits the requested persistent RAM). Must NOT report outcome="applied" or reconciliationRequired=False!
        u1 = str(uuid_mod.uuid4())
        xml1 = f"""
<domain type='test'>
  <name>hw-p71-restart-vm</name>
  <uuid>{u1}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        d1 = self.conn.defineXML(xml1)
        self._created.append("hw-p71-restart-vm")
        d1.create()
        cfg_fp1 = compute_config_fingerprint(u1, read_inactive_domain_xml(d1, libvirt))
        live_fp1 = compute_config_fingerprint(u1, d1.XMLDesc(0))

        class _RestartDuringLiveMemDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def setMemoryFlags(self, _kib: int, _flags: int) -> None:
                # Stop and restart VM -> runtime ID increments, and restarted instance inherits 1536 MiB persistent RAM!
                self._inner.destroy()
                self._inner.create()

        with (
            mock.patch.object(hw_mod, "LIVE_VERIFY_POLL_SECONDS", 0.0),
            mock.patch.object(
                hw_mod,
                "_lookup_domain_by_uuid",
                side_effect=lambda c, uid, lv: _RestartDuringLiveMemDom(real_lookup(c, uid, lv)),
            ),
        ):
            r_restart = hw_mod.set_hardware(
                TEST_URI,
                u1,
                scope="live_and_persistent",
                memory_mib=1536,
                expected_config_fingerprint=cfg_fp1,
                expected_live_fingerprint=live_fp1,
            )

        self.assertEqual(r_restart["outcome"], "partial")
        self.assertTrue(r_restart["reconciliationRequired"])
        self.assertEqual(r_restart["persistent"]["memory"], "applied")
        self.assertEqual(r_restart["live"]["memory"], "unverified")
        self.assertIsNone(r_restart["liveFingerprint"])
        self.assertTrue(any(e["code"] == "LIVE_STATE_LOST" for e in r_restart["errors"]))

        # Case B: VM shuts down AFTER the pre-XMLDesc running check, right inside XMLDesc(0) ->
        # inactive XML must NOT satisfy live verification!
        u2 = str(uuid_mod.uuid4())
        xml2 = f"""
<domain type='test'>
  <name>hw-p71-midread-vm</name>
  <uuid>{u2}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        d2 = self.conn.defineXML(xml2)
        self._created.append("hw-p71-midread-vm")
        d2.create()
        cfg_fp2 = compute_config_fingerprint(u2, read_inactive_domain_xml(d2, libvirt))
        live_fp2 = compute_config_fingerprint(u2, d2.XMLDesc(0))

        class _ShutdownInsideXmlDescDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner
                self._mem_called = False
                self._destroyed = False

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def setMemoryFlags(self, _kib: int, _flags: int) -> None:
                self._mem_called = True

            def XMLDesc(self, flags: int) -> str:
                if flags == 0 and self._mem_called and not self._destroyed:
                    self._destroyed = True
                    # Destroy right before returning XMLDesc(0) -> XMLDesc(0) returns inactive XML (1536 MiB)!
                    self._inner.destroy()
                return self._inner.XMLDesc(flags)

        with (
            mock.patch.object(hw_mod, "LIVE_VERIFY_POLL_SECONDS", 0.0),
            mock.patch.object(
                hw_mod,
                "_lookup_domain_by_uuid",
                side_effect=lambda c, uid, lv: _ShutdownInsideXmlDescDom(real_lookup(c, uid, lv)),
            ),
        ):
            r_mid = hw_mod.set_hardware(
                TEST_URI,
                u2,
                scope="live_and_persistent",
                memory_mib=1536,
                expected_config_fingerprint=cfg_fp2,
                expected_live_fingerprint=live_fp2,
            )

        self.assertEqual(r_mid["outcome"], "partial")
        self.assertTrue(r_mid["reconciliationRequired"])
        self.assertEqual(r_mid["live"]["memory"], "unverified")
        self.assertTrue(any(e["code"] == "LIVE_STATE_LOST" for e in r_mid["errors"]))

        # Case C: Concurrent undefine during combined update -> persistent downgraded to unverified,
        # configFingerprint cleared, reconciliationRequired=True!
        u3 = str(uuid_mod.uuid4())
        xml3 = f"""
<domain type='test'>
  <name>hw-p71-undefine-vm</name>
  <uuid>{u3}</uuid>
  <memory unit='KiB'>2097152</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static' current='2'>4</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
</domain>
""".strip()
        d3 = self.conn.defineXML(xml3)
        self._created.append("hw-p71-undefine-vm")
        d3.create()
        cfg_fp3 = compute_config_fingerprint(u3, read_inactive_domain_xml(d3, libvirt))
        live_fp3 = compute_config_fingerprint(u3, d3.XMLDesc(0))

        class _UndefineDuringLiveMemDom:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def setMemoryFlags(self, kib: int, flags: int) -> None:
                self._inner.setMemoryFlags(kib, flags)
                # Another client undefines the running domain -> becomes transient!
                self._inner.undefine()

        with (
            mock.patch.object(hw_mod, "LIVE_VERIFY_POLL_SECONDS", 0.0),
            mock.patch.object(
                hw_mod,
                "_lookup_domain_by_uuid",
                side_effect=lambda c, uid, lv: _UndefineDuringLiveMemDom(real_lookup(c, uid, lv)),
            ),
        ):
            r_undef = hw_mod.set_hardware(
                TEST_URI,
                u3,
                scope="live_and_persistent",
                memory_mib=1536,
                expected_config_fingerprint=cfg_fp3,
                expected_live_fingerprint=live_fp3,
            )

        self.assertEqual(r_undef["outcome"], "partial")
        self.assertTrue(r_undef["reconciliationRequired"])
        self.assertEqual(r_undef["persistent"]["memory"], "unverified")
        self.assertEqual(r_undef["live"]["memory"], "applied")
        self.assertIsNone(r_undef["actual"]["persistent"])
        self.assertIsNone(r_undef["configFingerprint"])
        self.assertTrue(any(e["code"] == "PERSISTENT_STATE_LOST" for e in r_undef["errors"]))


if __name__ == "__main__":
    unittest.main()
