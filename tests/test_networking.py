"""Phase 3.4 per-VM networking discovery, MAC-targeted XML mutations, live/partial scopes, and Qt 6 UI tests."""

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

from backend import networking as net_mod
from backend.main import handle_request
from backend.validation import BackendError, TEST_URI
from backend.xml_config import (
    _canonicalize_element,
    compute_config_fingerprint,
    find_interface_element,
    read_inactive_domain_xml,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_fake_sys_class_net(base_dir: Path, bridges: dict[str, str], extra_non_bridges: list[str] | None = None) -> str:
    """Create a synthetic /sys/class/net hierarchy for deterministic bridge discovery tests."""
    net_dir = base_dir / "sys_class_net"
    net_dir.mkdir(parents=True, exist_ok=True)
    # Loopback and normal NICs (no bridge/ subdir)
    (net_dir / "lo").mkdir()
    for nic in extra_non_bridges or ["eth0", "wlan0"]:
        d = net_dir / nic
        d.mkdir()
        (d / "operstate").write_text("up\n", encoding="utf-8")
    for bname, state in bridges.items():
        d = net_dir / bname
        (d / "bridge").mkdir(parents=True)
        (d / "operstate").write_text(f"{state}\n", encoding="utf-8")
    return str(net_dir)


class PerVmNetworkingTests(unittest.TestCase):
    def setUp(self) -> None:
        libvirt.registerErrorHandler(lambda _ctx, _err: None, None)
        self.conn = libvirt.open(TEST_URI)
        self._created_doms: list[str] = []
        self._created_nets: list[str] = []

    def tearDown(self) -> None:
        for name in reversed(self._created_doms):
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
        for net_name in reversed(self._created_nets):
            try:
                net = self.conn.networkLookupByName(net_name)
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

    def _define_network(self, name: str, *, bridge: str, active: bool = True, forward_mode: str | None = "nat") -> Any:
        fwd_xml = f"<forward mode='{forward_mode}'/>" if forward_mode else ""
        ip_xml = "<ip address='192.168.199.1' netmask='255.255.255.0'/>" if forward_mode == "nat" else ""
        br_attrs = f"name='{bridge}'" if forward_mode == "bridge" else f"name='{bridge}' stp='on' delay='0'"
        xml = f"""
<network>
  <name>{name}</name>
  {fwd_xml}
  <bridge {br_attrs}/>
  {ip_xml}
</network>
""".strip()
        net = self.conn.networkDefineXML(xml)
        self._created_nets.append(name)
        if active:
            net.create()
        return net

    def _define_multi_nic_vm(self, name: str, *, active: bool = False) -> tuple[str, Any]:
        dom_uuid = str(uuid_mod.uuid4())
        xml = f"""
<domain type='test'>
  <name>{name}</name>
  <uuid>{dom_uuid}</uuid>
  <memory unit='MiB'>1024</memory>
  <currentMemory unit='MiB'>1024</currentMemory>
  <vcpu>2</vcpu>
  <os>
    <type arch='x86_64'>hvm</type>
    <loader readonly='yes' type='pflash'>/usr/share/edk2/x64/OVMF_CODE.4m.fd</loader>
    <nvram>/var/lib/libvirt/qemu/nvram/{name}_VARS.fd</nvram>
  </os>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/{name}.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:aa:00:01'/>
      <source network='default'/>
      <model type='virtio'/>
      <driver name='vhost' queues='4'/>
      <bandwidth>
        <inbound average='1000' peak='2000'/>
        <outbound average='500'/>
      </bandwidth>
      <mtu size='9000'/>
      <address type='pci' domain='0x0000' bus='0x01' slot='0x00' function='0x0'/>
    </interface>
    <interface type='bridge'>
      <mac address='52:54:00:aa:00:02'/>
      <source bridge='br0'/>
      <model type='e1000e'/>
    </interface>
    <interface type='user'>
      <mac address='52:54:00:aa:00:03'/>
      <model type='virtio'/>
    </interface>
    <tpm model='tpm-crb'>
      <backend type='emulator' version='2.0'/>
    </tpm>
  </devices>
</domain>
""".strip()
        dom = self.conn.defineXML(xml)
        self._created_doms.append(name)
        if active:
            dom.create()
        return dom_uuid, dom

    def test_dynamic_network_and_bridge_discovery_excludes_libvirt_managed_bridges(self) -> None:
        self._define_network("lab-isolated", bridge="virbr99", active=False, forward_mode=None)
        with tempfile.TemporaryDirectory() as td:
            sys_net = _make_fake_sys_class_net(
                Path(td),
                bridges={"virbr0": "up", "virbr99": "down", "br0": "up", "br-lab": "down"},
            )
            opts = net_mod.discover_network_options(self.conn, libvirt, sys_class_net=sys_net)

        net_names = [n["name"] for n in opts["networks"]]
        self.assertEqual(net_names[0], "default")
        self.assertIn("lab-isolated", net_names)
        lab_net = next(n for n in opts["networks"] if n["name"] == "lab-isolated")
        self.assertFalse(lab_net["active"])
        self.assertEqual(lab_net["forwardMode"], "isolated")

        bridge_names = [b["name"] for b in opts["bridges"]]
        self.assertEqual(bridge_names, ["br-lab", "br0"])
        self.assertNotIn("virbr0", bridge_names)
        self.assertNotIn("virbr99", bridge_names)
        self.assertIn("virbr0", opts["libvirtManagedBridges"])

        # Attempting to select libvirt-managed bridge as raw host bridge raises BRIDGE_MANAGED_BY_LIBVIRT
        with self.assertRaises(BackendError) as ctx_mgr:
            net_mod._validate_target_source(opts, "bridge", "virbr0", require_active_network=False)
        self.assertEqual(ctx_mgr.exception.code, "BRIDGE_MANAGED_BY_LIBVIRT")

        # Unknown network/bridge rejected
        with self.assertRaises(BackendError) as ctx_net:
            net_mod._validate_target_source(opts, "network", "no-such-net", require_active_network=False)
        self.assertEqual(ctx_net.exception.code, "NETWORK_NOT_FOUND")
        with self.assertRaises(BackendError) as ctx_br:
            net_mod._validate_target_source(opts, "bridge", "no-such-br", require_active_network=False)
        self.assertEqual(ctx_br.exception.code, "BRIDGE_NOT_FOUND")

    def test_persistent_mac_targeted_switch_preserves_model_pci_bandwidth_and_siblings(self) -> None:
        self._define_network("lab-nat", bridge="virbr50", active=True, forward_mode="nat")
        dom_uuid, dom = self._define_multi_nic_vm("net-persist-vm", active=False)

        with tempfile.TemporaryDirectory() as td:
            sys_net = _make_fake_sys_class_net(Path(td), bridges={"virbr0": "up", "br0": "up"})

            before_xml = read_inactive_domain_xml(dom, libvirt)
            before_root = ET.fromstring(before_xml)
            nic1_before = find_interface_element(before_root, "52:54:00:aa:00:01")
            nic2_before = _canonicalize_element(find_interface_element(before_root, "52:54:00:aa:00:02"))
            nic3_before = _canonicalize_element(find_interface_element(before_root, "52:54:00:aa:00:03"))
            preserved_before = net_mod._canonical_interface_preserved_parts(nic1_before)
            cfg_fp = compute_config_fingerprint(dom_uuid, before_xml)

            # 1. Switch nic1 (network:default -> bridge:br0)
            res1 = net_mod.set_domain_interface_network(
                TEST_URI,
                dom_uuid,
                mac="52:54:00:AA:00:01",  # verify case-insensitive MAC normalization
                scope="persistent",
                new_type="bridge",
                new_source="br0",
                expected_config_fingerprint=cfg_fp,
                sys_class_net=sys_net,
            )
            self.assertEqual(res1["outcome"], "applied")
            self.assertEqual(res1["persistent"], "applied")
            self.assertEqual(res1["live"], "skipped")
            self.assertEqual(res1["actual"]["persistent"]["type"], "bridge")
            self.assertEqual(res1["actual"]["persistent"]["source"], "br0")

            after1_xml = read_inactive_domain_xml(dom, libvirt)
            after1_root = ET.fromstring(after1_xml)
            nic1_after = find_interface_element(after1_root, "52:54:00:aa:00:01")
            self.assertEqual(nic1_after.attrib["type"], "bridge")
            self.assertEqual(nic1_after.find("source").attrib, {"bridge": "br0"})
            # Model, bandwidth, driver, MTU, PCI address, siblings, UEFI/TPM all preserved verbatim!
            self.assertEqual(net_mod._canonical_interface_preserved_parts(nic1_after), preserved_before)
            self.assertEqual(_canonicalize_element(find_interface_element(after1_root, "52:54:00:aa:00:02")), nic2_before)
            self.assertEqual(_canonicalize_element(find_interface_element(after1_root, "52:54:00:aa:00:03")), nic3_before)
            self.assertIsNotNone(after1_root.find("./devices/tpm"))
            self.assertIsNotNone(after1_root.find("./os/nvram"))

            # 2. Switch nic1 back (bridge:br0 -> network:lab-nat)
            res2 = net_mod.set_domain_interface_network(
                TEST_URI,
                dom_uuid,
                mac="52:54:00:aa:00:01",
                scope="persistent",
                new_type="network",
                new_source="lab-nat",
                expected_config_fingerprint=res1["configFingerprint"],
                sys_class_net=sys_net,
            )
            self.assertEqual(res2["outcome"], "applied")
            after2_root = ET.fromstring(read_inactive_domain_xml(dom, libvirt))
            nic1_after2 = find_interface_element(after2_root, "52:54:00:aa:00:01")
            self.assertEqual(nic1_after2.attrib["type"], "network")
            self.assertEqual(nic1_after2.find("source").attrib, {"network": "lab-nat"})
            self.assertEqual(net_mod._canonical_interface_preserved_parts(nic1_after2), preserved_before)

            # 3. Unsupported interface type ('user' on nic3) rejected cleanly
            with self.assertRaises(BackendError) as ctx_user:
                net_mod.set_domain_interface_network(
                    TEST_URI,
                    dom_uuid,
                    mac="52:54:00:aa:00:03",
                    scope="persistent",
                    new_type="network",
                    new_source="default",
                    expected_config_fingerprint=res2["configFingerprint"],
                    sys_class_net=sys_net,
                )
            self.assertEqual(ctx_user.exception.code, "UNSUPPORTED_INTERFACE_TYPE")

            # 4. Interface with <virtualport> rejected so OVS/802.1Qbg policy is never silently stripped
            vp_uuid = str(uuid_mod.uuid4())
            vp_xml = f"""
<domain type='test'>
  <name>net-vp-vm</name><uuid>{vp_uuid}</uuid>
  <memory unit='MiB'>512</memory><vcpu>1</vcpu>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <interface type='bridge'>
      <mac address='52:54:00:bb:00:01'/>
      <source bridge='br0'/>
      <virtualport type='openvswitch'/>
      <model type='virtio'/>
    </interface>
  </devices>
</domain>
""".strip()
            vp_dom = self.conn.defineXML(vp_xml)
            self._created_doms.append("net-vp-vm")
            vp_fp = compute_config_fingerprint(vp_uuid, read_inactive_domain_xml(vp_dom, libvirt))
            with self.assertRaises(BackendError) as ctx_vp:
                net_mod.set_domain_interface_network(
                    TEST_URI,
                    vp_uuid,
                    mac="52:54:00:bb:00:01",
                    scope="persistent",
                    new_type="network",
                    new_source="default",
                    expected_config_fingerprint=vp_fp,
                    sys_class_net=sys_net,
                )
            self.assertEqual(ctx_vp.exception.code, "UNSUPPORTED_INTERFACE_CONFIG")

    def test_persistent_managed_save_and_config_drift_protection(self) -> None:
        dom_uuid, dom = self._define_multi_nic_vm("net-guard-vm", active=False)
        with tempfile.TemporaryDirectory() as td:
            sys_net = _make_fake_sys_class_net(Path(td), bridges={"virbr0": "up", "br0": "up"})
            orig_xml = read_inactive_domain_xml(dom, libvirt)
            cfg_fp = compute_config_fingerprint(dom_uuid, orig_xml)

            # 1. Stale configFingerprint rejected with CONFIG_CHANGED
            with self.assertRaises(BackendError) as ctx_drift:
                net_mod.set_domain_interface_network(
                    TEST_URI,
                    dom_uuid,
                    mac="52:54:00:aa:00:01",
                    scope="persistent",
                    new_type="bridge",
                    new_source="br0",
                    expected_config_fingerprint="0" * 64,
                    sys_class_net=sys_net,
                )
            self.assertEqual(ctx_drift.exception.code, "CONFIG_CHANGED")

            # 2. Managed-save state blocks persistent network edits
            dom.create()
            dom.managedSave(0)
            with self.assertRaises(BackendError) as ctx_ms:
                net_mod.set_domain_interface_network(
                    TEST_URI,
                    dom_uuid,
                    mac="52:54:00:aa:00:01",
                    scope="persistent",
                    new_type="bridge",
                    new_source="br0",
                    expected_config_fingerprint=cfg_fp,
                    sys_class_net=sys_net,
                )
            self.assertEqual(ctx_ms.exception.code, "HAS_MANAGED_SAVE")
            self.assertEqual(read_inactive_domain_xml(dom, libvirt), orig_xml)

    def test_live_and_combined_scopes_partial_success_and_connectivity_warning(self) -> None:
        self._define_network("inactive-net", bridge="virbr66", active=False, forward_mode=None)
        dom_uuid, dom = self._define_multi_nic_vm("net-live-vm", active=True)

        with tempfile.TemporaryDirectory() as td:
            sys_net = _make_fake_sys_class_net(Path(td), bridges={"virbr0": "up", "br0": "up", "br-down": "down"})

            # 1. Plan inspection for live scope warns about guest connectivity interruption
            plan_live = net_mod.inspect_interface_network_plan(
                TEST_URI,
                dom_uuid,
                mac="52:54:00:aa:00:01",
                scope="live",
                new_type="bridge",
                new_source="br0",
                sys_class_net=sys_net,
            )
            self.assertTrue(plan_live["canProceed"])
            self.assertTrue(plan_live["interruptsConnectivity"])
            self.assertTrue(any("interrupts active guest connections" in w.lower() for w in plan_live["warnings"]))

            # 2. Plan inspection for live scope targeting inactive network is blocked
            plan_inact_live = net_mod.inspect_interface_network_plan(
                TEST_URI,
                dom_uuid,
                mac="52:54:00:aa:00:01",
                scope="live",
                new_type="network",
                new_source="inactive-net",
                sys_class_net=sys_net,
            )
            self.assertFalse(plan_inact_live["canProceed"])
            self.assertTrue(any("inactive" in b.lower() for b in plan_inact_live["blockers"]))

            # 3. Persistent-only on running VM leaves live XML unchanged and marks effectiveOnNextBoot
            res_p_only = net_mod.set_domain_interface_network(
                TEST_URI,
                dom_uuid,
                mac="52:54:00:aa:00:01",
                scope="persistent",
                new_type="bridge",
                new_source="br0",
                expected_config_fingerprint=plan_live["configFingerprint"],
                sys_class_net=sys_net,
            )
            self.assertEqual(res_p_only["outcome"], "applied")
            self.assertEqual(res_p_only["persistent"], "applied")
            self.assertEqual(res_p_only["live"], "skipped")
            self.assertTrue(res_p_only["effectiveOnNextBoot"])
            self.assertEqual(res_p_only["actual"]["persistent"]["source"], "br0")
            self.assertEqual(res_p_only["actual"]["live"]["source"], "default")

            summary = net_mod.build_domain_network_summary(self.conn, dom, libvirt, sys_class_net=sys_net)
            nic1_sum = next(i for i in summary["interfaces"] if i["mac"] == "52:54:00:aa:00:01")
            self.assertTrue(nic1_sum["pendingNextBoot"])

            # Reset persistent back to default for combined partial-success test
            res_reset = net_mod.set_domain_interface_network(
                TEST_URI,
                dom_uuid,
                mac="52:54:00:aa:00:01",
                scope="persistent",
                new_type="network",
                new_source="default",
                expected_config_fingerprint=res_p_only["configFingerprint"],
                sys_class_net=sys_net,
            )
            self.assertEqual(res_reset["outcome"], "applied")

            # 4. Combined live_and_persistent on test:///default (where updateDeviceFlags raises
            #    VIR_ERR_OPERATION_UNSUPPORTED): persistent succeeds and is NOT rolled back!
            res_partial = net_mod.set_domain_interface_network(
                TEST_URI,
                dom_uuid,
                mac="52:54:00:aa:00:01",
                scope="live_and_persistent",
                new_type="bridge",
                new_source="br0",
                expected_config_fingerprint=res_reset["configFingerprint"],
                expected_live_fingerprint=res_reset["liveFingerprint"],
                sys_class_net=sys_net,
            )
            self.assertEqual(res_partial["outcome"], "partial")
            self.assertEqual(res_partial["persistent"], "applied")
            self.assertEqual(res_partial["live"], "failed")
            self.assertTrue(res_partial["reconciliationRequired"])
            self.assertEqual(res_partial["actual"]["persistent"]["source"], "br0")
            self.assertEqual(res_partial["actual"]["live"]["source"], "default")
            self.assertTrue(any(e["code"] == "LIVE_NETWORK_UNSUPPORTED" for e in res_partial["errors"]))

            # 5. Live-only failure raises structured LIVE_NETWORK_UNSUPPORTED with reconciliationRequired
            with self.assertRaises(BackendError) as ctx_live_err:
                net_mod.set_domain_interface_network(
                    TEST_URI,
                    dom_uuid,
                    mac="52:54:00:aa:00:01",
                    scope="live",
                    new_type="bridge",
                    new_source="br0",
                    expected_live_fingerprint=res_partial["liveFingerprint"],
                    sys_class_net=sys_net,
                )
            self.assertEqual(ctx_live_err.exception.code, "LIVE_NETWORK_UNSUPPORTED")
            self.assertTrue(ctx_live_err.exception.details["reconciliationRequired"])

            # 6. Simulated live-only success via mocked updateDeviceFlags leaves persistent XML unchanged!
            pers_xml_before_live = read_inactive_domain_xml(dom, libvirt)
            live_state_xml = {"xml": dom.XMLDesc(0)}
            real_open = net_mod.open_connection

            def _open_with_live_mock(uri: str, *, require_write: bool = False):
                c, st, err = real_open(uri, require_write=require_write)
                if c is None:
                    return c, st, err

                class _DomLiveProxy:
                    def __init__(self, inner: Any) -> None:
                        self._inner = inner

                    def __getattr__(self, item: str) -> Any:
                        return getattr(self._inner, item)

                    def XMLDesc(self, flags: int = 0) -> str:
                        if flags == 0:
                            return live_state_xml["xml"]
                        return self._inner.XMLDesc(flags)

                    def updateDeviceFlags(self, dev_xml: str, flags: int = 0) -> int:
                        dev_el = ET.fromstring(dev_xml)
                        mac_addr = dev_el.find("mac").attrib["address"].lower()
                        lroot = ET.fromstring(live_state_xml["xml"])
                        devs = lroot.find("devices")
                        for idx, child in enumerate(list(devs)):
                            if child.tag == "interface":
                                m = child.find("mac")
                                if m is not None and m.attrib.get("address", "").lower() == mac_addr:
                                    devs.remove(child)
                                    devs.insert(idx, dev_el)
                                    break
                        live_state_xml["xml"] = ET.tostring(lroot, encoding="unicode")
                        return 0

                class _ConnLiveProxy:
                    def __getattr__(self, item: str) -> Any:
                        return getattr(c, item)

                    def lookupByUUIDString(self, u: str) -> Any:
                        return _DomLiveProxy(c.lookupByUUIDString(u))

                return _ConnLiveProxy(), st, err

            with mock.patch.object(net_mod, "open_connection", side_effect=_open_with_live_mock):
                res_live_ok = net_mod.set_domain_interface_network(
                    TEST_URI,
                    dom_uuid,
                    mac="52:54:00:aa:00:01",
                    scope="live",
                    new_type="bridge",
                    new_source="br0",
                    expected_live_fingerprint=compute_config_fingerprint(dom_uuid, live_state_xml["xml"]),
                    sys_class_net=sys_net,
                )
            self.assertEqual(res_live_ok["outcome"], "applied")
            self.assertEqual(res_live_ok["persistent"], "skipped")
            self.assertEqual(res_live_ok["live"], "applied")
            self.assertEqual(res_live_ok["actual"]["live"]["type"], "bridge")
            self.assertEqual(res_live_ok["actual"]["live"]["source"], "br0")
            # Persistent XML stayed untouched
            self.assertEqual(read_inactive_domain_xml(dom, libvirt), pers_xml_before_live)

    def test_ipc_endpoints_network_options_and_inspect(self) -> None:
        dom_uuid, _dom = self._define_multi_nic_vm("net-ipc-vm", active=False)
        resp_opts = handle_request(
            {"action": "network_options", "params": {"uri": TEST_URI}},
            allow_test_uri=True,
        )
        self.assertTrue(resp_opts["ok"], msg=resp_opts)
        self.assertTrue(any(n["name"] == "default" for n in resp_opts["data"]["networks"]))

        resp_insp = handle_request(
            {
                "action": "domain_interface_network_inspect",
                "params": {
                    "uri": TEST_URI,
                    "uuid": dom_uuid,
                    "mac": "52:54:00:aa:00:01",
                    "scope": "persistent",
                    "type": "network",
                    "source": "default",
                },
            },
            allow_test_uri=True,
        )
        self.assertTrue(resp_insp["ok"], msg=resp_insp)
        self.assertTrue(resp_insp["data"]["canProceed"])
        self.assertFalse(resp_insp["data"]["changed"])

    def test_qt6_production_vm_details_nic_editor_bindings(self) -> None:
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
            driver_path = stub_root / "test_prod_net.qml"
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

  property var emittedArgs: null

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
    domainUuid: "550e8400-e29b-41d4-a716-446655440000"
    domainName: "net-ui-vm"
    onInterfaceNetworkApplyRequested: function(u, n, m, sc, nt, ns, cfp, lfp, curD, ic) {{
      emittedArgs = {{ u: u, m: m, sc: sc, nt: nt, ns: ns, cfp: cfp, lfp: lfp, ic: ic }}
    }}
  }}

  Component.onCompleted: {{
    var makeDetails = function(cfgFp, liveFp) {{
      return {{
        uuid: prodDetails.domainUuid,
        name: "net-ui-vm",
        state: "running",
        persistent: true,
        autostart: false,
        vcpus: 2,
        currentMemoryMiB: 2048,
        maxMemoryMiB: 2048,
        firmware: "bios",
        tpm: {{ present: false }},
        disks: [],
        interfaces: [{{ mac: "52:54:00:12:34:56", type: "network", source: "default", model: "virtio" }}],
        ipStatus: "unavailable",
        ipAddresses: [],
        persistentHardware: null,
        liveHardware: null,
        networkConfig: {{
          options: {{
            networks: [
              {{ name: "default", active: true, bridge: "virbr0", forwardMode: "nat" }},
              {{ name: "lab-off", active: false, bridge: "virbr1", forwardMode: "isolated" }}
            ],
            bridges: [
              {{ name: "br0", operstate: "up", up: true }},
              {{ name: "br-down", operstate: "down", up: false }}
            ],
            libvirtManagedBridges: ["virbr0", "virbr1"]
          }},
          persistent: true,
          state: "running",
          hasManagedSave: false,
          configFingerprint: cfgFp,
          liveFingerprint: liveFp,
          canEditPersistent: true,
          canEditLive: true,
          interfaces: [
            {{
              mac: "52:54:00:12:34:56",
              type: "network",
              source: "default",
              model: "virtio",
              editable: true,
              persistentType: "network",
              persistentSource: "default",
              persistentEditable: true,
              liveType: "network",
              liveSource: "default",
              liveEditable: true,
              pendingNextBoot: false
            }}
          ]
        }}
      }}
    }}

    prodDetails.detailsData = makeDetails("a".repeat(64), "b".repeat(64))
    prodDetails._openNetEditor(prodDetails.netInterfacesList[0])
    var defaultScope = prodDetails.editNetScope
    prodDetails._selectNetType("bridge")
    var selectedBridge = prodDetails.editNetSource
    var driftBefore = prodDetails.netExternalDrift

    // Simulate external config change while editor is open -> netExternalDrift MUST become true!
    prodDetails.detailsData = makeDetails("c".repeat(64), "b".repeat(64))
    var driftAfter = prodDetails.netExternalDrift

    // Reloading baseline clears drift
    prodDetails._openNetEditor(prodDetails.netInterfacesList[0])
    var driftAfterReload = prodDetails.netExternalDrift

    // Finding 7: Live scope on a DOWN bridge must display BOTH live connectivity warning AND down-bridge warning!
    prodDetails.editNetScope = "live"
    prodDetails._selectNetType("bridge")
    prodDetails.editNetSource = "br-down"
    var findNetWarn = function(node) {{
      if (!node) return ""
      if (node.netWarningText !== undefined) return String(node.netWarningText)
      var kids = node.children || []
      for (var ci = 0; ci < kids.length; ci++) {{
        var found = findNetWarn(kids[ci])
        if (found !== "") return found
      }}
      return ""
    }}
    var liveDownWarnText = findNetWarn(prodDetails)

    // Finding 6: Verified success closes editor cleanly BEFORE details refresh so netExternalDrift stays false!
    prodDetails.lastAppliedNetworkResult = {{
      uuid: prodDetails.domainUuid,
      mac: "52:54:00:12:34:56",
      outcome: "applied",
      configFingerprint: "d".repeat(64),
      liveFingerprint: "e".repeat(64),
      seq: 1
    }}
    prodDetails.detailsData = makeDetails("d".repeat(64), "e".repeat(64))
    var editorClosedAfterSuccess = (prodDetails.editNetMac === "")
    var driftAfterSuccess = prodDetails.netExternalDrift

    console.log("QML_NET_PROD:" + JSON.stringify({{
      defaultScope: defaultScope,
      selectedBridge: selectedBridge,
      driftBefore: driftBefore,
      driftAfter: driftAfter,
      driftAfterReload: driftAfterReload,
      liveDownWarnText: liveDownWarnText,
      editorClosedAfterSuccess: editorClosedAfterSuccess,
      driftAfterSuccess: driftAfterSuccess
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
        line = next((l for l in combined.splitlines() if "QML_NET_PROD:" in l), None)
        self.assertIsNotNone(line, msg=combined)
        res = json.loads(line.split("QML_NET_PROD:", 1)[1])
        self.assertEqual(res["defaultScope"], "persistent")
        self.assertEqual(res["selectedBridge"], "br0")
        self.assertFalse(res["driftBefore"])
        self.assertTrue(res["driftAfter"])
        self.assertFalse(res["driftAfterReload"])
        self.assertIn("details.nicLiveConnectivityWarn", res["liveDownWarnText"])
        self.assertIn("details.nicBridgeDownWarn", res["liveDownWarnText"])
        self.assertTrue(res["editorClosedAfterSuccess"])
        self.assertFalse(res["driftAfterSuccess"])

    def test_phase341_vm_restart_during_live_update_detected_via_fresh_lookup(self) -> None:
        dom_uuid, dom = self._define_multi_nic_vm("net-341-restart", active=True)
        with tempfile.TemporaryDirectory() as td:
            sys_net = _make_fake_sys_class_net(Path(td), bridges={"virbr0": "up", "br0": "up"})
            orig_cfg_fp = compute_config_fingerprint(dom_uuid, read_inactive_domain_xml(dom, libvirt))
            orig_live_fp = compute_config_fingerprint(dom_uuid, dom.XMLDesc(0))
            orig_id = int(dom.ID())

            real_open = net_mod.open_connection
            restarted = {"done": False}

            def _open_with_restart_during_update(uri: str, *, require_write: bool = False):
                c, st, err = real_open(uri, require_write=require_write)
                if c is None:
                    return c, st, err

                class _DomRestartProxy:
                    def __init__(self, inner: Any) -> None:
                        self._inner = inner

                    def __getattr__(self, item: str) -> Any:
                        return getattr(self._inner, item)

                    def updateDeviceFlags(self, _dev_xml: str, _flags: int = 0) -> int:
                        # Simulate VM restarting during updateDeviceFlags:
                        # old handle retains old ID, while fresh UUID lookup gets new ID!
                        if not restarted["done"]:
                            restarted["done"] = True
                            d_ext = c.lookupByUUIDString(dom_uuid)
                            d_ext.destroy()
                            d_ext.create()
                        return 0

                class _ConnRestartProxy:
                    def __getattr__(self, item: str) -> Any:
                        return getattr(c, item)

                    def lookupByUUIDString(self, u: str) -> Any:
                        return _DomRestartProxy(c.lookupByUUIDString(u))

                return _ConnRestartProxy(), st, err

            with mock.patch.object(net_mod, "open_connection", side_effect=_open_with_restart_during_update):
                res = net_mod.set_domain_interface_network(
                    TEST_URI,
                    dom_uuid,
                    mac="52:54:00:aa:00:01",
                    scope="live_and_persistent",
                    new_type="bridge",
                    new_source="br0",
                    expected_config_fingerprint=orig_cfg_fp,
                    expected_live_fingerprint=orig_live_fp,
                    sys_class_net=sys_net,
                )

            self.assertTrue(restarted["done"], msg=f"updateDeviceFlags not called: {res}")
            fresh_after = self.conn.lookupByUUIDString(dom_uuid)
            self.assertNotEqual(int(fresh_after.ID()), orig_id)
            self.assertEqual(res["outcome"], "partial")
            self.assertEqual(res["persistent"], "applied")
            self.assertEqual(res["live"], "unverified")
            self.assertTrue(res["reconciliationRequired"])
            self.assertTrue(any(e["code"] == "LIVE_STATE_LOST" for e in res["errors"]))

    def test_phase341_post_persistent_state_query_exception_preserves_partial_success(self) -> None:
        dom_uuid, dom = self._define_multi_nic_vm("net-341-exc", active=True)
        with tempfile.TemporaryDirectory() as td:
            sys_net = _make_fake_sys_class_net(Path(td), bridges={"virbr0": "up", "br0": "up"})
            orig_cfg_fp = compute_config_fingerprint(dom_uuid, read_inactive_domain_xml(dom, libvirt))
            orig_live_fp = compute_config_fingerprint(dom_uuid, dom.XMLDesc(0))

            real_state_name = net_mod._domain_state_name
            state_calls = {"n": 0}

            def _boom_on_step_b(d: Any) -> str:
                state_calls["n"] += 1
                # Call 1 is preflight; Call 2 is Step B immediately after persistent update succeeds!
                if state_calls["n"] == 2:
                    raise RuntimeError("simulated libvirt state query failure")
                return real_state_name(d)

            with mock.patch.object(net_mod, "_domain_state_name", side_effect=_boom_on_step_b):
                res = net_mod.set_domain_interface_network(
                    TEST_URI,
                    dom_uuid,
                    mac="52:54:00:aa:00:01",
                    scope="live_and_persistent",
                    new_type="bridge",
                    new_source="br0",
                    expected_config_fingerprint=orig_cfg_fp,
                    expected_live_fingerprint=orig_live_fp,
                    sys_class_net=sys_net,
                )

            self.assertEqual(res["outcome"], "partial")
            self.assertEqual(res["persistent"], "applied")
            self.assertEqual(res["live"], "failed")
            self.assertTrue(res["reconciliationRequired"])
            self.assertEqual(res["actual"]["persistent"]["source"], "br0")
            self.assertTrue(any(e["code"] == "LIVE_NETWORK_FAILED" for e in res["errors"]))

    def test_phase341_final_reconciliation_detects_concurrent_external_drift(self) -> None:
        dom_uuid, dom = self._define_multi_nic_vm("net-341-drift", active=False)
        with tempfile.TemporaryDirectory() as td:
            sys_net = _make_fake_sys_class_net(Path(td), bridges={"virbr0": "up", "br0": "up", "br1": "up"})
            orig_cfg_fp = compute_config_fingerprint(dom_uuid, read_inactive_domain_xml(dom, libvirt))

            real_mutate = net_mod.mutate_inactive_domain_xml

            def _external_change_right_after_mutate(*args: Any, **kwargs: Any) -> dict[str, Any]:
                out = real_mutate(*args, **kwargs)
                # External client changes br0 -> br1 immediately after persistent verify
                ext_xml = read_inactive_domain_xml(dom, libvirt).replace("bridge='br0'", "bridge='br1'").replace('bridge="br0"', 'bridge="br1"')
                self.conn.defineXML(ext_xml)
                return out

            with mock.patch.object(net_mod, "mutate_inactive_domain_xml", side_effect=_external_change_right_after_mutate):
                res = net_mod.set_domain_interface_network(
                    TEST_URI,
                    dom_uuid,
                    mac="52:54:00:aa:00:01",
                    scope="persistent",
                    new_type="bridge",
                    new_source="br0",
                    expected_config_fingerprint=orig_cfg_fp,
                    sys_class_net=sys_net,
                )

            self.assertEqual(res["outcome"], "unverified")
            self.assertEqual(res["persistent"], "unverified")
            self.assertTrue(res["reconciliationRequired"])
            self.assertEqual(res["actual"]["persistent"]["source"], "br1")
            self.assertTrue(any(e["code"] == "CONFIG_CHANGED" for e in res["errors"]))
            # External change (br1) is preserved
            after_root = ET.fromstring(read_inactive_domain_xml(dom, libvirt))
            self.assertEqual(find_interface_element(after_root, "52:54:00:aa:00:01").find("source").attrib["bridge"], "br1")

    def test_phase341_exact_network_names_preserved_without_trimming(self) -> None:
        self._define_network("lab", bridge="virbr71", active=True, forward_mode=None)
        self._define_network("lab ", bridge="virbr72", active=True, forward_mode=None)
        dom_uuid, dom = self._define_multi_nic_vm("net-341-space", active=False)

        with tempfile.TemporaryDirectory() as td:
            sys_net = _make_fake_sys_class_net(Path(td), bridges={"virbr0": "up", "br0": "up"})
            cfg_fp = compute_config_fingerprint(dom_uuid, read_inactive_domain_xml(dom, libvirt))

            res = net_mod.set_domain_interface_network(
                TEST_URI,
                dom_uuid,
                mac="52:54:00:aa:00:01",
                scope="persistent",
                new_type="network",
                new_source="lab ",
                expected_config_fingerprint=cfg_fp,
                sys_class_net=sys_net,
            )
            self.assertEqual(res["outcome"], "applied")
            self.assertEqual(res["requestedSource"], "lab ")
            self.assertEqual(res["actual"]["persistent"]["source"], "lab ")
            after_root = ET.fromstring(read_inactive_domain_xml(dom, libvirt))
            self.assertEqual(find_interface_element(after_root, "52:54:00:aa:00:01").find("source").attrib["network"], "lab ")

    def test_phase341_forward_mode_bridge_does_not_exclude_external_host_bridge(self) -> None:
        # Libvirt network with <forward mode="bridge"/> references externally configured br0
        self._define_network("ext-br0", bridge="br0", active=True, forward_mode="bridge")
        dom_uuid, _dom = self._define_multi_nic_vm("net-341-extbr", active=False)

        with tempfile.TemporaryDirectory() as td:
            sys_net = _make_fake_sys_class_net(Path(td), bridges={"virbr0": "up", "br0": "up"})
            opts = net_mod.discover_network_options(self.conn, libvirt, sys_class_net=sys_net)

            self.assertIn("br0", [b["name"] for b in opts["bridges"]])
            self.assertNotIn("br0", opts["libvirtManagedBridges"])
            self.assertIn("virbr0", opts["libvirtManagedBridges"])
            self.assertNotIn("virbr0", [b["name"] for b in opts["bridges"]])

            # Direct selection of bridge:br0 MUST succeed (not raise BRIDGE_MANAGED_BY_LIBVIRT)
            cfg_fp = compute_config_fingerprint(dom_uuid, read_inactive_domain_xml(_dom, libvirt))
            res = net_mod.set_domain_interface_network(
                TEST_URI,
                dom_uuid,
                mac="52:54:00:aa:00:01",
                scope="persistent",
                new_type="bridge",
                new_source="br0",
                expected_config_fingerprint=cfg_fp,
                sys_class_net=sys_net,
            )
            self.assertEqual(res["outcome"], "applied")
            self.assertEqual(res["actual"]["persistent"]["source"], "br0")

    def test_phase71_verification_read_failure_distinguished_from_state_loss_and_partial_qml_sync(self) -> None:
        dom_uuid, dom = self._define_multi_nic_vm("net-p71-verunavail", active=True)
        with tempfile.TemporaryDirectory() as td:
            sys_net = _make_fake_sys_class_net(Path(td), bridges={"virbr0": "up", "br0": "up"})
            cfg_fp = compute_config_fingerprint(dom_uuid, read_inactive_domain_xml(dom, libvirt))
            live_fp = compute_config_fingerprint(dom_uuid, dom.XMLDesc(0))

            # Case A: Temporary lookupByUUIDString failure (non-VIR_ERR_NO_DOMAIN) during final reconciliation
            # MUST report PERSISTENT_VERIFICATION_UNAVAILABLE & LIVE_VERIFICATION_UNAVAILABLE, NOT *_STATE_LOST!
            real_open = net_mod.open_connection

            class _TempFailLookupConn:
                def __init__(self, inner: Any) -> None:
                    self._inner = inner
                    self._lookups = 0

                def __getattr__(self, item: str) -> Any:
                    return getattr(self._inner, item)

                def lookupByUUIDString(self, u: str) -> Any:
                    self._lookups += 1
                    # Final reconciliation lookup (2nd lookup for persistent scope) fails transiently
                    if self._lookups >= 2:
                        raise RuntimeError("transient RPC timeout during final reconciliation")
                    return self._inner.lookupByUUIDString(u)

            def _open_wrapped(uri: str, *, require_write: bool = False):
                c, st, err = real_open(uri, require_write=require_write)
                return _TempFailLookupConn(c), st, err

            with mock.patch.object(net_mod, "open_connection", side_effect=_open_wrapped):
                res_lookup_fail = net_mod.set_domain_interface_network(
                    TEST_URI,
                    dom_uuid,
                    mac="52:54:00:aa:00:01",
                    scope="persistent",
                    new_type="bridge",
                    new_source="br0",
                    expected_config_fingerprint=cfg_fp,
                    sys_class_net=sys_net,
                )
            self.assertEqual(res_lookup_fail["outcome"], "unverified")
            self.assertTrue(res_lookup_fail["reconciliationRequired"])
            codes_a = [e["code"] for e in res_lookup_fail["errors"]]
            self.assertIn("PERSISTENT_VERIFICATION_UNAVAILABLE", codes_a)
            self.assertNotIn("PERSISTENT_STATE_LOST", codes_a)

            # Case B: Temporary live XMLDesc(0) read failure while VM remains running with original runtime ID
            # MUST report LIVE_VERIFICATION_UNAVAILABLE (NOT LIVE_STATE_LOST)!
            cfg_fp2 = compute_config_fingerprint(dom_uuid, read_inactive_domain_xml(dom, libvirt))
            live_fp2 = compute_config_fingerprint(dom_uuid, dom.XMLDesc(0))
            real_read_actual = net_mod._read_actual_interface_state

            def _fail_live_xml_on_final(c: Any, lv: Any, du: str, mc: str) -> dict[str, Any]:
                out = real_read_actual(c, lv, du, mc)
                # Simulate running VM with same runtimeId whose live XMLDesc failed transiently
                out["live"] = None
                out["liveReadFailed"] = True
                return out

            with mock.patch.object(net_mod, "_read_actual_interface_state", side_effect=_fail_live_xml_on_final):
                res_xml_fail = net_mod.set_domain_interface_network(
                    TEST_URI,
                    dom_uuid,
                    mac="52:54:00:aa:00:01",
                    scope="live",
                    new_type="network",
                    new_source="default",
                    expected_live_fingerprint=live_fp2,
                    sys_class_net=sys_net,
                )
            codes_b = [e["code"] for e in res_xml_fail["errors"]]
            self.assertIn("LIVE_VERIFICATION_UNAVAILABLE", codes_b)
            self.assertNotIn("LIVE_STATE_LOST", codes_b)
            self.assertTrue(res_xml_fail["reconciliationRequired"])

        # Case C: Production Qt 6 VmDetails.qml partial-success NIC baseline sync -> no false netExternalDrift!
        qml6 = shutil.which("qml6")
        if qml6 is None:
            return
        with tempfile.TemporaryDirectory() as td:
            stub_root = Path(td)
            commons_dir = stub_root / "qs" / "Commons"
            ui_dir = stub_root / "qs" / "Ui"
            commons_dir.mkdir(parents=True)
            ui_dir.mkdir(parents=True)
            (commons_dir / "qmldir").write_text(
                "module qs.Commons\nsingleton Color 1.0 Color.qml\nsingleton Style 1.0 Style.qml\n"
            )
            (commons_dir / "Color.qml").write_text(
                "pragma Singleton\nimport QtQuick\nQtObject { readonly property color foreground: '#fff'; readonly property color accent: '#5af'; readonly property color warning: '#fa0'; readonly property color urgent: '#f55' }\n"
            )
            (commons_dir / "Style.qml").write_text(
                "pragma Singleton\nimport QtQuick\nQtObject {\n"
                "  readonly property QtObject font: QtObject { readonly property string family: 'Sans'; readonly property int body: 13; readonly property int bodySmall: 12; readonly property int caption: 11 }\n"
                "  readonly property QtObject spacing: QtObject { readonly property int xxs: 2; readonly property int xs: 4; readonly property int sm: 6; readonly property int md: 8 }\n"
                "  readonly property real cornerRadius: 6; readonly property int normalBorderWidth: 1\n"
                "  readonly property color normalFill: '#1a2230'; readonly property color hoverFill: '#243044'; readonly property color selectedFill: '#2a3a54'\n"
                "  readonly property color normalBorderColor: '#334155'; readonly property color hoverBorderColor: '#64748b'; readonly property color selectedBorderColor: '#55aaff'; readonly property color focusBorderColor: '#55aaff'\n"
                "  function space(n) { return n }\n"
                "}\n"
            )
            (ui_dir / "qmldir").write_text("module qs.Ui\nPanelToolTip 1.0 PanelToolTip.qml\n")
            (ui_dir / "PanelToolTip.qml").write_text("import QtQuick\nItem { property string text: '' }\n")

            driver = stub_root / "test_net_partial_sync.qml"
            driver.write_text(
                f"""
import QtQuick
import "file://{REPO_ROOT / 'components'}" as Components

Item {{
  width: 400; height: 800
  QtObject {{ id: fakeStrings; function t(k) {{ return k }} function tn(k, n) {{ return k }} }}
  Components.VmDetails {{
    id: d
    width: 380
    domainUuid: "11111111-1111-4111-8111-111111111111"
    domainName: "net-partial-vm"
    loading: false; errorText: ""; strings: fakeStrings; fontFamily: "Sans"
    foreground: "#fff"; secondaryColor: "#aaa"; accentColor: "#5af"; warningColor: "#fa0"; urgentColor: "#f55"
    mutationsAllowed: true; actionBusy: false; statsData: null; snapshotData: null
    detailsData: ({{
      uuid: "11111111-1111-4111-8111-111111111111", name: "net-partial-vm", state: "running",
      persistent: true, autostart: false, vcpus: 2, currentMemoryMiB: 1024, maxMemoryMiB: 1024,
      disks: [], interfaces: [],
      networkConfig: {{
        persistent: true, state: "running", canEditPersistent: true, canEditLive: true,
        configFingerprint: "{"a" * 64}", liveFingerprint: "{"b" * 64}",
        options: {{ networks: [{{ name: "default", active: true }}], bridges: [{{ name: "br0", up: true, operstate: "up" }}] }},
        interfaces: [{{ mac: "52:54:00:aa:00:01", type: "network", source: "default", persistentType: "network", persistentSource: "default", persistentEditable: true, liveType: "network", liveSource: "default", liveEditable: true, editable: true }}]
      }}
    }})
  }}
  Component.onCompleted: {{
    d._openNetEditor(d.netInterfacesList[0])
    d.editNetScope = "live_and_persistent"
    d.editNetType = "bridge"
    d.editNetSource = "br0"
    // Partial result: persistent succeeded (new configFp = c*64), live failed!
    d.lastAppliedNetworkResult = {{
      uuid: d.domainUuid, mac: "52:54:00:aa:00:01", outcome: "partial",
      persistentStatus: "applied", liveStatus: "failed",
      configFingerprint: "{"c" * 64}", liveFingerprint: "{"b" * 64}", seq: 1
    }}
    // Refreshed details arrive with persistent updated to c*64, live still b*64
    d.detailsData = Object.assign({{}}, d.detailsData, {{
      networkConfig: Object.assign({{}}, d.detailsData.networkConfig, {{ configFingerprint: "{"c" * 64}" }})
    }})
    var stayedOpen = d.editNetMac === "52:54:00:aa:00:01" && d.editNetSource === "br0"
    var noFalseDrift = d.netExternalDrift === false
    // Genuine external edit changes configFingerprint to d*64 -> MUST trigger netExternalDrift!
    d.detailsData = Object.assign({{}}, d.detailsData, {{
      networkConfig: Object.assign({{}}, d.detailsData.networkConfig, {{ configFingerprint: "{"d" * 64}" }})
    }})
    var catchesRealDrift = d.netExternalDrift === true
    console.log("NET_PARTIAL_SYNC:" + JSON.stringify({{ stayedOpen: stayedOpen, noFalseDrift: noFalseDrift, catchesRealDrift: catchesRealDrift }}))
    Qt.quit()
  }}
}}
""".strip(),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["QT_QPA_PLATFORM"] = "offscreen"
            env["QT_FORCE_STDERR_LOGGING"] = "1"
            p = subprocess.run([qml6, "-I", str(stub_root), str(driver)], capture_output=True, text=True, timeout=15, env=env)
            combined = (p.stdout or "") + "\n" + (p.stderr or "")
            self.assertEqual(p.returncode, 0, msg=combined)
            line = next((ln for ln in combined.splitlines() if "NET_PARTIAL_SYNC:" in ln), None)
            self.assertIsNotNone(line, msg=combined)
            res_qml = json.loads(line.split("NET_PARTIAL_SYNC:", 1)[1])
            self.assertTrue(res_qml["stayedOpen"], msg=res_qml)
            self.assertTrue(res_qml["noFalseDrift"], msg=res_qml)
            self.assertTrue(res_qml["catchesRealDrift"], msg=res_qml)

    def test_phase752_live_forward_bridge_network_expansion_verified(self) -> None:
        # On live QEMU, switching a NIC to a <forward mode='bridge'><bridge name='br0'/> network
        # causes live XMLDesc(0) to report <interface type='bridge'><source bridge='br0'/>.
        self._define_network("host-bridge-net", bridge="br0", active=True, forward_mode="bridge")
        dom_uuid, dom = self._define_multi_nic_vm("net-752-fwbr", active=True)
        with tempfile.TemporaryDirectory() as td:
            sys_net = _make_fake_sys_class_net(Path(td), bridges={"virbr0": "up", "br0": "up"})
            cfg_fp = compute_config_fingerprint(dom_uuid, read_inactive_domain_xml(dom, libvirt))
            live_fp = compute_config_fingerprint(dom_uuid, dom.XMLDesc(0))
            real_lookup = net_mod._lookup_domain_by_uuid

            class _QemuExpandedBridgeDom:
                def __init__(self, inner: Any, expanded: dict[str, bool]) -> None:
                    self._inner = inner
                    self._expanded = expanded

                def __getattr__(self, item: str) -> Any:
                    return getattr(self._inner, item)

                def updateDeviceFlags(self, _xml: str, _flags: int) -> int:
                    self._expanded["on"] = True
                    return 0

                def XMLDesc(self, flags: int = 0) -> str:
                    xml = self._inner.XMLDesc(flags)
                    if flags == 0 and self._expanded["on"]:
                        return xml.replace(
                            "<interface type='network'>\n      <mac address='52:54:00:aa:00:01'/>\n      <source network='default'/>",
                            "<interface type='bridge'>\n      <mac address='52:54:00:aa:00:01'/>\n      <source bridge='br0'/>",
                        )
                    return xml

            expanded_flag = {"on": False}
            real_open = net_mod.open_connection

            class _ConnProxy:
                def __init__(self, inner: Any) -> None:
                    self._inner = inner

                def __getattr__(self, item: str) -> Any:
                    return getattr(self._inner, item)

                def lookupByUUIDString(self, u: str) -> Any:
                    return _QemuExpandedBridgeDom(self._inner.lookupByUUIDString(u), expanded_flag)

            with (
                mock.patch.object(
                    net_mod,
                    "open_connection",
                    side_effect=lambda u, **kw: (_ConnProxy(real_open(u, **kw)[0]), "rw", None),
                ),
                mock.patch.object(
                    net_mod,
                    "_lookup_domain_by_uuid",
                    side_effect=lambda c, u, lv: _QemuExpandedBridgeDom(real_lookup(c, u, lv), expanded_flag),
                ),
            ):
                res = net_mod.set_domain_interface_network(
                    TEST_URI,
                    dom_uuid,
                    mac="52:54:00:aa:00:01",
                    scope="live_and_persistent",
                    new_type="network",
                    new_source="host-bridge-net",
                    expected_config_fingerprint=cfg_fp,
                    expected_live_fingerprint=live_fp,
                    sys_class_net=sys_net,
                )
            self.assertEqual(res["outcome"], "applied", msg=res)
            self.assertEqual(res["persistent"], "applied")
            self.assertEqual(res["live"], "applied")
            self.assertFalse(res["reconciliationRequired"])

            # Phase 7.5.5 P2 #2: Discovery and planning MUST also recognize the expanded live bridge
            # attachment as matching persistent network:host-bridge-net (no false pendingNextBoot / no false change!)
            with (
                mock.patch.object(
                    net_mod,
                    "open_connection",
                    side_effect=lambda u, **kw: (_ConnProxy(real_open(u, **kw)[0]), "rw", None),
                ),
                mock.patch.object(
                    net_mod,
                    "_lookup_domain_by_uuid",
                    side_effect=lambda c, u, lv: _QemuExpandedBridgeDom(real_lookup(c, u, lv), expanded_flag),
                ),
            ):
                fresh_conn = _ConnProxy(self.conn)
                summary = net_mod.build_domain_network_summary(
                    fresh_conn,
                    _QemuExpandedBridgeDom(dom, expanded_flag),
                    libvirt,
                    sys_class_net=sys_net,
                )
                iface_sum = next(i for i in summary["interfaces"] if i["mac"] == "52:54:00:aa:00:01")
                self.assertEqual(iface_sum["persistentType"], "network")
                self.assertEqual(iface_sum["persistentSource"], "host-bridge-net")
                self.assertEqual(iface_sum["liveType"], "bridge")
                self.assertEqual(iface_sum["liveSource"], "br0")
                self.assertFalse(iface_sum["pendingNextBoot"], msg=iface_sum)

                plan_noop = net_mod.inspect_interface_network_plan(
                    TEST_URI,
                    dom_uuid,
                    mac="52:54:00:aa:00:01",
                    scope="live_and_persistent",
                    new_type="network",
                    new_source="host-bridge-net",
                    sys_class_net=sys_net,
                )
                self.assertFalse(plan_noop["changed"], msg=plan_noop)
                self.assertFalse(plan_noop["interruptsConnectivity"], msg=plan_noop)


if __name__ == "__main__":
    unittest.main()
