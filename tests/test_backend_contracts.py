"""Phase 0 & 0.1 automated contract, validation, and QML state regression tests."""

from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import backend.main as backend_main
from backend.main import handle_request, run_command_argv
from backend.mock_data import MOCK_COUNTS, build_mock_snapshot, generate_mock_domains
from backend.validation import (
    PRODUCTION_URI,
    TEST_URI,
    BackendError,
    validate_path,
    validate_resource_name,
    validate_timeout,
    validate_uri,
    validate_uuid,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_MAIN = REPO_ROOT / "backend" / "main.py"
BACKEND_STATE_JS = REPO_ROOT / "BackendState.js"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"


class ValidationTests(unittest.TestCase):
    def test_valid_resource_names(self) -> None:
        self.assertEqual(validate_resource_name("vm-omarchy-qa"), "vm-omarchy-qa")
        self.assertEqual(validate_resource_name("a"), "a")
        self.assertEqual(validate_resource_name("vm_01.prod-2"), "vm_01.prod-2")
        max_len = "a" * 100
        self.assertEqual(validate_resource_name(max_len), max_len)

    def test_invalid_resource_names_including_trailing_newline(self) -> None:
        bad_names = [
            "",
            ".",
            "..",
            "-leading-hyphen",
            ".leading-dot",
            "_leading-underscore",
            "has space",
            "semi;colon",
            "path/slash",
            "back\\slash",
            "example-vm\n",
            "example-vm\r\n",
            "a" * 101,
            None,
            123,
        ]
        for bad in bad_names:
            with self.subTest(bad=bad):
                with self.assertRaises(BackendError) as ctx:
                    validate_resource_name(bad)
                self.assertEqual(ctx.exception.code, "INVALID_NAME")

    def test_uuid_validation_rejects_trailing_newline(self) -> None:
        raw = "550E8400-E29B-41D4-A716-446655440000"
        self.assertEqual(validate_uuid(raw), raw.lower())
        for bad in (
            "",
            "not-a-uuid",
            "550e8400e29b41d4a716446655440000",
            "550e8400-e29b-41d4-a716-446655440000\n",
            "550e8400-e29b-41d4-a716-446655440000\r\n",
            42,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(BackendError) as ctx:
                    validate_uuid(bad)
                self.assertEqual(ctx.exception.code, "INVALID_UUID")

    def test_path_validation(self) -> None:
        self.assertEqual(validate_path("/var/lib/libvirt/images/vm.qcow2"), "/var/lib/libvirt/images/vm.qcow2")
        self.assertEqual(validate_path("/tmp//demo/"), "/tmp/demo")
        for bad in ("", "   ", "relative/path.qcow2", "/var/../etc/passwd", "/tmp/bad\x00path", "/tmp/bad\npath"):
            with self.subTest(bad=bad):
                with self.assertRaises(BackendError) as ctx:
                    validate_path(bad)
                self.assertEqual(ctx.exception.code, "INVALID_PATH")

    def test_uri_restriction_and_explicit_empty_null_rejection(self) -> None:
        self.assertEqual(validate_uri(PRODUCTION_URI), PRODUCTION_URI)
        self.assertEqual(validate_uri(TEST_URI, allow_test=True), TEST_URI)

        # Explicitly empty or null URIs must never silently fall back to production.
        for empty in (None, ""):
            with self.subTest(empty=empty):
                with self.assertRaises(BackendError) as ctx:
                    validate_uri(empty, allow_test=True)
                self.assertEqual(ctx.exception.code, "INVALID_URI")

        # test:///default must be rejected when allow_test is False (production interface)
        with self.assertRaises(BackendError) as ctx:
            validate_uri(TEST_URI, allow_test=False)
        self.assertEqual(ctx.exception.code, "INVALID_URI")

        # Arbitrary URIs must always be rejected even when allow_test is True
        for bad_uri in (
            "qemu+ssh://root@example.com/system",
            "qemu:///session",
            "lxc:///",
            "test:///custom",
            "vbox:///session",
            123,
        ):
            with self.subTest(bad_uri=bad_uri):
                with self.assertRaises(BackendError) as ctx:
                    validate_uri(bad_uri, allow_test=True)
                self.assertEqual(ctx.exception.code, "INVALID_URI")

    def test_timeout_validation_rejects_non_finite_values(self) -> None:
        self.assertEqual(validate_timeout(None), 10.0)
        self.assertEqual(validate_timeout(5), 5.0)
        for bad in (0, -1, 0.1, 999, 10**400, True, "5", math.nan, math.inf, -math.inf):
            with self.subTest(bad=bad):
                with self.assertRaises(BackendError) as ctx:
                    validate_timeout(bad)
                self.assertEqual(ctx.exception.code, "INVALID_TIMEOUT")


class SubprocessRunnerTests(unittest.TestCase):
    def test_argv_execution_succeeds(self) -> None:
        res = run_command_argv([sys.executable, "-c", "print('ok')"], timeout=5.0)
        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["stdout"].strip(), "ok")

    def test_sudo_is_forbidden(self) -> None:
        with self.assertRaises(BackendError) as ctx:
            run_command_argv(["sudo", "true"])
        self.assertEqual(ctx.exception.code, "FORBIDDEN_COMMAND")

    def test_timeout_triggers_structured_error(self) -> None:
        with self.assertRaises(BackendError) as ctx:
            run_command_argv([sys.executable, "-c", "import time; time.sleep(2)"], timeout=0.5)
        self.assertEqual(ctx.exception.code, "COMMAND_TIMEOUT")

    def test_missing_binary(self) -> None:
        with self.assertRaises(BackendError) as ctx:
            run_command_argv(["definitely-nonexistent-binary-kvm-widget"])
        self.assertEqual(ctx.exception.code, "COMMAND_NOT_FOUND")


class BackendContractTests(unittest.TestCase):
    def test_stream_watchdog_returns_one_terminal_event_when_driver_stalls(self) -> None:
        # Run the actual CLI in isolation with a blocked read-only preflight.
        script = """
import time
from backend import main, wizard
main.STREAM_RECOVERY_SECONDS = 0.1
wizard.inspect_create_vm_plan = lambda *a, **kw: time.sleep(20)
main.main(["--stream-create", "--allow-test-uri", "--uri", "test:///default"])
"""
        request = {"id": "stalled", "timeout": 0.5, "params": {"planFingerprint": "a" * 64}}
        proc = subprocess.run(
            [sys.executable, "-B", "-c", script], cwd=REPO_ROOT, input=json.dumps(request),
            text=True, capture_output=True, check=True, timeout=4,
        )
        events = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual([e["event"] for e in events], ["stage", "done"])
        self.assertEqual(events[-1]["id"], "stalled")
        error = events[-1]["error"]
        self.assertEqual(error["code"], "OPERATION_TIMEOUT")
        self.assertFalse(error["details"]["terminationConfirmed"])
        self.assertFalse(error["details"]["artifactsVerified"])

    def test_streams_reject_invalid_deadlines_before_work(self) -> None:
        for kind in ("clone", "create", "import"):
            with self.subTest(kind=kind):
                proc = subprocess.run(
                    [sys.executable, str(BACKEND_MAIN), "--stream-" + kind],
                    input=json.dumps({"id": "budget", "timeout": -1}), text=True,
                    capture_output=True, check=True, timeout=5,
                )
                done = json.loads(proc.stdout)
                self.assertEqual(done["event"], "done")
                self.assertEqual(done["id"], "budget")
                self.assertEqual(done["error"]["code"], "INVALID_TIMEOUT")

    def _invoke_cli_bytes(
        self,
        payload: bytes,
        *,
        extra_args: list[str] | None = None,
    ) -> dict:
        cmd = [sys.executable, str(BACKEND_MAIN)] + (extra_args or [])
        proc = subprocess.run(
            cmd,
            input=payload,
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr!r}")
        self.assertEqual(proc.stderr, b"", msg="backend must not leak noise to stderr")
        return json.loads(proc.stdout.decode("utf-8"))

    def _invoke_cli(
        self,
        payload: str,
        *,
        extra_args: list[str] | None = None,
    ) -> dict:
        return self._invoke_cli_bytes(payload.encode("utf-8"), extra_args=extra_args)

    def test_ping_contract(self) -> None:
        resp = self._invoke_cli(json.dumps({"id": "req-1", "action": "ping"}))
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["schemaVersion"], 1)
        self.assertEqual(resp["id"], "req-1")
        self.assertEqual(resp["data"]["status"], "pong")

    def test_capabilities_against_libvirt_test_driver(self) -> None:
        resp = self._invoke_cli(
            json.dumps({"id": "cap-1", "action": "capabilities", "params": {"uri": TEST_URI}}),
            extra_args=["--allow-test-uri"],
        )
        self.assertTrue(resp["ok"])
        self.assertEqual(resp["id"], "cap-1")
        data = resp["data"]
        self.assertTrue(data["inventoryValid"])
        self.assertEqual(data["connection"]["uri"], TEST_URI)
        self.assertEqual(data["connection"]["state"], "rw")
        self.assertTrue(data["connection"]["canRead"])
        self.assertTrue(data["connection"]["canWrite"])
        self.assertIsInstance(data["connection"]["libvirtVersion"], str)
        self.assertGreaterEqual(data["summary"]["total"], 1)
        self.assertGreaterEqual(len(data["domainIdentities"]), 1)
        first = data["domainIdentities"][0]
        self.assertEqual(first["name"], "test")
        self.assertEqual(validate_uuid(first["uuid"]), first["uuid"])
        self.assertIn("inLibvirtGroup", data["diagnostics"])
        self.assertIn("virt-manager", data["tools"])

    def test_production_cli_rejects_test_uri_and_arbitrary_uris(self) -> None:
        for uri in (TEST_URI, "qemu+ssh://host/system", "qemu:///session", "", None):
            with self.subTest(uri=uri):
                resp = self._invoke_cli(
                    json.dumps({"action": "health", "params": {"uri": uri}})
                )
                self.assertFalse(resp["ok"])
                self.assertEqual(resp["error"]["code"], "INVALID_URI")

    def test_empty_or_null_uri_override_never_falls_back_to_production(self) -> None:
        seen_uris: list[str] = []

        def fake_probe(uri: str) -> dict:
            seen_uris.append(uri)
            return {
                "inventoryValid": True,
                "connection": {"uri": uri, "state": "rw", "canRead": True, "canWrite": True, "libvirtVersion": "12.0.0", "error": None},
                "summary": {"total": 0, "running": 0},
                "domainIdentities": [],
            }

        with mock.patch.object(backend_main, "_probe_libvirt", side_effect=fake_probe):
            # Omitted uri uses configured default (test:///default)
            ok_resp = handle_request(
                {"action": "health", "params": {}},
                default_uri=TEST_URI,
                allow_test_uri=True,
            )
            self.assertTrue(ok_resp["ok"])
            self.assertEqual(seen_uris, [TEST_URI])

            # Explicit null or "" must be rejected without touching production
            for bad_override in (None, ""):
                with self.subTest(bad_override=bad_override):
                    err_resp = handle_request(
                        {"action": "health", "params": {"uri": bad_override}},
                        default_uri=TEST_URI,
                        allow_test_uri=True,
                    )
                    self.assertFalse(err_resp["ok"])
                    self.assertEqual(err_resp["error"]["code"], "INVALID_URI")
            self.assertEqual(seen_uris, [TEST_URI])

    def test_backend_operation_timeout_enforced_and_recovers(self) -> None:
        def slow_probe(_uri: str) -> dict:
            time.sleep(0.9)
            return {
                "inventoryValid": True,
                "connection": {"uri": TEST_URI, "state": "rw", "canRead": True, "canWrite": True, "libvirtVersion": "12.0.0", "error": None},
                "summary": {"total": 1, "running": 1},
                "domainIdentities": [],
            }

        with mock.patch.object(backend_main, "_probe_libvirt", side_effect=slow_probe):
            start = time.monotonic()
            resp = handle_request(
                {"id": "slow-1", "action": "capabilities", "params": {"uri": TEST_URI}, "timeout": 0.5},
                allow_test_uri=True,
            )
            elapsed = time.monotonic() - start

        self.assertFalse(resp["ok"])
        self.assertEqual(resp["id"], "slow-1")
        self.assertEqual(resp["error"]["code"], "OPERATION_TIMEOUT")
        self.assertLess(elapsed, 0.75, f"Expected timeout near 0.5s, took {elapsed:.3f}s")

        # Subsequent normal call recovers cleanly
        recovery = handle_request(
            {"id": "rec-1", "action": "capabilities", "params": {"uri": TEST_URI}, "timeout": 5.0},
            allow_test_uri=True,
        )
        self.assertTrue(recovery["ok"])
        self.assertEqual(recovery["data"]["connection"]["state"], "rw")

    def test_capabilities_diagnostics_execute_within_operation_deadline(self) -> None:
        def slow_groups() -> dict:
            time.sleep(0.9)
            return {"user": "test", "inLibvirtGroup": True, "groups": ["libvirt"]}

        with mock.patch.object(backend_main, "_collect_group_diagnostics", side_effect=slow_groups):
            start = time.monotonic()
            resp = handle_request(
                {"id": "diag-slow", "action": "capabilities", "params": {"uri": TEST_URI}, "timeout": 0.5},
                allow_test_uri=True,
            )
            elapsed = time.monotonic() - start

        self.assertFalse(resp["ok"])
        self.assertEqual(resp["id"], "diag-slow")
        self.assertEqual(resp["error"]["code"], "OPERATION_TIMEOUT")
        self.assertLess(elapsed, 0.75, f"Expected diagnostics timeout near 0.5s, took {elapsed:.3f}s")

    def test_unavailable_connection_marks_inventory_invalid(self) -> None:
        fake_libvirt = mock.MagicMock()

        class FakeLibvirtError(Exception):
            pass

        fake_libvirt.libvirtError = FakeLibvirtError
        fake_libvirt.open.side_effect = FakeLibvirtError("Failed to connect socket")
        fake_libvirt.openReadOnly.side_effect = FakeLibvirtError("Failed to connect socket")

        with mock.patch.dict(sys.modules, {"libvirt": fake_libvirt}):
            resp = handle_request(
                {"action": "capabilities", "params": {"uri": TEST_URI}},
                allow_test_uri=True,
            )

        self.assertTrue(resp["ok"])
        data = resp["data"]
        self.assertFalse(data["inventoryValid"])
        self.assertEqual(data["connection"]["state"], "unavailable")
        self.assertIsNone(data["summary"])
        self.assertIsNone(data["domainIdentities"])

    def test_malformed_inputs_return_structured_json_errors(self) -> None:
        # Malformed JSON syntax
        bad_json = self._invoke_cli("{not-json")
        self.assertFalse(bad_json["ok"])
        self.assertEqual(bad_json["error"]["code"], "INVALID_JSON")

        # Invalid UTF-8 bytes
        bad_utf8 = self._invoke_cli_bytes(b"\xff\xfe\xfd")
        self.assertFalse(bad_utf8["ok"])
        self.assertEqual(bad_utf8["error"]["code"], "INVALID_ENCODING")

        # Oversized integer exceeding Python's 4,300-digit int string limit
        huge_int_payload = b'{"action":"ping","n":' + (b"9" * 4301) + b"}"
        huge_int = self._invoke_cli_bytes(huge_int_payload)
        self.assertFalse(huge_int["ok"])
        self.assertEqual(huge_int["error"]["code"], "INVALID_JSON")

        # Unknown action
        unknown = self._invoke_cli(json.dumps({"id": "u-1", "action": "nonexistent_action"}))
        self.assertFalse(unknown["ok"])
        self.assertEqual(unknown["id"], "u-1")
        self.assertEqual(unknown["error"]["code"], "UNKNOWN_ACTION")

    def test_handle_request_mock_domains(self) -> None:
        for count in MOCK_COUNTS:
            with self.subTest(count=count):
                resp = handle_request({"action": "mock_domains", "params": {"count": count}})
                self.assertTrue(resp["ok"])
                self.assertTrue(resp["data"]["inventoryValid"])
                self.assertEqual(len(resp["data"]["domains"]), count)
                self.assertEqual(resp["data"]["summary"]["total"], count)


class QmlBackendStateRegressionTests(unittest.TestCase):
    """Execute the actual BackendState.js reducer in Node to verify QML state transitions."""

    def _run_js_scenario(self, script_body: str) -> dict:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        js_source = BACKEND_STATE_JS.read_text(encoding="utf-8")
        driver = f"""
const vm = require('vm');
const ctx = {{}};
vm.createContext(ctx);
vm.runInContext({json.dumps(js_source)}, ctx);
const result = (function(S) {{
{script_body}
}})(ctx);
process.stdout.write(JSON.stringify(result));
"""
        proc = subprocess.run(
            [node, "-e", driver],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        return json.loads(proc.stdout)

    def test_timeout_preserves_error_locks_request_and_recovers(self) -> None:
        res = self._run_js_scenario(
            """
const st = S.createInitialState();
// Seed valid inventory first
S.beginRefresh(st);
S.handleProcessExit(st, 0, JSON.stringify({
  ok: true,
  data: {
    inventoryValid: true,
    connection: { uri: "qemu:///system", state: "rw", canRead: true, canWrite: true, libvirtVersion: "12.1.0", error: null },
    summary: { total: 1, running: 1 },
    domainIdentities: [{ uuid: "550e8400-e29b-41d4-a716-446655440000", name: "vm-1", state: "running", persistent: true }]
  }
}), "", "BAD_JSON");

// Start second refresh, then hit watchdog timeout
const started = S.beginRefresh(st);
S.handleTimeout(st, "TIMEOUT_ERR");
const blockedDuringTeardown = !S.beginRefresh(st);
const pendingBeforeExit = st.requestPending;

// Process exits with non-zero and empty stdout after kill
const exitRes = S.handleProcessExit(st, 15, "", "", "BAD_JSON");
const afterExit = {
  started,
  blockedDuringTeardown,
  pendingBeforeExit,
  pendingAfterExit: st.requestPending,
  shouldRetry: exitRes.shouldRetry,
  lastError: st.lastError,
  inventoryStale: st.inventoryStale,
  domainCount: st.domains.length,
  runningCount: st.runningCount,
  totalCount: st.totalCount,
  mutationsAllowed: S.mutationsAllowed(st)
};

// Recovery refresh succeeds
S.beginRefresh(st);
S.handleProcessExit(st, 0, JSON.stringify({
  ok: true,
  data: {
    inventoryValid: true,
    connection: { uri: "qemu:///system", state: "rw", canRead: true, canWrite: true, libvirtVersion: "12.1.0", error: null },
    summary: { total: 1, running: 1 },
    domainIdentities: [{ uuid: "550e8400-e29b-41d4-a716-446655440000", name: "vm-1", state: "running", persistent: true }]
  }
}), "", "BAD_JSON");

return {
  afterExit,
  recovered: {
    lastError: st.lastError,
    inventoryStale: st.inventoryStale,
    mutationsAllowed: S.mutationsAllowed(st)
  }
};
"""
        )
        after = res["afterExit"]
        self.assertTrue(after["started"])
        self.assertTrue(after["blockedDuringTeardown"])
        self.assertTrue(after["pendingBeforeExit"])
        self.assertFalse(after["pendingAfterExit"])
        self.assertTrue(after["shouldRetry"])
        self.assertEqual(after["lastError"], "TIMEOUT_ERR")
        self.assertTrue(after["inventoryStale"])
        self.assertEqual(after["domainCount"], 1)
        self.assertEqual(after["runningCount"], 1)
        self.assertEqual(after["totalCount"], 1)
        self.assertFalse(after["mutationsAllowed"])

        rec = res["recovered"]
        self.assertEqual(rec["lastError"], "")
        self.assertFalse(rec["inventoryStale"])
        self.assertTrue(rec["mutationsAllowed"])

    def test_connection_failure_preserves_inventory_and_first_launch_unavailable_has_no_inventory(self) -> None:
        res = self._run_js_scenario(
            """
// Case 1: first-launch connection failure
const cold = S.createInitialState();
S.beginRefresh(cold);
S.handleProcessExit(cold, 0, JSON.stringify({
  ok: true,
  data: {
    inventoryValid: false,
    connection: { uri: "qemu:///system", state: "unavailable", canRead: false, canWrite: false, libvirtVersion: null, error: "daemon down" },
    summary: null,
    domainIdentities: null
  }
}), "", "BAD_JSON");

// Case 2: populated rw -> unavailable preserves last-known inventory
const warm = S.createInitialState();
S.beginRefresh(warm);
S.handleProcessExit(warm, 0, JSON.stringify({
  ok: true,
  data: {
    inventoryValid: true,
    connection: { uri: "qemu:///system", state: "rw", canRead: true, canWrite: true, libvirtVersion: "12.1.0", error: null },
    summary: { total: 2, running: 1 },
    domainIdentities: [
      { uuid: "550e8400-e29b-41d4-a716-446655440000", name: "vm-a", state: "running", persistent: true },
      { uuid: "550e8400-e29b-41d4-a716-446655440001", name: "vm-b", state: "shutoff", persistent: true }
    ]
  }
}), "", "BAD_JSON");

S.beginRefresh(warm);
S.handleProcessExit(warm, 0, JSON.stringify({
  ok: true,
  data: {
    inventoryValid: false,
    connection: { uri: "qemu:///system", state: "unavailable", canRead: false, canWrite: false, libvirtVersion: null, error: "socket closed" },
    summary: null,
    domainIdentities: null
  }
}), "", "BAD_JSON");

return {
  cold: {
    connectionState: cold.connectionState,
    hasInventory: cold.hasInventory,
    inventoryStale: cold.inventoryStale,
    mutationsAllowed: S.mutationsAllowed(cold)
  },
  warm: {
    connectionState: warm.connectionState,
    hasInventory: warm.hasInventory,
    inventoryStale: warm.inventoryStale,
    runningCount: warm.runningCount,
    totalCount: warm.totalCount,
    domainCount: warm.domains.length,
    lastError: warm.lastError,
    mutationsAllowed: S.mutationsAllowed(warm)
  }
};
"""
        )
        self.assertEqual(res["cold"]["connectionState"], "unavailable")
        self.assertFalse(res["cold"]["hasInventory"])
        self.assertFalse(res["cold"]["inventoryStale"])
        self.assertFalse(res["cold"]["mutationsAllowed"])

        self.assertEqual(res["warm"]["connectionState"], "unavailable")
        self.assertTrue(res["warm"]["hasInventory"])
        self.assertTrue(res["warm"]["inventoryStale"])
        self.assertEqual(res["warm"]["runningCount"], 1)
        self.assertEqual(res["warm"]["totalCount"], 2)
        self.assertEqual(res["warm"]["domainCount"], 2)
        self.assertEqual(res["warm"]["lastError"], "socket closed")
        self.assertFalse(res["warm"]["mutationsAllowed"])

    def test_domain_action_locks_prevent_duplicates_and_respect_ro_console(self) -> None:
        res = self._run_js_scenario(
            """
const st = S.createInitialState();
S.beginRefresh(st);
S.handleProcessExit(st, 0, JSON.stringify({
  ok: true,
  data: {
    inventoryValid: true,
    connection: { uri: "qemu:///system", state: "ro", canRead: true, canWrite: false, libvirtVersion: "12.1.0", error: null },
    summary: { total: 1, running: 1 },
    domains: [{ uuid: "550e8400-e29b-41d4-a716-446655440000", name: "vm-ro", state: "running", persistent: true, hasGraphics: true }]
  }
}), "", "BAD_JSON");

const roMutation = S.beginDomainAction(st, "550e8400-e29b-41d4-a716-446655440000", "shutdown", "msg");
const roConsole = S.beginDomainAction(st, "550e8400-e29b-41d4-a716-446655440000", "console", "opening");
const duplicateConsole = S.beginDomainAction(st, "550e8400-e29b-41d4-a716-446655440000", "console", "dup");
S.finishDomainAction(st, "550e8400-e29b-41d4-a716-446655440000", "opened", "info");
const afterFinishUnlocked = !st.pendingActions["550e8400-e29b-41d4-a716-446655440000"];

return { roMutation, roConsole, duplicateConsole, afterFinishUnlocked, notice: st.statusNotice };
"""
        )
        self.assertFalse(res["roMutation"])
        self.assertTrue(res["roConsole"])
        self.assertFalse(res["duplicateConsole"])
        self.assertTrue(res["afterFinishUnlocked"])
        self.assertEqual(res["notice"], "opened")

    def test_global_action_busy_blocks_second_vm_until_finished(self) -> None:
        res = self._run_js_scenario(
            """
const st = S.createInitialState();
S.beginRefresh(st);
S.handleProcessExit(st, 0, JSON.stringify({
  ok: true,
  data: {
    inventoryValid: true,
    connection: { uri: "qemu:///system", state: "rw", canRead: true, canWrite: true, libvirtVersion: "12.1.0", error: null },
    summary: { total: 2, running: 2 },
    domains: [
      { uuid: "550e8400-e29b-41d4-a716-446655440000", name: "vm-a", state: "running", persistent: true, hasGraphics: true },
      { uuid: "550e8400-e29b-41d4-a716-446655440001", name: "vm-b", state: "running", persistent: true, hasGraphics: true }
    ]
  }
}), "", "BAD_JSON");

const startA = S.beginDomainAction(st, "550e8400-e29b-41d4-a716-446655440000", "suspend", "pausing A");
const busyDuringA = st.actionBusy;
const startBWhileBusy = S.beginDomainAction(st, "550e8400-e29b-41d4-a716-446655440001", "suspend", "pausing B");
S.finishDomainAction(st, "550e8400-e29b-41d4-a716-446655440000", "paused A", "info", false);
const busyAfterA = st.actionBusy;
const startBAfterFinish = S.beginDomainAction(st, "550e8400-e29b-41d4-a716-446655440001", "suspend", "pausing B");
return { startA, busyDuringA, startBWhileBusy, busyAfterA, startBAfterFinish };
"""
        )
        self.assertTrue(res["startA"])
        self.assertTrue(res["busyDuringA"])
        self.assertFalse(res["startBWhileBusy"])
        self.assertFalse(res["busyAfterA"])
        self.assertTrue(res["startBAfterFinish"])

    def test_async_shutdown_reconciliation_stall_disconnect_and_completion(self) -> None:
        res = self._run_js_scenario(
            """
const msgs = {
  shutdownComplete: "DONE:%1",
  shutdownCrashed: "CRASHED:%1",
  shutdownStalled: "STALLED:%1",
  shutdownAwaiting: "AWAITING:%1",
  rebootSent: "REBOOT_SENT:%1",
  rebootRequested: "REBOOT_REQ:%1",
  connectionLost: "LOST:%1"
};
const uuid = "550e8400-e29b-41d4-a716-446655440000";
const st = S.createInitialState();
function poll(stateStr, nowMs) {
  S.beginRefresh(st);
  S.handleProcessExit(st, 0, JSON.stringify({
    ok: true,
    data: {
      inventoryValid: true,
      connection: { uri: "qemu:///system", state: "rw", canRead: true, canWrite: true, libvirtVersion: "12.1.0", error: null },
      summary: { total: 1, running: stateStr === "running" ? 1 : 0 },
      domains: [{ uuid: uuid, name: "vm-a", state: stateStr, persistent: true, hasGraphics: true }]
    }
  }), "", "BAD_JSON", nowMs, msgs);
}

poll("running", 1000);
const submitted = S.beginDomainAction(st, uuid, "shutdown", "sending");
S.acceptAsyncAction(st, uuid, "vm-a", "shutdown", 1000, 11000, "waiting");

// Duplicate shutdown rejected while awaiting, but Console inspection IS allowed
const dupWhileAwaiting = S.beginDomainAction(st, uuid, "shutdown", "dup");
const consoleWhileAwaiting = S.beginDomainAction(st, uuid, "console", "opening console");
S.finishDomainAction(st, uuid, "opened", "info", false);
const busyAfterAccept = st.actionBusy;

// Still running before deadline -> remains awaiting
poll("running", 5000);
const phaseBeforeDeadline = st.reconcilingActions[uuid].phase;

// Connection drops during reconciliation -> phase becomes connection_lost
S.beginRefresh(st);
S.handleTimeout(st, "TIMEOUT", 6000, msgs);
S.handleProcessExit(st, 15, "", "", "BAD_JSON", 6000, msgs);
const phaseDuringDisconnect = st.reconcilingActions[uuid].phase;
const noticeDuringDisconnect = st.statusNotice;

// Connection recovers BEFORE deadline -> phase returns to awaiting AND awaiting notice is restored
poll("running", 8000);
const phaseAfterReconnect = st.reconcilingActions[uuid].phase;
const noticeAfterReconnect = st.statusNotice;

// Poll past deadline while still running -> transitions to stalled
poll("running", 12000);
const phaseAtStall = st.reconcilingActions[uuid].phase;
const noticeAtStall = st.statusNotice;
const dupWhileStalled = S.beginDomainAction(st, uuid, "shutdown", "dup2");
const forceOffAllowedWhileStalled = S.beginDomainAction(st, uuid, "force_off", "forcing");
S.finishDomainAction(st, uuid, null, "info", false);

// Guest crashes during shutdown -> emits crash warning instead of normal shutdown success
poll("crashed", 13000);
const noticeOnCrash = st.statusNotice;
const kindOnCrash = st.statusNoticeKind;

// Second cycle: normal graceful completion
poll("running", 20000);
S.beginDomainAction(st, uuid, "shutdown", "sending");
S.acceptAsyncAction(st, uuid, "vm-a", "shutdown", 20000, 30000, "waiting");
poll("shutoff", 22000);
const stillReconcilingAfterStop = !!st.reconcilingActions[uuid];
const noticeAfterStop = st.statusNotice;

return {
  submitted,
  dupWhileAwaiting,
  consoleWhileAwaiting,
  busyAfterAccept,
  phaseBeforeDeadline,
  phaseDuringDisconnect,
  noticeDuringDisconnect,
  phaseAfterReconnect,
  noticeAfterReconnect,
  phaseAtStall,
  noticeAtStall,
  dupWhileStalled,
  forceOffAllowedWhileStalled,
  noticeOnCrash,
  kindOnCrash,
  stillReconcilingAfterStop,
  noticeAfterStop
};
"""
        )
        self.assertTrue(res["submitted"])
        self.assertFalse(res["dupWhileAwaiting"])
        self.assertTrue(res["consoleWhileAwaiting"])
        self.assertFalse(res["busyAfterAccept"])
        self.assertEqual(res["phaseBeforeDeadline"], "awaiting")
        self.assertEqual(res["phaseDuringDisconnect"], "connection_lost")
        self.assertEqual(res["noticeDuringDisconnect"], "LOST:vm-a")
        self.assertEqual(res["phaseAfterReconnect"], "awaiting")
        self.assertEqual(res["noticeAfterReconnect"], "AWAITING:vm-a")
        self.assertEqual(res["phaseAtStall"], "stalled")
        self.assertEqual(res["noticeAtStall"], "STALLED:vm-a")
        self.assertFalse(res["dupWhileStalled"])
        self.assertTrue(res["forceOffAllowedWhileStalled"])
        self.assertEqual(res["noticeOnCrash"], "CRASHED:vm-a")
        self.assertEqual(res["kindOnCrash"], "warning")
        self.assertFalse(res["stillReconcilingAfterStop"])
        self.assertEqual(res["noticeAfterStop"], "DONE:vm-a")

    def test_expanded_domain_signature_tracks_lifecycle_and_removal(self) -> None:
        res = self._run_js_scenario(
            """
const uuid = "550e8400-e29b-41d4-a716-446655440000";
const runList = [{ uuid, name: "vm-a", state: "running", persistent: true, autostart: false, vcpus: 2, memoryMiB: 2048, firmware: "bios", title: "", osName: null }];
const sameList = [{ uuid, name: "vm-a", state: "running", persistent: true, autostart: false, vcpus: 2, memoryMiB: 2048, firmware: "bios", title: "", osName: null }];
const offList = [{ uuid, name: "vm-a", state: "shutoff", persistent: true, autostart: false, vcpus: 2, memoryMiB: 2048, firmware: "bios", title: "", osName: null }];
const autoList = [{ uuid, name: "vm-a", state: "shutoff", persistent: true, autostart: true, vcpus: 2, memoryMiB: 2048, firmware: "bios", title: "", osName: null }];

return {
  sigRun: S.expandedDomainSignature(runList, uuid),
  sigSame: S.expandedDomainSignature(sameList, uuid),
  sigOff: S.expandedDomainSignature(offList, uuid),
  sigAuto: S.expandedDomainSignature(autoList, uuid),
  sigMissing: S.expandedDomainSignature([], uuid),
  sigEmpty: S.expandedDomainSignature(runList, "")
};
"""
        )
        self.assertEqual(res["sigRun"], res["sigSame"])
        self.assertNotEqual(res["sigRun"], res["sigOff"])
        self.assertNotEqual(res["sigOff"], res["sigAuto"])
        self.assertEqual(res["sigMissing"], "__missing__")
        self.assertEqual(res["sigEmpty"], "")

    def test_snapshot_error_triggers_expanded_drawer_refresh(self) -> None:
        res = self._run_js_scenario(
            """
return {
  changed: S.shouldRefreshExpandedAfterError("snapshot_delete", "SNAPSHOT_CHANGED"),
  notFound: S.shouldRefreshExpandedAfterError("snapshot_revert", "SNAPSHOT_NOT_FOUND"),
  verifyFailed: S.shouldRefreshExpandedAfterError("snapshot_create", "SNAPSHOT_VERIFICATION_FAILED"),
  diskMismatch: S.shouldRefreshExpandedAfterError("snapshot_revert", "SNAPSHOT_DISK_MISMATCH"),
  configChanged: S.shouldRefreshExpandedAfterError("hw_apply", "CONFIG_CHANGED"),
  unverified: S.shouldRefreshExpandedAfterError("hw_apply", "CONFIG_APPLIED_UNVERIFIED"),
  opTimeoutErr: S.shouldRefreshExpandedAfterError("start", "OPERATION_TIMEOUT"),
  liveVerifyErr: S.shouldRefreshExpandedAfterError("hw_apply", "LIVE_VERIFICATION_FAILED"),
  timeoutErr: S.shouldRefreshExpandedAfterError("start", "TIMEOUT"),
  badJsonErr: S.shouldRefreshExpandedAfterError("start", "INVALID_JSON"),
  otherSnapErr: S.shouldRefreshExpandedAfterError("snapshot_delete", "SNAPSHOT_HAS_CHILDREN"),
  nonSnapErr: S.shouldRefreshExpandedAfterError("start", "INVALID_STATE"),
  hwReconcileToggle: (function() {
    const st = S.createInitialState();
    const u = "550e8400-e29b-41d4-a716-446655440000";
    S.markHardwareReconciling(st, u, true);
    const setVal = !!st.hardwareReconciling[u];
    S.markHardwareReconciling(st, u, false);
    const clearedVal = !!st.hardwareReconciling[u];
    return setVal && !clearedVal;
  })()
};
"""
        )
        self.assertTrue(res["changed"])
        self.assertTrue(res["notFound"])
        self.assertTrue(res["verifyFailed"])
        self.assertTrue(res["diskMismatch"])
        self.assertTrue(res["configChanged"])
        self.assertTrue(res["unverified"])
        self.assertTrue(res["opTimeoutErr"])
        self.assertTrue(res["liveVerifyErr"])
        self.assertTrue(res["timeoutErr"])
        self.assertTrue(res["badJsonErr"])
        self.assertTrue(res["hwReconcileToggle"])
        self.assertTrue(res["otherSnapErr"])
        self.assertFalse(res["nonSnapErr"])

        # Verify BarWidget.qml reconciles inventory and expanded drawer on BOTH watchdog timeout and bad JSON
        widget_src = (REPO_ROOT / "BarWidget.qml").read_text(encoding="utf-8")
        handler_start = widget_src.index("function _handleActionResponse(exitCode)")
        handler_end = widget_src.index("var data = parsed.data", handler_start)
        handler_slice = widget_src[handler_start:handler_end]
        self.assertEqual(handler_slice.count("Qt.callLater(root.refresh)"), 3)
        self.assertEqual(handler_slice.count("Qt.callLater(root.refreshExpandedDetails)"), 3)

    def test_hardware_reconciliation_lock_and_outcome_notice_formatting(self) -> None:
        # Assert BarWidget.qml honors error.details.reconciliationRequired via BackendState helper
        widget_src = (REPO_ROOT / "BarWidget.qml").read_text(encoding="utf-8")
        self.assertIn("BackendState.shouldLockHardwareReconciliation(kind, errCode, errDetails)", widget_src)
        self.assertIn("BackendState.formatHardwareOutcomeNotice(", widget_src)

        res = self._run_js_scenario(
            """
const lockVcpu = S.shouldLockHardwareReconciliation("hw_apply", "LIVE_VCPU_FAILED", { reconciliationRequired: true });
const lockMem = S.shouldLockHardwareReconciliation("hw_apply", "LIVE_MEMORY_FAILED", { reconciliationRequired: true });
const noLockValidation = S.shouldLockHardwareReconciliation("hw_apply", "INVALID_PARAM", {});
const lockTimeout = S.shouldLockHardwareReconciliation("hw_apply", "OPERATION_TIMEOUT", null);

const tpls = {
  persistentSaved: "Updated persistent hardware for '%1' (%2).",
  persistentNextBoot: "Saved persistent hardware for '%1' (%2; applies on next boot).",
  liveSaved: "Updated live hardware for '%1' (%2; persistent XML unchanged).",
  bothSaved: "Updated live and persistent hardware for '%1' (%2).",
  partial: "Partial hardware update for '%1' (%2). Reconciling actual VM state.",
  unverified: "Hardware update submitted for '%1' (%2). Reconciling actual VM state.",
  unchanged: "Hardware configuration for '%1' is already up to date."
};

// Combined RAM-only edit with differing persistent (2) vs live (3) vCPUs must NOT misreport 2 vCPU!
const combinedRamOnly = S.formatHardwareOutcomeNotice("vm-a", {
  outcome: "applied",
  changed: true,
  appliedScope: "live_and_persistent",
  requestedResources: { vcpus: null, memoryMiB: 1536 },
  persistent: { vcpus: "skipped", memory: "applied" },
  live: { vcpus: "skipped", memory: "applied" },
  actual: {
    persistent: { vcpusCurrent: 2, memoryCurrentMiB: 1536 },
    live: { vcpusCurrent: 3, memoryCurrentMiB: 1536 }
  },
  vcpus: 2,
  memoryMiB: 1536
}, tpls);

const unverifiedNotice = S.formatHardwareOutcomeNotice("vm-a", {
  outcome: "unverified",
  changed: true,
  appliedScope: "live",
  persistent: { vcpus: "skipped", memory: "skipped" },
  live: { vcpus: "skipped", memory: "pending" }
}, tpls);

return { lockVcpu, lockMem, noLockValidation, lockTimeout, combinedRamOnly, unverifiedNotice };
"""
        )
        self.assertTrue(res["lockVcpu"])
        self.assertTrue(res["lockMem"])
        self.assertFalse(res["noLockValidation"])
        self.assertTrue(res["lockTimeout"])
        self.assertEqual(res["combinedRamOnly"]["kind"], "info")
        self.assertIn("1536 MiB", res["combinedRamOnly"]["text"])
        self.assertNotIn("2 vCPU", res["combinedRamOnly"]["text"])
        self.assertEqual(res["unverifiedNotice"]["kind"], "warning")
        self.assertIn("RAM: pending", res["unverifiedNotice"]["text"])

    def test_finding6_stale_async_relink_plan_cannot_attach_or_commit_for_different_target(self) -> None:
        # Verify production QML wires request generation IDs, queued process cancellation,
        # BackendState plan-identity matching, and height-capped scrollable plan details.
        widget_src = (REPO_ROOT / "BarWidget.qml").read_text(encoding="utf-8")
        panel_src = (REPO_ROOT / "KvmPanel.qml").read_text(encoding="utf-8")
        self.assertIn("BackendState.parseRelinkPlanResponse(", widget_src)
        self.assertIn("_relinkQueuedReq", widget_src)
        self.assertIn("BackendState.isMatchingRelinkPlan(pendingConfirm, relinkPlan)", panel_src)
        self.assertIn("BackendState.canCommitRelinkPlan(pendingConfirm, relinkPlan", panel_src)
        self.assertIn("id: confirmPlanFlick", panel_src)

        res = self._run_js_scenario(
            """
const uuid = "550e8400-e29b-41d4-a716-446655440000";
const activeB = { id: "relink-plan-2", uuid, target: "sdb", newPath: "/vms/new-b.raw" };
const pendingB = {
  uuid,
  name: "vm-a",
  action: "disk_relink",
  target: "sdb",
  newPath: "/vms/new-b.raw",
  planRequestId: "relink-plan-2"
};

// Stale response for earlier vda inspection arrives while sdb is pending
const staleStdoutA = JSON.stringify({
  id: "relink-plan-1",
  ok: true,
  data: {
    uuid,
    target: "vda",
    newPath: "/vms/new-a.qcow2",
    originalSource: "/vms/old-a.qcow2",
    canProceed: true,
    configFingerprint: "a".repeat(64),
    planFingerprint: "b".repeat(64)
  }
});
const parsedStaleId = S.parseRelinkPlanResponse(activeB, false, staleStdoutA, "", "timeout", "bad json");

// Even if ID matched, mismatched target in data is rejected with recoverable error (not stuck loading)
const mismatchedTargetStdout = JSON.stringify({
  id: "relink-plan-2",
  ok: true,
  data: {
    uuid,
    target: "vda",
    newPath: "/vms/new-b.raw",
    originalSource: "/vms/old-a.qcow2",
    canProceed: true,
    configFingerprint: "a".repeat(64),
    planFingerprint: "b".repeat(64)
  }
});
const parsedWrongTarget = S.parseRelinkPlanResponse(activeB, false, mismatchedTargetStdout, "", "timeout", "bad json");

// Response MISSING id must be rejected with a recoverable error (never accepted!)
const missingIdStdout = JSON.stringify({
  ok: true,
  data: {
    uuid,
    target: "sdb",
    newPath: "/vms/new-b.raw",
    originalSource: "/vms/old-b.raw",
    canProceed: true,
    configFingerprint: "c".repeat(64),
    planFingerprint: "d".repeat(64)
  }
});
const parsedMissingId = S.parseRelinkPlanResponse(activeB, false, missingIdStdout, "", "timeout", "bad json");

// Dot-segment path normalization: entered '/vms/./new-b.raw' matches backend normpath '/vms/new-b.raw'
const activeDot = { id: "relink-plan-3", uuid, target: "sdb", newPath: "/vms/./new-b.raw" };
const pendingDot = {
  uuid, name: "vm-a", action: "disk_relink", target: "sdb",
  newPath: "/vms/./new-b.raw", planRequestId: "relink-plan-3"
};
const dotStdout = JSON.stringify({
  id: "relink-plan-3",
  ok: true,
  data: {
    uuid,
    target: "sdb",
    newPath: "/vms/new-b.raw",
    originalSource: "/vms/old-b.raw",
    canProceed: true,
    configFingerprint: "c".repeat(64),
    planFingerprint: "d".repeat(64)
  }
});
const parsedDot = S.parseRelinkPlanResponse(activeDot, false, dotStdout, "", "timeout", "bad json");
const dotCanCommit = S.canCommitRelinkPlan(pendingDot, parsedDot.plan, false, "");

// Trailing-space filenames are preserved without trimming
const activeSpace = { id: "relink-plan-4", uuid, target: "vda", newPath: "/vms/disk.qcow2 " };
const spaceMismatchStdout = JSON.stringify({
  id: "relink-plan-4",
  ok: true,
  data: {
    uuid, target: "vda", newPath: "/vms/disk.qcow2",
    canProceed: true, configFingerprint: "c".repeat(64), planFingerprint: "d".repeat(64)
  }
});
const parsedSpaceMismatch = S.parseRelinkPlanResponse(activeSpace, false, spaceMismatchStdout, "", "timeout", "bad json");
const spaceExactStdout = JSON.stringify({
  id: "relink-plan-4",
  ok: true,
  data: {
    uuid, target: "vda", newPath: "/vms/disk.qcow2 ",
    canProceed: true, configFingerprint: "c".repeat(64), planFingerprint: "d".repeat(64)
  }
});
const parsedSpaceExact = S.parseRelinkPlanResponse(activeSpace, false, spaceExactStdout, "", "timeout", "bad json");

// A previously stored plan for vda cannot match or commit pending sdb confirmation
const stalePlanObj = {
  requestId: "relink-plan-1",
  uuid,
  target: "vda",
  newPath: "/vms/new-a.qcow2",
  canProceed: true,
  configFingerprint: "a".repeat(64),
  planFingerprint: "b".repeat(64)
};
const staleMatches = S.isMatchingRelinkPlan(pendingB, stalePlanObj);
const staleCanCommit = S.canCommitRelinkPlan(pendingB, stalePlanObj, false, "");

// Matching response for sdb succeeds and can commit
const goodStdoutB = JSON.stringify({
  id: "relink-plan-2",
  ok: true,
  data: {
    uuid,
    target: "sdb",
    newPath: "/vms/new-b.raw",
    originalSource: "/vms/old-b.raw",
    canProceed: true,
    configFingerprint: "c".repeat(64),
    planFingerprint: "d".repeat(64)
  }
});
const parsedGood = S.parseRelinkPlanResponse(activeB, false, goodStdoutB, "", "timeout", "bad json");
const goodMatches = S.isMatchingRelinkPlan(pendingB, parsedGood.plan);
const goodCanCommit = S.canCommitRelinkPlan(pendingB, parsedGood.plan, false, "");

// Blocked plan (canProceed: false) matches for display but cannot commit
const blockedPlan = Object.assign({}, parsedGood.plan, { canProceed: false, planFingerprint: null });
const blockedMatches = S.isMatchingRelinkPlan(pendingB, blockedPlan);
const blockedCanCommit = S.canCommitRelinkPlan(pendingB, blockedPlan, false, "");

return {
  parsedStaleId,
  parsedWrongTarget,
  parsedMissingId,
  parsedDot,
  dotCanCommit,
  parsedSpaceMismatch,
  parsedSpaceExact,
  staleMatches,
  staleCanCommit,
  parsedGood,
  goodMatches,
  goodCanCommit,
  blockedMatches,
  blockedCanCommit
};
"""
        )
        self.assertTrue(res["parsedStaleId"]["ignored"])
        self.assertIsNone(res["parsedStaleId"]["plan"])
        self.assertFalse(res["parsedWrongTarget"]["ignored"])
        self.assertIsNone(res["parsedWrongTarget"]["plan"])
        self.assertEqual(res["parsedWrongTarget"]["error"], "bad json")
        self.assertFalse(res["parsedMissingId"]["ignored"])
        self.assertIsNone(res["parsedMissingId"]["plan"])
        self.assertEqual(res["parsedMissingId"]["error"], "bad json")
        self.assertFalse(res["parsedDot"]["ignored"])
        self.assertIsNotNone(res["parsedDot"]["plan"])
        self.assertTrue(res["dotCanCommit"])
        self.assertFalse(res["parsedSpaceMismatch"]["ignored"])
        self.assertIsNone(res["parsedSpaceMismatch"]["plan"])
        self.assertFalse(res["parsedSpaceExact"]["ignored"])
        self.assertEqual(res["parsedSpaceExact"]["plan"]["newPath"], "/vms/disk.qcow2 ")
        self.assertFalse(res["staleMatches"])
        self.assertFalse(res["staleCanCommit"])
        self.assertFalse(res["parsedGood"]["ignored"])
        self.assertEqual(res["parsedGood"]["plan"]["requestId"], "relink-plan-2")
        self.assertTrue(res["goodMatches"])
        self.assertTrue(res["goodCanCommit"])
        self.assertTrue(res["blockedMatches"])
        self.assertFalse(res["blockedCanCommit"])

    def test_network_outcome_notice_formatting_and_error_refresh(self) -> None:
        res = self._run_js_scenario(
            """
const tpls = {
  persistentSaved: "Updated persistent network for '%1' (%2 -> %3).",
  persistentNextBoot: "Saved persistent network for '%1' (%2 -> %3; applies on next boot).",
  liveSaved: "Updated live network for '%1' (%2 -> %3; persistent XML unchanged).",
  bothSaved: "Updated live and persistent network for '%1' (%2 -> %3).",
  partial: "Partial network update for '%1' (%2). Reconciling.",
  unverified: "Network update submitted for '%1' (%2). Reconciling.",
  unchanged: "Network interface '%2' on '%1' already uses that attachment."
};
return {
  pers: S.formatNetworkOutcomeNotice("vm1", { outcome: "applied", appliedScope: "persistent", mac: "52:54:00:aa:00:01", requestedType: "bridge", requestedSource: "br0", effectiveOnNextBoot: true }, tpls),
  partial: S.formatNetworkOutcomeNotice("vm1", { outcome: "partial", persistent: "applied", live: "failed", mac: "52:54:00:aa:00:01", requestedType: "bridge", requestedSource: "br0" }, tpls),
  refreshErr: S.shouldRefreshExpandedAfterError("net_change", "LIVE_NETWORK_UNSUPPORTED")
};
"""
        )
        self.assertEqual(res["pers"]["kind"], "info")
        self.assertIn("next boot", res["pers"]["text"])
        self.assertIn("bridge:br0", res["pers"]["text"])
        self.assertEqual(res["partial"]["kind"], "warning")
        self.assertIn("Persistent: applied", res["partial"]["text"])
        self.assertIn("Live: failed", res["partial"]["text"])
        self.assertTrue(res["refreshErr"])

    def test_clone_plan_matching_and_streaming_job_state_reducer(self) -> None:
        widget_src = (REPO_ROOT / "BarWidget.qml").read_text(encoding="utf-8")
        self.assertIn("SplitParser", widget_src)
        self.assertIn("--stream-clone", widget_src)
        self.assertIn("BackendState.applyCloneStreamLine(", widget_src)

        res = self._run_js_scenario(
            """
const uuid = "550e8400-e29b-41d4-a716-446655440000";
const active = { id: "clone-plan-2", uuid, newName: "vm-copy" };
const pending = { uuid, action: "clone_vm", newName: "vm-copy", planRequestId: "clone-plan-2" };

const staleOut = JSON.stringify({ id: "clone-plan-1", ok: true, data: { sourceUuid: uuid, newName: "vm-old", canProceed: true, configFingerprint: "a".repeat(64), planFingerprint: "b".repeat(64) } });
const goodOut = JSON.stringify({ id: "clone-plan-2", ok: true, data: { sourceUuid: uuid, newName: "vm-copy", canProceed: true, configFingerprint: "a".repeat(64), planFingerprint: "b".repeat(64) } });

const parsedStale = S.parseClonePlanResponse(active, false, staleOut, "", "timeout", "bad json");
const parsedGood = S.parseClonePlanResponse(active, false, goodOut, "", "timeout", "bad json");
const canCommitGood = S.canCommitClonePlan(pending, parsedGood.plan, false, "");

let job = S.startCloneJobState(uuid, "vm-src", "vm-copy");
job = S.applyCloneStreamLine(job, JSON.stringify({ event: "stage", stage: "cloning", message: "Cloning..." }));
job = S.applyCloneStreamLine(job, JSON.stringify({ event: "log", line: "Allocating disk 50%" }));
job = S.applyCloneStreamLine(job, JSON.stringify({ event: "stage", stage: "verifying", message: "Verifying..." }));
const verifyingState = job.state;
job = S.applyCloneStreamLine(job, JSON.stringify({ event: "done", ok: true, data: { cloneUuid: "660e8400-e29b-41d4-a716-446655440001" } }));

let cancelJob = S.startCloneJobState(uuid, "vm-src", "vm-copy");
cancelJob = S.applyCloneStreamLine(cancelJob, JSON.stringify({
  event: "done", ok: false,
  error: { code: "CLONE_CANCELLED", message: "Cancelled", details: { partialArtifacts: ["/tmp/orphan.qcow2"] } }
}));

let crashJob = S.startCloneJobState(uuid, "vm-src", "vm-copy");
crashJob = S.finalizeCloneProcessExit(crashJob, 137, false);

const runningJob = S.startCloneJobState(uuid, "vm-src", "vm-copy");
const locksSource = S.isDomainLockedByClone(runningJob, uuid, "vm-src");
const locksDest = S.isDomainLockedByClone(runningJob, "770e8400-e29b-41d4-a716-446655440099", "vm-copy");
const unlocksOther = S.isDomainLockedByClone(runningJob, "880e8400-e29b-41d4-a716-446655440088", "unrelated-vm");
const unlocksAfterDone = S.isDomainLockedByClone(job, uuid, "vm-src");

return { parsedStale, canCommitGood, verifyingState, job, cancelJob, crashJob, locksSource, locksDest, unlocksOther, unlocksAfterDone };
"""
        )
        self.assertTrue(res["parsedStale"]["ignored"])
        self.assertTrue(res["canCommitGood"])
        self.assertEqual(res["verifyingState"], "verifying")
        self.assertEqual(res["job"]["state"], "succeeded")
        self.assertEqual(res["job"]["logLines"], ["Allocating disk 50%"])
        self.assertEqual(res["cancelJob"]["state"], "cancelled")
        self.assertEqual(res["cancelJob"]["partialArtifacts"], ["/tmp/orphan.qcow2"])
        self.assertEqual(res["crashJob"]["state"], "failed")
        self.assertTrue(res["locksSource"])
        self.assertTrue(res["locksDest"])
        self.assertFalse(res["unlocksOther"])
        self.assertFalse(res["unlocksAfterDone"])

    def test_pending_hardware_convergence_stays_locked_until_converged_or_deadline(self) -> None:
        widget_src = (REPO_ROOT / "BarWidget.qml").read_text(encoding="utf-8")
        self.assertIn("BackendState.hardwareReconcileSpecFromResponse(name, data)", widget_src)
        self.assertIn("BackendState.reconcileHardwareDetails(", widget_src)

        res = self._run_js_scenario(
            """
const st = S.createInitialState();
const u = "550e8400-e29b-41d4-a716-446655440000";
const msgs = {
  converged: "CONVERGED:%1",
  unresolved: "UNRESOLVED:%1",
  leftState: "LEFT:%1"
};

// 1. Backend returns unverified with LIVE_CONVERGENCE_PENDING for 1536 MiB
const spec = S.hardwareReconcileSpecFromResponse("vm-a", {
  outcome: "unverified",
  reconciliationRequired: true,
  requestedResources: { vcpus: null, memoryMiB: 1536 },
  live: { vcpus: "skipped", memory: "pending" }
});
S.markHardwareReconciling(st, u, spec, 1000);

// 2. Fresh details still report 1024 MiB -> MUST stay locked!
const rStillOld = S.reconcileHardwareDetails(st, u, {
  name: "vm-a",
  state: "running",
  liveHardware: { vcpusLiveCurrent: 2, memoryLiveCurrentKiB: 1024 * 1024, memoryLiveCurrentMiB: 1024 }
}, 3000, msgs);
const stillLockedAfterOldDetails = !!st.hardwareReconciling[u];

// 3. Fresh details report 1536.5 MiB (1573376 KiB != 1572864 KiB) -> MUST stay locked (KiB precision!)
const rHalfMib = S.reconcileHardwareDetails(st, u, {
  name: "vm-a",
  state: "running",
  liveHardware: { vcpusLiveCurrent: 2, memoryLiveCurrentKiB: 1573376, memoryLiveCurrentMiB: 1536 }
}, 5000, msgs);

// 4. Past 15s deadline without convergence -> transitions to unresolved (STILL locked!)
const rDeadline = S.reconcileHardwareDetails(st, u, {
  name: "vm-a",
  state: "running",
  liveHardware: { vcpusLiveCurrent: 2, memoryLiveCurrentKiB: 1024 * 1024, memoryLiveCurrentMiB: 1024 }
}, 20000, msgs);
const noticeUnresolved = st.statusNotice;
const lockedWhenUnresolved = !!(st.hardwareReconciling[u] && st.hardwareReconciling[u].phase === "unresolved");

// 5. Explicit user recovery action unlocks
S.dismissHardwareReconciliation(st, u);
const unlockedAfterDismiss = !st.hardwareReconciling[u];

// 6. Second cycle: converges cleanly at exact 1572864 KiB -> unlocks with converged notice
S.markHardwareReconciling(st, u, spec, 30000);
const rConverged = S.reconcileHardwareDetails(st, u, {
  name: "vm-a",
  state: "running",
  liveHardware: { vcpusLiveCurrent: 2, memoryLiveCurrentKiB: 1536 * 1024, memoryLiveCurrentMiB: 1536 }
}, 32000, msgs);
const unlockedAfterConverge = !st.hardwareReconciling[u];
const noticeConverged = st.statusNotice;

// 7. Third cycle: VM stops -> clears pending live lock cleanly
S.markHardwareReconciling(st, u, spec, 40000);
const rStopped = S.reconcileHardwareDetails(st, u, {
  name: "vm-a",
  state: "shutoff",
  liveHardware: { isActive: false }
}, 42000, msgs);
const unlockedAfterStop = !st.hardwareReconciling[u];
const noticeStopped = st.statusNotice;

return {
  spec,
  rStillOld,
  stillLockedAfterOldDetails,
  rHalfMib,
  rDeadline,
  noticeUnresolved,
  lockedWhenUnresolved,
  unlockedAfterDismiss,
  rConverged,
  unlockedAfterConverge,
  noticeConverged,
  rStopped,
  unlockedAfterStop,
  noticeStopped
};
"""
        )
        self.assertEqual(res["spec"]["mode"], "convergence")
        self.assertEqual(res["spec"]["pendingLiveMemKiB"], 1536 * 1024)
        self.assertTrue(res["rStillOld"]["locked"])
        self.assertEqual(res["rStillOld"]["phase"], "pending")
        self.assertTrue(res["stillLockedAfterOldDetails"])
        self.assertTrue(res["rHalfMib"]["locked"])
        self.assertTrue(res["rDeadline"]["locked"])
        self.assertEqual(res["rDeadline"]["phase"], "unresolved")
        self.assertEqual(res["noticeUnresolved"], "UNRESOLVED:vm-a")
        self.assertTrue(res["lockedWhenUnresolved"])
        self.assertTrue(res["unlockedAfterDismiss"])
        self.assertFalse(res["rConverged"]["locked"])
        self.assertTrue(res["rConverged"]["converged"])
        self.assertTrue(res["unlockedAfterConverge"])
        self.assertEqual(res["noticeConverged"], "CONVERGED:vm-a")
        self.assertFalse(res["rStopped"]["locked"])
        self.assertTrue(res["rStopped"]["leftState"])
        self.assertTrue(res["unlockedAfterStop"])
        self.assertEqual(res["noticeStopped"], "LEFT:vm-a")

    def test_phase71_response_independent_hw_deadline_and_reload_verified_unlock(self) -> None:
        res = self._run_js_scenario(
            """
const st = S.createInitialState();
const u = "11111111-1111-4111-8111-111111111111";
const msgs = { converged: "ok:%1", unresolved: "unresolved:%1", leftState: "left:%1" };
const spec = S.hardwareReconcileSpecFromResponse("vm-a", {
  outcome: "unverified",
  requestedResources: { vcpus: null, memoryMiB: 1536 },
  live: { vcpus: "skipped", memory: "pending" }
});
S.markHardwareReconciling(st, u, spec, 1000);

// 1. Before deadline, evaluateHardwareReconcileDeadlines returns false
const beforeDeadline = S.evaluateHardwareReconcileDeadlines(st, 10000, msgs);
// 2. Past 15s deadline WITHOUT ANY successful details response -> transitions to unresolved!
const atDeadline = S.evaluateHardwareReconcileDeadlines(st, 17000, msgs);
const phaseAfterDeadline = st.hardwareReconciling[u] ? st.hardwareReconciling[u].phase : "";
const noticeAfterDeadline = st.statusNotice;

// 3. User clicks Reload & Unlock -> lock stays active (pendingUnlock=true) until reload succeeds
const reqReload = S.requestHardwareReconcileReload(st, u);
const stillLockedDuringReload = !!(st.hardwareReconciling[u] && st.hardwareReconciling[u].pendingUnlock === true);

// 4. Reload fails (timeout/backend error) -> stays locked in unresolved phase with retryable notice!
const handledFail = S.handleHardwareReconcileReloadFailed(st, u, "Details timed out");
const stillLockedAfterFail = !!(st.hardwareReconciling[u] && st.hardwareReconciling[u].phase === "unresolved" && !st.hardwareReconciling[u].pendingUnlock);
const noticeAfterFail = st.statusNotice;

// 5. User retries Reload & Unlock and details fetch SUCCEEDS -> unlocks cleanly!
S.requestHardwareReconcileReload(st, u);
const rUnlocked = S.reconcileHardwareDetails(st, u, {
  name: "vm-a",
  state: "running",
  liveHardware: { vcpusLiveCurrent: 2, memoryLiveCurrentKiB: 1024 * 1024, memoryLiveCurrentMiB: 1024 }
}, 20000, msgs);
const unlockedAfterGoodReload = !st.hardwareReconciling[u];

return {
  beforeDeadline,
  atDeadline,
  phaseAfterDeadline,
  noticeAfterDeadline,
  reqReload,
  stillLockedDuringReload,
  handledFail,
  stillLockedAfterFail,
  noticeAfterFail,
  rUnlocked,
  unlockedAfterGoodReload
};
"""
        )
        self.assertFalse(res["beforeDeadline"])
        self.assertTrue(res["atDeadline"])
        self.assertEqual(res["phaseAfterDeadline"], "unresolved")
        self.assertEqual(res["noticeAfterDeadline"], "unresolved:vm-a")
        self.assertTrue(res["reqReload"])
        self.assertTrue(res["stillLockedDuringReload"])
        self.assertTrue(res["handledFail"])
        self.assertTrue(res["stillLockedAfterFail"])
        self.assertEqual(res["noticeAfterFail"], "Details timed out")
        self.assertTrue(res["rUnlocked"]["unlockedByReload"])
        self.assertTrue(res["unlockedAfterGoodReload"])

    def _run_quickshell_widget(self, backend: str, shell: str) -> str:
        qs = shutil.which("qs")
        if qs is None:
            self.skipTest("Quickshell is not installed")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "config"
            widget = root / "widget"
            (widget / "backend").mkdir(parents=True)
            shutil.copy(REPO_ROOT / "BarWidget.qml", widget / "Widget.qml")
            shutil.copy(BACKEND_STATE_JS, widget)
            (root / "Commons").mkdir()
            (root / "Ui").mkdir()
            for component, body in {
                "Commons/Translations": "QtObject { property url directory; function t(k) { return k } }",
                "Ui/BarWidget": "Item { property string moduleName; property var bar; property var settings; function setting(k,v) { return v } }",
                "Ui/BarIconButton": "Item { property var bar; property string text; property string labelText; property bool active; property string tooltipText; signal pressed(int b) }",
                "Ui/ShellIpc": "QtObject { property string target }",
                "widget/KvmPanel": "Item { property bool opened: true }",
            }.items():
                (root / f"{component}.qml").write_text("import QtQuick\n" + body)

            (widget / "backend/main.py").write_text(backend)
            (root / "shell.qml").write_text(shell)
            env = dict(os.environ, QT_QPA_PLATFORM="offscreen", XDG_RUNTIME_DIR=td, XDG_CACHE_HOME=td)
            proc = subprocess.run([qs, "--no-color", "-p", str(root / "shell.qml")],
                                  capture_output=True, text=True, timeout=10, env=env)
            output = proc.stdout + proc.stderr
            self.assertEqual(proc.returncode, 0, output)
            self.assertNotIn("TypeError", output)
            self.assertNotIn("ReferenceError", output)
            return output

    def test_quickshell_undefine_replaces_pending_inspection_and_rejects_invalid_replies(self) -> None:
        # Hold the first helper open with a complete reply buffered. Release the
        # startup inventory only then, so switching targets always overlaps it.
        backend = """
import json, sys, time
from pathlib import Path
ready = Path(__file__).resolve().parents[3] / "ready"
req = json.load(sys.stdin)
rid = req["id"]
data = {}
if req["action"] == "domain_undefine_plan":
    data = dict(uuid=req["params"]["uuid"], deleteStorage=False, canProceed=True)
    if rid == "wrong-id": rid = "old"
    if rid == "wrong-uuid": data["uuid"] = "A"
    if rid == "delete": data["deleteStorage"] = True
elif req["action"] == "capabilities":
    deadline = time.monotonic() + 4
    while not ready.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    data = dict(inventoryValid=True, domains=[], summary={}, tools={}, connection={"state":"rw"})
print(json.dumps(dict(id=rid, ok=True, data=data)), flush=True)
if rid == "failed": sys.exit(1)
if rid == "first":
    ready.touch()
    time.sleep(5)
"""
        shell = """
import QtQuick
import Quickshell
import "widget" as App
ShellRoot {
  App.Widget {
    id: widget
    property var remaining: ["wrong-id", "wrong-uuid", "delete", "failed"]
    Component.onCompleted: fetchUndefinePlan("A", "first")
    onHasInventoryChanged: if (hasInventory) {
      fetchUndefinePlan("B", "cancelled")
      clearUndefinePlan()
      fetchUndefinePlan("B", "second")
    }
    onUndefinePlanChanged: {
      if (!undefinePlan) return
      console.log("PLAN", undefinePlan.uuid, undefinePlan.requestId)
      Qt.callLater(nextCase)
    }
    onUndefinePlanErrorChanged: {
      if (!undefinePlanError) return
      console.log("REJECTED", undefinePlanError)
      Qt.callLater(nextCase)
    }
    function nextCase() {
      if (remaining.length) fetchUndefinePlan("B", remaining.shift())
      else Qt.quit()
    }
  }
}
"""
        output = self._run_quickshell_widget(backend, shell)
        self.assertEqual(output.count("PLAN "), 1, output)
        self.assertIn("PLAN B second", output)
        self.assertEqual(output.count("REJECTED error.invalidJson"), 4, output)

    def test_quickshell_snapshot_counts_follow_uuid_and_expire(self) -> None:
        backend = """
import json, sys
req = json.load(sys.stdin)
uuid = req["params"].get("uuid")
data = {"uuid": uuid}
if req["action"] in ("capabilities", "list_domains"):
    data = dict(inventoryValid=True, domains=[dict(uuid=u) for u in "ABC"],
                summary={}, tools={}, connection={"state":"rw"})
elif req["action"] == "snapshot_list":
    data.update(supported=uuid != "C", snapshots=[{}, {}] if uuid == "A" else [])
print(json.dumps(dict(id=req["id"], ok=True, data=data)))
"""
        shell = """
import QtQuick
import Quickshell
import "widget" as App
ShellRoot {
  App.Widget {
    id: widget
    onHasInventoryChanged: if (hasInventory) setExpandedDomain("A")
    onExpandedSnapshotsChanged: if (expandedSnapshots) Qt.callLater(next)
    function next() {
      if (expandedUuid === "A") setExpandedDomain("B")
      else if (expandedUuid === "B") setExpandedDomain("C")
      else {
        setExpandedDomain("")
        console.log("COUNTS", JSON.stringify(snapshotCounts))
        pendingActions = {A:"snapshot_delete"}
        updateSnapshotCount("A", {uuid:"A", supported:true, snapshots:[{},{}]})
        console.log("MUTATING", JSON.stringify(snapshotCounts))
        pendingActions = {}
        updateSnapshotCount("A", {uuid:"A", supported:true, snapshots:[{}]})
        console.log("REFRESHED", JSON.stringify(snapshotCounts))
        _state.domains = [{uuid:"B"},{uuid:"C"}]
        syncStateProperties()
        console.log("PRUNED", JSON.stringify(snapshotCounts))
        _state.inventoryStale = true
        syncStateProperties()
        console.log("STALE", JSON.stringify(snapshotCounts))
        Qt.quit()
      }
    }
  }
}
"""
        output = self._run_quickshell_widget(backend, shell)
        self.assertIn('COUNTS {"A":2,"B":0}', output)
        self.assertIn('MUTATING {"B":0}', output)
        self.assertIn('REFRESHED {"B":0,"A":1}', output)
        self.assertIn('PRUNED {"B":0}', output)
        self.assertIn('STALE {}', output)

    def test_quickshell_wizard_and_expanded_requests_are_independent(self) -> None:
        backend = """
import json, sys, time
req = json.load(sys.stdin)
p = req["params"]
action = req["action"]
uuid = p.get("uuid", "")
data = {"uuid": uuid}
if action in ("capabilities", "list_domains"):
    data = dict(inventoryValid=True, domains=[dict(uuid=u) for u in "ABC"],
                summary={}, tools={}, connection={"state":"rw"})
elif action == "wizard_capabilities":
    time.sleep(0.35)
    data = dict(osVariants=["defaults"])
elif action == "wizard_os_variants":
    data = dict(variants=[p["query"]])
elif action == "wizard_diagnose_iso":
    data = dict(path=p["isoPath"])
print(json.dumps(dict(id=req["id"], ok=True, data=data)), flush=True)
if uuid == "A" or (uuid == "B" and action != "domain_details"):
    time.sleep(2)
"""
        shell = """
import QtQuick
import Quickshell
import "widget" as App
ShellRoot {
  App.Widget {
    id: widget
    onHasInventoryChanged: if (hasInventory) {
      setExpandedDomain("A")
      fetchWizardCapabilities()
      next.start()
    }
    onDetailsErrorChanged: if (detailsError) console.log("BAD", detailsError)
    onExpandedDetailsChanged: if (expandedDetails && expandedDetails.uuid === "B") last.start()
    onExpandedStatsChanged: if (expandedStats && expandedStats.uuid !== "C") console.log("BAD stats")
    onExpandedSnapshotsChanged: if (expandedSnapshots && expandedSnapshots.uuid !== "C") console.log("BAD snapshots")
    Timer {
      id: next
      interval: 100
      onTriggered: {
        widget.searchWizardOsVariants("old")
        widget.searchWizardOsVariants("latest")
        widget.diagnoseIsoPath("/old")
        widget.diagnoseIsoPath("/new")
        widget.setExpandedDomain("B")
      }
    }
    Timer {
      id: last
      interval: 100
      onTriggered: {
        widget.setExpandedDomain("")
        widget.setExpandedDomain("C")
      }
    }
    Timer {
      interval: 50
      repeat: true
      running: true
      property int ticks: 0
      onTriggered: {
        if (widget.wizardCapabilities && !widget.wizardCapabilitiesLoading && !widget.isoDiagLoading
            && widget.isoDiagnostics && widget.isoDiagnostics.path === "/new"
            && widget.wizardOsVariants && widget.wizardOsVariants[0] === "latest" && !widget.detailsLoading
            && widget.expandedDetails && widget.expandedDetails.uuid === "C"
            && widget.expandedStats && widget.expandedStats.uuid === "C"
            && widget.expandedSnapshots && widget.expandedSnapshots.uuid === "C") {
          console.log("REQUESTS_OK")
          Qt.quit()
        } else if (++ticks > 60) Qt.quit()
      }
    }
  }
}
"""
        for delay in (0, 0.35):
            with self.subTest(capabilities_delay=delay):
                output = self._run_quickshell_widget(backend.replace("sleep(0.35)", f"sleep({delay})"), shell)
                self.assertNotIn("BAD", output)
                self.assertIn("REQUESTS_OK", output)

    def test_qt6_snapshot_confirmation_text_argument_order_and_data_loss_warning(self) -> None:
        qml6 = shutil.which("qml6")
        if qml6 is None:
            self.skipTest("qml6 is not installed")

        # Assert KvmPanel.qml uses the corrected .arg(n).arg(sn) order
        panel_src = (REPO_ROOT / "KvmPanel.qml").read_text(encoding="utf-8")
        self.assertIn('i18n.t("confirm.snapshotDeleteBody").arg(n).arg(sn)', panel_src)

        en_catalog = json.loads((REPO_ROOT / "i18n" / "en.json").read_text(encoding="utf-8"))
        qml_harness = f"""
import QtQuick

QtObject {{
  readonly property var catalog: {json.dumps(en_catalog)}
  function t(key) {{ return catalog[key] || key }}

  Component.onCompleted: {{
    var n = "debian-lab"
    var sn = "clean-install"
    var out = {{
      deleteTitle: t("confirm.snapshotDeleteTitle").arg(n).arg(sn),
      deleteBody: t("confirm.snapshotDeleteBody").arg(n).arg(sn),
      revertTitle: t("confirm.snapshotRevertTitle").arg(n).arg(sn),
      revertBody: t("confirm.snapshotRevertBody").arg(sn)
    }}
    console.log("QML_CONFIRM_JSON:" + JSON.stringify(out))
    Qt.quit()
  }}
}}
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
                timeout=10,
                env=env,
                check=False,
            )
        finally:
            tmp_path.unlink(missing_ok=True)

        combined = proc.stdout + "\n" + proc.stderr
        marker = "QML_CONFIRM_JSON:"
        line = next((ln for ln in combined.splitlines() if marker in ln), None)
        self.assertIsNotNone(line, msg=f"qml6 failed: {combined}")
        rendered = json.loads(line.split(marker, 1)[1])
        self.assertEqual(rendered["deleteTitle"], "Delete snapshot 'clean-install' from 'debian-lab'?")
        self.assertEqual(
            rendered["deleteBody"],
            "Permanently deletes snapshot 'clean-install' from 'debian-lab'. This cannot be undone.",
        )
        self.assertEqual(rendered["revertTitle"], "Revert 'debian-lab' to snapshot 'clean-install'?")
        self.assertIn("saved and unsaved disk changes", rendered["revertBody"])

    def test_qt6_qml_reactive_bindings_for_mutations_allowed_and_badge(self) -> None:
        qml6 = shutil.which("qml6")
        if qml6 is None:
            self.skipTest("qml6 is not installed")

        # Verify BarWidget.qml binds mutationsAllowed and badgeText to `root` (not `_state`).
        bar_src = (REPO_ROOT / "BarWidget.qml").read_text(encoding="utf-8")
        self.assertIn("BackendState.mutationsAllowed(root)", bar_src)
        self.assertIn("BackendState.badgeText(root)", bar_src)

        qml_harness = f"""
import QtQuick
import "{BACKEND_STATE_JS.as_uri()}" as BackendState

QtObject {{
  id: root
  property var _state: BackendState.createInitialState()
  property string connectionState: "loading"
  property int runningCount: 0
  property int totalCount: 0
  property bool hasInventory: false
  property bool inventoryStale: false
  property string lastError: ""

  readonly property bool mutationsAllowed: BackendState.mutationsAllowed(root)
  readonly property string badgeText: BackendState.badgeText(root)

  function sync() {{
    connectionState = _state.connectionState
    runningCount = _state.runningCount
    totalCount = _state.totalCount
    hasInventory = _state.hasInventory
    inventoryStale = _state.inventoryStale
    lastError = _state.lastError
  }}

  Component.onCompleted: {{
    var log = []
    log.push({{ stage: "initial", mutationsAllowed: mutationsAllowed, badgeText: badgeText }})

    // First-launch timeout must keep badge as "—" (never "0/0") and mutationsAllowed false
    BackendState.beginRefresh(_state)
    BackendState.handleTimeout(_state, "TIMEOUT")
    BackendState.handleProcessExit(_state, 15, "", "", "BAD_JSON")
    sync()
    log.push({{ stage: "first_timeout", mutationsAllowed: mutationsAllowed, badgeText: badgeText }})

    // Successful rw connection must flip mutationsAllowed to true and badge to "1/1"
    BackendState.beginRefresh(_state)
    BackendState.handleProcessExit(_state, 0, JSON.stringify({{
      ok: true,
      data: {{
        inventoryValid: true,
        connection: {{ uri: "qemu:///system", state: "rw", canRead: true, canWrite: true, libvirtVersion: "12.1.0", error: null }},
        summary: {{ total: 1, running: 1 }},
        domainIdentities: [{{ uuid: "550e8400-e29b-41d4-a716-446655440000", name: "vm-1", state: "running", persistent: true }}]
      }}
    }}), "", "BAD_JSON")
    sync()
    log.push({{ stage: "rw_connected", mutationsAllowed: mutationsAllowed, badgeText: badgeText }})

    // Watchdog timeout must flip mutationsAllowed back to false while preserving "1/1"
    BackendState.beginRefresh(_state)
    BackendState.handleTimeout(_state, "TIMEOUT")
    BackendState.handleProcessExit(_state, 15, "", "", "BAD_JSON")
    sync()
    log.push({{ stage: "watchdog_timeout", mutationsAllowed: mutationsAllowed, badgeText: badgeText }})

    // Recovery must flip mutationsAllowed back to true
    BackendState.beginRefresh(_state)
    BackendState.handleProcessExit(_state, 0, JSON.stringify({{
      ok: true,
      data: {{
        inventoryValid: true,
        connection: {{ uri: "qemu:///system", state: "rw", canRead: true, canWrite: true, libvirtVersion: "12.1.0", error: null }},
        summary: {{ total: 1, running: 1 }},
        domainIdentities: [{{ uuid: "550e8400-e29b-41d4-a716-446655440000", name: "vm-1", state: "running", persistent: true }}]
      }}
    }}), "", "BAD_JSON")
    sync()
    log.push({{ stage: "recovered", mutationsAllowed: mutationsAllowed, badgeText: badgeText }})

    console.log("QML_HARNESS_JSON:" + JSON.stringify(log))
    Qt.quit()
  }}
}}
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
                timeout=10,
                env=env,
                check=False,
            )
        finally:
            tmp_path.unlink(missing_ok=True)

        combined = proc.stdout + "\n" + proc.stderr
        marker = "QML_HARNESS_JSON:"
        line = next((ln for ln in combined.splitlines() if marker in ln), None)
        self.assertIsNotNone(line, msg=f"qml6 failed (rc={proc.returncode}): {combined}")
        events = json.loads(line.split(marker, 1)[1])
        self.assertEqual(
            events,
            [
                {"stage": "initial", "mutationsAllowed": False, "badgeText": "—"},
                {"stage": "first_timeout", "mutationsAllowed": False, "badgeText": "—"},
                {"stage": "rw_connected", "mutationsAllowed": True, "badgeText": "1/1"},
                {"stage": "watchdog_timeout", "mutationsAllowed": False, "badgeText": "1/1"},
                {"stage": "recovered", "mutationsAllowed": True, "badgeText": "1/1"},
            ],
        )


class MockFixturesTests(unittest.TestCase):
    def test_mock_snapshot_counts_match_the_expanded_history(self) -> None:
        domains = generate_mock_domains(200)
        for dom in domains[:4] + domains[-4:]:
            data = backend_main.build_mock_domain_details(dom["uuid"], dom["name"], dom["state"])
            snapshots = data["snapshots"]["snapshots"]
            self.assertEqual(len(snapshots), dom["snapshotCount"])
            for index, snap in enumerate(snapshots):
                self.assertEqual(snap["isCurrent"], index == 0)
                self.assertEqual(snap["childrenCount"], int(index > 0))
                self.assertEqual(snap["parent"], snapshots[index + 1]["name"] if index + 1 < len(snapshots) else None)

    def test_fixtures_cover_required_scales_and_match_generator(self) -> None:
        self.assertEqual(MOCK_COUNTS, (0, 1, 5, 20, 50))
        for count in MOCK_COUNTS:
            fixture_path = FIXTURES_DIR / f"mock_domains_{count}.json"
            self.assertTrue(fixture_path.is_file(), f"Missing fixture: {fixture_path}")
            loaded = json.loads(fixture_path.read_text(encoding="utf-8"))
            expected = build_mock_snapshot(count)
            self.assertEqual(loaded, expected)
            uuids = [d["uuid"] for d in loaded["domains"]]
            self.assertEqual(len(uuids), len(set(uuids)), "Mock domain UUIDs must be unique")
            for dom in loaded["domains"]:
                validate_uuid(dom["uuid"])
                self.assertNotEqual(dom.get("osName"), "hvm")

    def test_markup_edge_case_present_in_larger_sets(self) -> None:
        domains = generate_mock_domains(20)
        self.assertTrue(any("<b>" in d["name"] for d in domains))

    def test_phase71_mock_domain_details_match_selected_domain_profile(self) -> None:
        from backend.mock_data import build_mock_domain_details

        domains = generate_mock_domains(5)
        debian = next(d for d in domains if d["name"] == "debian-lab")
        det_debian = build_mock_domain_details(debian["uuid"], name=debian["name"], state=debian["state"])
        self.assertEqual(det_debian["details"]["vcpus"], 2)
        self.assertEqual(det_debian["details"]["currentMemoryMiB"], 2048)
        self.assertEqual(det_debian["details"]["firmware"], "bios")
        self.assertIsNone(det_debian["details"]["nvramPath"])
        self.assertFalse(det_debian["details"]["tpm"]["present"])
        self.assertEqual(det_debian["details"]["disks"][0]["source"], "/var/lib/libvirt/images/debian-lab.qcow2")
        self.assertEqual(det_debian["details"]["persistentHardware"]["vcpusCurrent"], 2)
        self.assertEqual(det_debian["details"]["persistentHardware"]["memoryCurrentMiB"], 2048)

        fedora = next(d for d in domains if d["name"] == "fedora-qa")
        det_fedora = build_mock_domain_details(fedora["uuid"], name=fedora["name"], state=fedora["state"])
        self.assertEqual(det_fedora["details"]["vcpus"], 4)
        self.assertEqual(det_fedora["details"]["currentMemoryMiB"], 8192)
        self.assertEqual(det_fedora["details"]["firmware"], "uefi")
        self.assertEqual(det_fedora["details"]["nvramPath"], "/var/lib/libvirt/qemu/nvram/fedora-qa_VARS.fd")
        self.assertEqual(det_fedora["details"]["disks"][0]["source"], "/var/lib/libvirt/images/fedora-qa.qcow2")


if __name__ == "__main__":
    unittest.main()
