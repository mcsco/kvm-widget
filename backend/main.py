#!/usr/bin/env python3
"""Async stdin/stdout JSON backend entrypoint for KVM Manager (Phase 0).

Reads one bounded UTF-8 JSON request object from stdin and writes one
structured JSON response object to stdout. Uses libvirt-python for libvirt
queries, enforces operation timeouts, and invokes external tools strictly via
argument arrays.
"""

from __future__ import annotations

import argparse
import getpass
import grp
import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable, TypeVar

# Ensure repo root is importable when invoked directly as `python3 backend/main.py`.
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from backend.cloning import inspect_clone_plan, main_stream_clone
from backend.details import (
    get_domain_details,
    get_domain_stats,
    set_domain_autostart,
)
from backend.disks import inspect_disk_relink_plan, relink_domain_disk
from backend.domains import (
    domain_lifecycle_action,
    domain_undefine,
    inspect_undefine_plan,
    list_domains,
    resolve_console_command,
)
from backend.hardware import set_hardware, set_hardware_persistent
from backend.importer import inspect_import_plan, main_stream_import
from backend.job_deadline import job_timeout
from backend.mock_data import (
    build_mock_domain_details,
    build_mock_host_networks,
    build_mock_pool_volumes,
    build_mock_snapshot,
    build_mock_storage_pools,
    build_mock_wizard_capabilities,
)
from backend.networking import (
    inspect_interface_network_plan,
    list_network_options,
    set_domain_interface_network,
)
from backend.networks import (
    inspect_network_stop_plan,
    list_host_networks,
    set_host_network_autostart,
    start_host_network,
    stop_host_network,
)
from backend.snapshots import (
    create_snapshot,
    delete_snapshot,
    list_snapshots,
    revert_snapshot,
)
from backend.storage import (
    create_directory_pool,
    diagnose_pool_path,
    diagnose_storage_path,
    list_pool_volumes,
    list_storage_pools,
    refresh_storage_pool,
    set_preferred_storage_pool,
    set_storage_pool_autostart,
    start_storage_pool,
    stop_storage_pool,
)
from backend.wizard import (
    diagnose_iso_path,
    inspect_create_vm_plan,
    inspect_wizard_capabilities,
    list_os_variants,
    main_stream_create,
    recommended_defaults_for_os,
)
from backend.xml_config import inspect_domain_config
from backend.validation import (
    DEFAULT_TIMEOUT_SECONDS,
    PRODUCTION_URI,
    BackendError,
    error_response,
    ok_response,
    validate_timeout,
    validate_uri,
    validate_uuid,
)

MAX_STDIN_BYTES = 65536
STREAM_RECOVERY_SECONDS = 10.0

EXTERNAL_TOOLS = (
    "virt-viewer",
    "remote-viewer",
    "virt-manager",
    "virt-install",
    "virt-clone",
    "qemu-img",
    "osinfo-query",
    "swtpm",
    "pkexec",
    "zenity",
    "kdialog",
)

# Standard libvirt virDomainState mapping.
DOMAIN_STATE_MAP = {
    0: "nostate",
    1: "running",
    2: "blocked",
    3: "paused",
    4: "shutdown",
    5: "shutoff",
    6: "crashed",
    7: "pmsuspended",
}

_T = TypeVar("_T")
_STALLED_DAEMON_THREADS = False


def run_with_timeout(
    fn: Callable[[], _T],
    timeout: float,
    *,
    operation: str,
) -> _T:
    """Execute ``fn`` with a strict wall-clock deadline using a daemon worker."""
    global _STALLED_DAEMON_THREADS
    bounded_timeout = validate_timeout(timeout)
    outcome: dict[str, Any] = {}

    def _target() -> None:
        try:
            outcome["value"] = fn()
        except BaseException as exc:  # noqa: BLE001
            outcome["error"] = exc

    worker = threading.Thread(target=_target, name=f"kvm-{operation}", daemon=True)
    worker.start()
    worker.join(bounded_timeout)

    if worker.is_alive():
        _STALLED_DAEMON_THREADS = True
        raise BackendError(
            "OPERATION_TIMEOUT",
            f"Operation '{operation}' timed out after {bounded_timeout:g}s.",
            details={"operation": operation, "timeoutSeconds": bounded_timeout},
        )

    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


def run_command_argv(
    argv: list[str],
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Execute an external binary safely with shell=False and an explicit timeout."""
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise BackendError("INVALID_COMMAND", "Command arguments must be a non-empty list of strings.")
    if os.path.basename(argv[0]) == "sudo":
        raise BackendError("FORBIDDEN_COMMAND", "sudo execution is forbidden inside KVM Manager.")

    bounded_timeout = validate_timeout(timeout)
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=bounded_timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise BackendError(
            "COMMAND_NOT_FOUND",
            f"Required binary not found: {argv[0]}",
            details={"binary": argv[0]},
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise BackendError(
            "COMMAND_TIMEOUT",
            f"Command timed out after {bounded_timeout:g}s.",
            details={"binary": argv[0], "timeoutSeconds": bounded_timeout},
        ) from exc

    return {
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def _collect_group_diagnostics() -> dict[str, Any]:
    """Collect libvirt group membership as a diagnostic hint only."""
    user = getpass.getuser()
    group_names: list[str] = []
    try:
        gids = set(os.getgroups())
        gids.add(os.getgid())
        for gid in sorted(gids):
            try:
                group_names.append(grp.getgrgid(gid).gr_name)
            except KeyError:
                continue
    except OSError:
        group_names = []

    return {
        "user": user,
        "inLibvirtGroup": "libvirt" in group_names,
        "groups": group_names,
    }


def _detect_tools() -> dict[str, bool]:
    """Report availability of optional/external virtualization binaries."""
    return {tool: shutil.which(tool) is not None for tool in EXTERNAL_TOOLS}


def _format_libvirt_version(raw_version: int) -> str:
    major = raw_version // 1_000_000
    minor = (raw_version % 1_000_000) // 1_000
    patch = raw_version % 1_000
    return f"{major}.{minor}.{patch}"


def _probe_libvirt(uri: str) -> dict[str, Any]:
    """Connect to libvirt (rw -> ro -> unavailable) and gather Phase 0 probe info.

    When libvirt is unavailable, ``inventoryValid`` is ``False`` and ``summary``
    and ``domainIdentities`` are ``None`` so callers never mistake a connection
    failure for an empty host with zero VMs.
    """
    try:
        import libvirt  # type: ignore[import-not-found]
    except ImportError as exc:
        return {
            "inventoryValid": False,
            "connection": {
                "uri": uri,
                "state": "unavailable",
                "canRead": False,
                "canWrite": False,
                "libvirtVersion": None,
                "error": f"libvirt-python is not installed: {exc}",
            },
            "summary": None,
            "domainIdentities": None,
        }

    # Prevent C-level libvirt error messages from leaking onto stderr.
    libvirt.registerErrorHandler(lambda _ctx, _err: None, None)

    conn = None
    state = "unavailable"
    last_error: str | None = None

    try:
        conn = libvirt.open(uri)
        if conn is not None:
            state = "rw"
    except libvirt.libvirtError as exc:
        last_error = str(exc)

    if conn is None:
        try:
            conn = libvirt.openReadOnly(uri)
            if conn is not None:
                state = "ro"
        except libvirt.libvirtError as exc:
            last_error = str(exc)

    if conn is None:
        return {
            "inventoryValid": False,
            "connection": {
                "uri": uri,
                "state": "unavailable",
                "canRead": False,
                "canWrite": False,
                "libvirtVersion": None,
                "error": last_error or "Unable to connect to libvirt.",
            },
            "summary": None,
            "domainIdentities": None,
        }

    try:
        try:
            raw_ver = conn.getLibVersion()
            version_str = _format_libvirt_version(raw_ver)
        except libvirt.libvirtError:
            version_str = None

        domains = conn.listAllDomains(0)
        identities: list[dict[str, Any]] = []
        running = 0
        for dom in domains:
            dom_state_code, _reason = dom.state()
            dom_state = DOMAIN_STATE_MAP.get(dom_state_code, "nostate")
            if dom_state == "running":
                running += 1
            identities.append(
                {
                    "uuid": dom.UUIDString().lower(),
                    "name": dom.name(),
                    "state": dom_state,
                    "persistent": bool(dom.isPersistent()),
                }
            )

        return {
            "inventoryValid": True,
            "connection": {
                "uri": uri,
                "state": state,
                "canRead": True,
                "canWrite": state == "rw",
                "libvirtVersion": version_str,
                "error": last_error if state == "ro" else None,
            },
            "summary": {
                "total": len(identities),
                "running": running,
            },
            "domainIdentities": identities,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _optional_bool_param(params: dict[str, Any], key: str, default: bool) -> bool:
    """Validate an optional boolean IPC parameter strictly (rejecting strings like 'false')."""
    if key not in params:
        return default
    val = params[key]
    if not isinstance(val, bool):
        raise BackendError("INVALID_PARAM", f"Parameter '{key}' must be a boolean.")
    return val


def handle_request(
    request: dict[str, Any],
    *,
    default_uri: str = PRODUCTION_URI,
    allow_test_uri: bool = False,
) -> dict[str, Any]:
    """Dispatch a validated JSON request object and return a JSON envelope."""
    if not isinstance(request, dict):
        return error_response("INVALID_REQUEST", "Request payload must be a JSON object.")

    req_id = request.get("id")
    if req_id is not None and not isinstance(req_id, str):
        return error_response("INVALID_REQUEST", "Request 'id' must be a string if provided.")

    action = request.get("action")
    if not isinstance(action, str) or not action:
        return error_response(
            "INVALID_REQUEST",
            "Request must include a non-empty 'action' string.",
            request_id=req_id,
        )

    params = request.get("params")
    if params is None:
        params = {}
    elif not isinstance(params, dict):
        return error_response(
            "INVALID_REQUEST",
            "Request 'params' must be a JSON object.",
            request_id=req_id,
        )

    try:
        op_timeout = validate_timeout(request.get("timeout"))

        if action == "ping":
            return ok_response({"status": "pong"}, request_id=req_id)

        if action in ("health", "capabilities"):
            # Only fall back to default_uri when 'uri' is omitted; explicit null/"" are rejected.
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)

            def _collect_capabilities() -> dict[str, Any]:
                probe = _probe_libvirt(uri)
                return {
                    "inventoryValid": probe["inventoryValid"],
                    "connection": probe["connection"],
                    "summary": probe["summary"],
                    "domainIdentities": probe["domainIdentities"],
                    "diagnostics": _collect_group_diagnostics(),
                    "tools": _detect_tools(),
                }

            result = run_with_timeout(_collect_capabilities, op_timeout, operation=action)
            return ok_response(result, request_id=req_id)

        if action == "list_domains":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            result = run_with_timeout(lambda: list_domains(uri), op_timeout, operation=action)
            return ok_response(result, request_id=req_id)

        if action in (
            "domain_start",
            "domain_shutdown",
            "domain_reboot",
            "domain_suspend",
            "domain_resume",
            "domain_force_off",
        ):
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            lifecycle_op = action.removeprefix("domain_")
            result = run_with_timeout(
                lambda: domain_lifecycle_action(uri, dom_uuid, lifecycle_op),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_console_command":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: resolve_console_command(uri, dom_uuid),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_undefine_plan":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            delete_storage = bool(params.get("deleteStorage", False))
            result = run_with_timeout(
                lambda: inspect_undefine_plan(uri, dom_uuid, delete_storage=delete_storage),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_undefine_with_storage":
            raise BackendError(
                "FEATURE_DISABLED",
                (
                    "Undefine + delete storage is temporarily disabled pending additional "
                    "ownership and atomic deletion safeguards. Use 'Undefine (keep disk)' "
                    "or remove storage in virt-manager."
                ),
            )

        if action == "domain_undefine":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: domain_undefine(uri, dom_uuid, delete_storage=False),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_config_inspect":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: inspect_domain_config(uri, dom_uuid),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_details":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: get_domain_details(uri, dom_uuid),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_stats":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: get_domain_stats(uri, dom_uuid),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_clone_inspect":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            new_name = params.get("newName")
            storage_dir = params.get("storageDir")
            custom_files = params.get("customFiles") if isinstance(params.get("customFiles"), dict) else None
            result = run_with_timeout(
                lambda: inspect_clone_plan(
                    uri,
                    dom_uuid,
                    new_name=new_name,
                    storage_dir=storage_dir,
                    custom_files=custom_files,
                ),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "network_options":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            result = run_with_timeout(
                lambda: list_network_options(uri),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_interface_network_inspect":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            mac = params.get("mac")
            scope = params.get("scope", "persistent")
            new_type = params.get("type")
            new_source = params.get("source")
            result = run_with_timeout(
                lambda: inspect_interface_network_plan(
                    uri,
                    dom_uuid,
                    mac=mac,
                    scope=scope,
                    new_type=new_type,
                    new_source=new_source,
                ),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_interface_network_set":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            mac = params.get("mac")
            scope = params.get("scope", "persistent")
            new_type = params.get("type")
            new_source = params.get("source")
            cfg_fp = params.get("configFingerprint")
            live_fp = params.get("liveFingerprint")
            result = run_with_timeout(
                lambda: set_domain_interface_network(
                    uri,
                    dom_uuid,
                    mac=mac,
                    scope=scope,
                    new_type=new_type,
                    new_source=new_source,
                    expected_config_fingerprint=cfg_fp,
                    expected_live_fingerprint=live_fp,
                ),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_disk_relink_inspect":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            target_dev = params.get("target")
            new_path = params.get("newPath")
            result = run_with_timeout(
                lambda: inspect_disk_relink_plan(
                    uri,
                    dom_uuid,
                    target_dev=target_dev,
                    new_path=new_path,
                ),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_disk_relink":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            target_dev = params.get("target")
            new_path = params.get("newPath")
            orig_src = params.get("expectedOriginalSource")
            cfg_fp = params.get("configFingerprint")
            plan_fp = params.get("planFingerprint")
            result = run_with_timeout(
                lambda: relink_domain_disk(
                    uri,
                    dom_uuid,
                    target_dev=target_dev,
                    new_path=new_path,
                    expected_original_source=orig_src,
                    expected_config_fingerprint=cfg_fp,
                    expected_plan_fingerprint=plan_fp,
                ),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_set_hardware":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            scope = params.get("scope", "persistent")
            vcpus = params.get("vcpus")
            memory_mib = params.get("memoryMiB")
            cfg_fp = params.get("configFingerprint")
            live_fp = params.get("liveFingerprint")
            result = run_with_timeout(
                lambda: set_hardware(
                    uri,
                    dom_uuid,
                    scope=scope,
                    vcpus=vcpus,
                    memory_mib=memory_mib,
                    expected_config_fingerprint=cfg_fp,
                    expected_live_fingerprint=live_fp,
                ),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_set_hardware_persistent":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            vcpus = params.get("vcpus")
            memory_mib = params.get("memoryMiB")
            expected_fp = params.get("configFingerprint")
            result = run_with_timeout(
                lambda: set_hardware_persistent(
                    uri,
                    dom_uuid,
                    vcpus=vcpus,
                    memory_mib=memory_mib,
                    expected_fingerprint=expected_fp,
                ),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "domain_set_autostart":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            enabled = params.get("enabled")
            if not isinstance(enabled, bool):
                raise BackendError("INVALID_PARAM", "Parameter 'enabled' must be a boolean.")
            result = run_with_timeout(
                lambda: set_domain_autostart(uri, dom_uuid, enabled),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "snapshot_list":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: list_snapshots(uri, dom_uuid),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "snapshot_create":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            snap_name = params.get("name")
            snap_desc = params.get("description", "")
            result = run_with_timeout(
                lambda: create_snapshot(uri, dom_uuid, snap_name, snap_desc),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "snapshot_revert":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            snap_name = params.get("name")
            snap_fp = params.get("fingerprint")
            result = run_with_timeout(
                lambda: revert_snapshot(uri, dom_uuid, snap_name, snap_fp),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "snapshot_delete":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            dom_uuid = validate_uuid(params.get("uuid"))
            snap_name = params.get("name")
            snap_fp = params.get("fingerprint")
            result = run_with_timeout(
                lambda: delete_snapshot(uri, dom_uuid, snap_name, snap_fp),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "host_networks_list":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            result = run_with_timeout(lambda: list_host_networks(uri), op_timeout, operation=action)
            return ok_response(result, request_id=req_id)

        if action == "network_stop_inspect":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            net_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: inspect_network_stop_plan(uri, net_uuid),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "network_start":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            net_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: start_host_network(uri, net_uuid),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "network_stop":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            net_uuid = validate_uuid(params.get("uuid"))
            confirm_affected = _optional_bool_param(params, "confirmAffected", False)
            plan_fp = params.get("planFingerprint")
            result = run_with_timeout(
                lambda: stop_host_network(
                    uri,
                    net_uuid,
                    confirm_affected=confirm_affected,
                    expected_plan_fingerprint=plan_fp,
                ),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "network_set_autostart":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            net_uuid = validate_uuid(params.get("uuid"))
            enabled = params.get("enabled")
            if not isinstance(enabled, bool):
                raise BackendError("INVALID_PARAM", "Parameter 'enabled' must be a boolean.")
            result = run_with_timeout(
                lambda: set_host_network_autostart(uri, net_uuid, enabled=enabled),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "storage_pools_list":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            result = run_with_timeout(lambda: list_storage_pools(uri), op_timeout, operation=action)
            return ok_response(result, request_id=req_id)

        if action == "storage_pool_volumes":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            pool_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: list_pool_volumes(uri, pool_uuid),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "storage_pool_create":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            autostart = _optional_bool_param(params, "autostart", True)
            start = _optional_bool_param(params, "start", True)
            create_directory = _optional_bool_param(params, "createDirectory", False)
            set_as_preferred = _optional_bool_param(params, "setAsPreferred", False)
            result = run_with_timeout(
                lambda: create_directory_pool(
                    uri,
                    name=params.get("name"),
                    path=params.get("path"),
                    autostart=autostart,
                    start=start,
                    create_directory=create_directory,
                    set_as_preferred=set_as_preferred,
                ),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "storage_pool_refresh":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            pool_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: refresh_storage_pool(uri, pool_uuid),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "storage_pool_start":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            pool_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: start_storage_pool(uri, pool_uuid),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "storage_pool_stop":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            pool_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: stop_storage_pool(uri, pool_uuid),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "storage_pool_set_autostart":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            pool_uuid = validate_uuid(params.get("uuid"))
            enabled = params.get("enabled")
            if not isinstance(enabled, bool):
                raise BackendError("INVALID_PARAM", "Parameter 'enabled' must be a boolean.")
            result = run_with_timeout(
                lambda: set_storage_pool_autostart(uri, pool_uuid, enabled=enabled),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "storage_pool_set_preferred":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            pool_uuid = validate_uuid(params.get("uuid"))
            result = run_with_timeout(
                lambda: set_preferred_storage_pool(uri, pool_uuid),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "storage_diagnose_pool_path":
            path = params.get("path")
            result = run_with_timeout(lambda: diagnose_pool_path(path), op_timeout, operation=action)
            return ok_response(result, request_id=req_id)

        if action == "storage_diagnose_path":
            path = params.get("path")
            require_write = _optional_bool_param(params, "requireWrite", True)
            result = run_with_timeout(
                lambda: diagnose_storage_path(path, require_write=require_write),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "wizard_capabilities":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            result = run_with_timeout(
                lambda: inspect_wizard_capabilities(uri),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "wizard_os_variants":
            query = params.get("query", "")
            if not isinstance(query, str):
                raise BackendError("INVALID_PARAM", "Parameter 'query' must be a string.")
            raw_limit = params.get("limit", 80)
            if isinstance(raw_limit, bool) or not isinstance(raw_limit, int) or raw_limit < 1 or raw_limit > 500:
                raise BackendError("INVALID_PARAM", "Parameter 'limit' must be an integer between 1 and 500.")
            result = run_with_timeout(
                lambda: {"variants": list_os_variants(query=query, limit=raw_limit)},
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "wizard_os_defaults":
            os_variant = params.get("osVariant") or "generic"
            if not isinstance(os_variant, str):
                raise BackendError("INVALID_PARAM", "Parameter 'osVariant' must be a string.")
            family = params.get("family")
            if family is not None and not isinstance(family, str):
                raise BackendError("INVALID_PARAM", "Parameter 'family' must be a string.")
            uefi_avail = _optional_bool_param(params, "uefiAvailable", False)
            swtpm_avail = _optional_bool_param(params, "swtpmAvailable", False)
            result = recommended_defaults_for_os(
                os_variant,
                family=family,
                uefi_available=uefi_avail,
                swtpm_available=swtpm_avail,
            )
            return ok_response(result, request_id=req_id)

        if action == "wizard_diagnose_iso":
            iso_path = params.get("isoPath")
            result = run_with_timeout(
                lambda: diagnose_iso_path(iso_path),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "wizard_create_inspect":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            spec = params.get("spec") if isinstance(params.get("spec"), dict) else params
            result = run_with_timeout(
                lambda: inspect_create_vm_plan(uri, spec),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "import_inspect":
            requested_uri = params["uri"] if "uri" in params else default_uri
            uri = validate_uri(requested_uri, allow_test=allow_test_uri)
            spec = params.get("spec") if isinstance(params.get("spec"), dict) else params
            result = run_with_timeout(
                lambda: inspect_import_plan(uri, spec),
                op_timeout,
                operation=action,
            )
            return ok_response(result, request_id=req_id)

        if action == "mock_wizard_capabilities":
            return ok_response(build_mock_wizard_capabilities(), request_id=req_id)

        if action == "mock_host_resources":
            return ok_response(
                {
                    "networks": build_mock_host_networks(),
                    "storage": build_mock_storage_pools(),
                },
                request_id=req_id,
            )

        if action == "mock_pool_volumes":
            pool_uuid = validate_uuid(params.get("uuid"))
            return ok_response(build_mock_pool_volumes(pool_uuid), request_id=req_id)

        if action == "mock_domain_details":
            dom_uuid = validate_uuid(params.get("uuid"))
            dom_name = str(params.get("name") or "mock-vm")
            dom_state = str(params.get("state") or "running")
            return ok_response(
                build_mock_domain_details(dom_uuid, name=dom_name, state=dom_state),
                request_id=req_id,
            )

        if action == "mock_domains":
            count = params.get("count", 0)
            if isinstance(count, bool) or not isinstance(count, int) or count < 0 or count > 200:
                raise BackendError(
                    "INVALID_PARAM",
                    "Parameter 'count' must be an integer between 0 and 200.",
                )
            return ok_response(build_mock_snapshot(count), request_id=req_id)

        raise BackendError("UNKNOWN_ACTION", f"Unsupported backend action: {action!r}.")
    except BackendError as exc:
        return error_response(exc.code, exc.message, details=exc.details, request_id=req_id)
    except Exception as exc:  # pragma: no cover - defensive catch-all
        return error_response("INTERNAL_ERROR", f"Unexpected backend error: {exc}", request_id=req_id)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="KVM Manager JSON stdin/stdout backend.")
    parser.add_argument(
        "--uri",
        default=PRODUCTION_URI,
        help=f"Default libvirt URI (production default: {PRODUCTION_URI}).",
    )
    parser.add_argument(
        "--allow-test-uri",
        action="store_true",
        help="Allow test:///default URI for automated testing.",
    )
    parser.add_argument(
        "--stream-clone",
        action="store_true",
        help="Run a streaming asynchronous virt-clone job emitting NDJSON events on stdout.",
    )
    parser.add_argument(
        "--stream-create",
        action="store_true",
        help="Run a streaming asynchronous virt-install VM creation job emitting NDJSON events on stdout.",
    )
    parser.add_argument(
        "--stream-import",
        action="store_true",
        help="Run a streaming asynchronous OVA/VMDK import job emitting NDJSON events on stdout.",
    )
    return parser.parse_args(argv)


def _write_json(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    global _STALLED_DAEMON_THREADS
    _STALLED_DAEMON_THREADS = False

    args = _parse_args(argv)
    allow_test = args.allow_test_uri or os.environ.get("KVM_WIDGET_ALLOW_TEST_URI") == "1"

    try:
        default_uri = validate_uri(args.uri, allow_test=allow_test)
    except BackendError as exc:
        _write_json(error_response(exc.code, exc.message, details=exc.details))
        return 0

    raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
    if len(raw_bytes) > MAX_STDIN_BYTES:
        _write_json(
            error_response("PAYLOAD_TOO_LARGE", f"Request exceeds {MAX_STDIN_BYTES} bytes.")
        )
        return 0

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        _write_json(
            error_response("INVALID_ENCODING", f"Request stdin must be valid UTF-8: {exc.reason}")
        )
        return 0

    if not raw_text.strip():
        _write_json(
            error_response("EMPTY_REQUEST", "Expected a JSON request object on stdin.")
        )
        return 0

    try:
        payload = json.loads(raw_text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        _write_json(error_response("INVALID_JSON", f"Malformed JSON request: {msg}"))
        return 0

    if args.stream_clone or args.stream_create or args.stream_import:
        if not isinstance(payload, dict):
            _write_json({"event": "done", "ok": False, "error": {"code": "INVALID_REQUEST", "message": "Request payload must be a JSON object.", "details": {}}})
            return 0
        try:
            seconds = job_timeout(payload.get("timeout"))
        except BackendError as exc:
            _write_json({"event": "done", "id": payload.get("id"), "ok": False,
                         "error": {"code": exc.code, "message": exc.message, "details": {}}})
            return 0

        # Each invocation owns one stream. Normally the job cancels its process
        # group, verifies termination and reports artifacts at the deadline.
        # A blocked driver call can prevent even recovery from returning.
        def _stalled_stream() -> None:
            try:
                _write_json({
                    "event": "done", "id": payload.get("id"), "ok": False,
                    "error": {
                        "code": "OPERATION_TIMEOUT",
                        "message": "Job timed out and recovery stalled. Check the VM, storage and running tools before retrying.",
                        "details": {"timeoutSeconds": seconds, "terminationConfirmed": False,
                                    "artifactsVerified": False, "partialArtifacts": []},
                    },
                })
            finally:
                os._exit(0)

        watchdog = threading.Timer(seconds + STREAM_RECOVERY_SECONDS, _stalled_stream)
        watchdog.daemon = True
        watchdog.start()
        try:
            stream = main_stream_clone if args.stream_clone else main_stream_create if args.stream_create else main_stream_import
            return stream(payload, default_uri=default_uri, allow_test_uri=allow_test)
        finally:
            watchdog.cancel()

    response = handle_request(payload, default_uri=default_uri, allow_test_uri=allow_test)
    _write_json(response)

    if _STALLED_DAEMON_THREADS:
        os._exit(0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
