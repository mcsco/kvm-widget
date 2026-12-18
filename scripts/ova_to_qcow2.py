#!/usr/bin/env python3
"""Standalone non-interactive OVA/VMDK to QCOW2 converter and local KVM importer.

Shares ``backend.importer`` security, archive-validation, integrity-verification,
and preserve-and-report cancellation safeguards with the KVM Manager Omarchy plugin.

Examples:
  Convert only (no libvirt VM creation):
    ./scripts/ova_to_qcow2.py --source /path/to/appliance.ova --name my-vm \\
        --dest-dir /var/lib/libvirt/images --no-create

  Convert and import into local KVM (qemu:///system):
    ./scripts/ova_to_qcow2.py --source /path/to/disk.vmdk.gz --name my-vm \\
        --pool-uuid <pool-uuid> --vcpus 2 --memory 2048 --os-variant generic \\
        --network-type network --network-source default
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from backend.importer import inspect_import_plan, run_import_job
from backend.validation import PRODUCTION_URI, BackendError, validate_uri


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Convert .ova / .vmdk / .vmdk.gz to .qcow2 and optionally import into local KVM.",
    )
    p.add_argument("--source", required=True, help="Absolute path to .ova, .vmdk, or .vmdk.gz source file.")
    p.add_argument("--name", required=True, help="Target VM / output .qcow2 base name (validated resource name).")
    p.add_argument("--pool-uuid", default=None, help="Target libvirt directory storage pool UUID.")
    p.add_argument("--dest-dir", default=None, help="Absolute destination directory (allowed with --no-create).")
    p.add_argument("--no-create", action="store_true", help="Convert to .qcow2 only; do not define a libvirt VM.")
    p.add_argument("--vcpus", type=int, default=2, help="Number of vCPUs for imported VM (default: 2).")
    p.add_argument("--memory", type=int, default=2048, help="Memory in MiB for imported VM (default: 2048).")
    p.add_argument("--os-variant", default="generic", help="osinfo short-id (default: generic).")
    p.add_argument("--firmware", choices=("bios", "uefi"), default="bios", help="VM firmware (default: bios).")
    p.add_argument("--tpm", action="store_true", help="Attach TPM 2.0 emulator (requires swtpm).")
    p.add_argument("--disk-bus", choices=("virtio", "sata", "scsi"), default="virtio", help="Disk bus (default: virtio).")
    p.add_argument("--network-type", choices=("network", "bridge"), default="network", help="Network attachment type.")
    p.add_argument("--network-source", default="default", help="Libvirt virtual network or host bridge name.")
    p.add_argument("--nic-model", choices=("virtio", "e1000e", "rtl8139"), default="virtio", help="NIC model.")
    p.add_argument("--uri", default=PRODUCTION_URI, help=f"Libvirt URI (default: {PRODUCTION_URI}).")
    p.add_argument("--allow-test-uri", action="store_true", help="Allow test:///default URI for automated testing.")
    p.add_argument("--json", action="store_true", help="Emit structured NDJSON progress and result lines.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    allow_test = args.allow_test_uri or os.environ.get("KVM_WIDGET_ALLOW_TEST_URI") == "1"

    def _emit(ev: dict[str, Any]) -> None:
        if args.json:
            sys.stdout.write(json.dumps(ev, separators=(",", ":")) + "\n")
            sys.stdout.flush()
            return
        kind = ev.get("event")
        if kind == "stage":
            sys.stdout.write(f"[{ev.get('stage', '')}] {ev.get('message', '')}\n")
        elif kind == "log":
            sys.stdout.write(f"{ev.get('line', '')}\n")
        sys.stdout.flush()

    try:
        need_uri = (not args.no_create) or (args.pool_uuid is not None)
        uri: str | None = validate_uri(args.uri, allow_test=allow_test) if need_uri else None
        spec: dict[str, Any] = {
            "convertOnly": bool(args.no_create),
            "name": args.name,
            "sourcePath": args.source,
            "poolUuid": args.pool_uuid,
            "destDir": args.dest_dir,
            "vcpus": args.vcpus,
            "memoryMiB": args.memory,
            "osVariant": args.os_variant,
            "firmware": args.firmware,
            "tpm": bool(args.tpm),
            "diskBus": args.disk_bus,
            "networkType": args.network_type,
            "networkSource": args.network_source,
            "nicModel": args.nic_model,
        }
        plan = inspect_import_plan(uri, spec)
        if not plan["canProceed"]:
            raise BackendError(
                "IMPORT_BLOCKED",
                "; ".join(plan["blockers"]) or "Import preflight checks failed.",
                details={"blockers": plan["blockers"]},
            )
        result = run_import_job(
            uri,
            spec,
            expected_plan_fingerprint=plan["planFingerprint"],
            emit=_emit,
        )
        if args.json:
            sys.stdout.write(json.dumps({"event": "done", "ok": True, "data": result}, separators=(",", ":")) + "\n")
        else:
            if result.get("convertOnly"):
                sys.stdout.write(f"Converted successfully: {result['diskPath']}\n")
            else:
                sys.stdout.write(f"Imported VM '{result['name']}' (UUID {result['uuid']}) -> {result['diskPath']}\n")
        sys.stdout.flush()
        return 0
    except BackendError as exc:
        if args.json:
            sys.stdout.write(
                json.dumps(
                    {"event": "done", "ok": False, "error": {"code": exc.code, "message": exc.message, "details": exc.details or {}}},
                    separators=(",", ":"),
                )
                + "\n"
            )
            sys.stdout.flush()
        else:
            sys.stderr.write(f"ERROR [{exc.code}]: {exc.message}\n")
            partials = (exc.details or {}).get("partialArtifacts") or []
            if partials:
                sys.stderr.write("Preserved artifacts for manual review:\n")
                for p in partials:
                    sys.stderr.write(f"  - {p}\n")
            sys.stderr.flush()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
