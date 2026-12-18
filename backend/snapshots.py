"""Phase 2.2 snapshot discovery, strict offline support matrix, fingerprinting, and CRUD.

Known libvirt limitations:
- Libvirt does not offer an atomic compare-and-mutate snapshot API; revalidating
  domain state, managed-save status, and snapshot fingerprint immediately before
  mutation minimizes the race window but cannot eliminate a concurrent change
  between the final check and libvirt's execution.
- Libvirt records snapshot ``creationTime`` with 1-second granularity; deleting
  and recreating an identical snapshot XML within the same second can yield an
  identical SHA-256 fingerprint.
"""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from typing import Any

from backend.domains import (
    _domain_state_name,
    _import_libvirt,
    _lookup_domain_by_uuid,
    extract_domain_xml_metadata,
    open_connection,
)
from backend.validation import (
    PRODUCTION_URI,
    BackendError,
    validate_resource_name,
    validate_uuid,
)
from backend.xml_config import compare_domain_disks_to_snapshot

MAX_DESCRIPTION_LEN = 500
_FINGERPRINT_RE = re.compile(r"\A[0-9a-f]{64}\Z")


def _check_managed_save(dom: Any, libvirt_mod: Any) -> tuple[bool, str | None]:
    """Fail-closed managed-save check (tolerates VIR_ERR_NO_SUPPORT)."""
    no_support = int(getattr(libvirt_mod, "VIR_ERR_NO_SUPPORT", -1))
    try:
        return bool(dom.hasManagedSaveImage(0)), None
    except Exception as exc:
        err_code = exc.get_error_code() if hasattr(exc, "get_error_code") else None
        if err_code == no_support:
            return False, None
        return False, f"Unable to verify managed-save state: {exc}"


def _extract_writable_disk_targets(xml_text: str) -> tuple[list[str], list[str], str | None]:
    """Extract writable disk targets vs. read-only/non-disk targets from domain XML."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return [], [], "Unable to parse domain XML to inspect writable disks."

    writable_targets: list[str] = []
    excluded_targets: list[str] = []

    devices = root.find("devices")
    if devices is None:
        return writable_targets, excluded_targets, None

    for disk in devices.findall("disk"):
        device = disk.attrib.get("device", "disk")
        target = disk.find("target")
        dev_name = target.attrib.get("dev", "").strip() if target is not None else ""
        is_readonly = disk.find("readonly") is not None

        if device != "disk" or is_readonly:
            if dev_name:
                excluded_targets.append(dev_name)
            continue

        if not dev_name:
            return [], [], "A writable disk is missing its target device name."
        writable_targets.append(dev_name)

    return writable_targets, excluded_targets, None


def _inspect_domain_disks_for_snapshot(
    xml_text: str,
    *,
    require_qcow2: bool,
) -> tuple[list[str], list[str], str | None]:
    """Validate snapshot policy on every writable disk and classify targets.

    Returns ``(writable_targets, excluded_targets, error_reason)``.
    """
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return [], [], "Unable to parse domain XML to verify disk snapshot policies."

    writable_targets: list[str] = []
    excluded_targets: list[str] = []

    devices = root.find("devices")
    if devices is None:
        return writable_targets, excluded_targets, None

    for disk in devices.findall("disk"):
        device = disk.attrib.get("device", "disk")
        target = disk.find("target")
        dev_name = target.attrib.get("dev", "").strip() if target is not None else ""
        is_readonly = disk.find("readonly") is not None

        if device != "disk" or is_readonly:
            if dev_name:
                excluded_targets.append(dev_name)
            continue

        if not dev_name:
            return [], [], "A writable disk is missing its target device name."

        policy = disk.attrib.get("snapshot", "").strip().lower()
        if policy == "external":
            return (
                [],
                [],
                f"Writable disk '{dev_name}' is configured for external snapshots; use virt-manager.",
            )
        if policy == "no":
            return (
                [],
                [],
                f"Writable disk '{dev_name}' has snapshot='no' and would be excluded from the snapshot.",
            )
        if policy not in ("", "internal"):
            return (
                [],
                [],
                f"Writable disk '{dev_name}' has unsupported snapshot policy '{policy}'.",
            )

        if require_qcow2:
            driver = disk.find("driver")
            driver_type = (driver.attrib.get("type", "") if driver is not None else "").lower()
            if driver_type != "qcow2":
                shown = driver_type or "unknown"
                return (
                    [],
                    [],
                    f"Internal snapshots require qcow2 writable disks (found '{shown}' on '{dev_name}').",
                )

        writable_targets.append(dev_name)

    return writable_targets, excluded_targets, None


def _verify_snapshot_disk_coverage(
    parsed_snap: dict[str, Any],
    writable_targets: list[str],
) -> str | None:
    """Require explicit ``internal`` coverage for every expected writable disk."""
    if not writable_targets:
        return None
    policies = parsed_snap.get("diskPolicies") or {}
    for dev in writable_targets:
        if dev not in policies:
            return f"Snapshot is missing explicit coverage for writable disk '{dev}'."
        pol = policies[dev]
        if pol != "internal":
            shown = pol or "unknown"
            return f"Snapshot does not cover writable disk '{dev}' internally (policy: '{shown}')."
    return None


def _evaluate_create_support(
    uri: str,
    dom: Any,
    xml_text: str,
    state: str,
    libvirt_mod: Any = None,
) -> tuple[bool, str | None, str | None, list[str], list[str]]:
    """Enforce the offline internal snapshot creation support matrix.

    Returns ``(can_create, error_code, reason, writable_targets, excluded_targets)``.
    """
    if not dom.isPersistent():
        return False, "INVALID_STATE", "Snapshots require a persistent VM definition.", [], []

    if state != "shutoff":
        return (
            False,
            "INVALID_STATE",
            "Shut down the VM first. Only offline internal snapshots are supported here.",
            [],
            [],
        )

    has_managed_save, ms_err = _check_managed_save(dom, libvirt_mod)
    if ms_err:
        return False, "DEPENDENCY_CHECK_FAILED", ms_err, [], []
    if has_managed_save:
        return (
            False,
            "HAS_MANAGED_SAVE",
            "Clear managed-save state before creating a snapshot.",
            [],
            [],
        )

    meta = extract_domain_xml_metadata(xml_text)
    if uri == PRODUCTION_URI and meta["firmware"] == "uefi":
        return (
            False,
            "SNAPSHOT_UNSUPPORTED",
            "Internal snapshots are disabled for UEFI/NVRAM VMs; use virt-manager for external snapshots.",
            [],
            [],
        )

    writable, excluded, disk_err = _inspect_domain_disks_for_snapshot(
        xml_text,
        require_qcow2=(uri == PRODUCTION_URI),
    )
    if disk_err:
        return False, "SNAPSHOT_UNSUPPORTED", disk_err, [], []

    return True, None, None, writable, excluded


def _compute_snapshot_fingerprint(domain_uuid: str, snap_name: str, snap_xml: str) -> str:
    """Compute a deterministic SHA-256 fingerprint binding confirmation to exact snapshot metadata."""
    hasher = hashlib.sha256()
    hasher.update(domain_uuid.lower().encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update(snap_name.encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update(snap_xml.encode("utf-8"))
    return hasher.hexdigest()


def _validate_fingerprint(value: Any) -> str:
    if not isinstance(value, str) or _FINGERPRINT_RE.fullmatch(value) is None:
        raise BackendError(
            "INVALID_FINGERPRINT",
            "A valid snapshot confirmation fingerprint is required.",
        )
    return value


def _parse_snapshot_xml(snap_xml: str) -> dict[str, Any]:
    description = ""
    creation_time = 0
    state = "unknown"
    parent_name: str | None = None
    is_external = False
    disk_policies: dict[str, str] = {}
    embedded_domain_xml: str | None = None

    try:
        root = ET.fromstring(snap_xml)
    except ET.ParseError:
        return {
            "parseError": True,
            "description": description,
            "creationTime": creation_time,
            "state": state,
            "parent": parent_name,
            "isExternal": True,
            "diskPolicies": disk_policies,
            "embeddedDomainXml": None,
        }

    desc_el = root.find("description")
    if desc_el is not None and desc_el.text:
        description = desc_el.text.strip()

    ctime_el = root.find("creationTime")
    if ctime_el is not None and ctime_el.text:
        try:
            creation_time = int(ctime_el.text.strip())
        except ValueError:
            creation_time = 0

    state_el = root.find("state")
    if state_el is not None and state_el.text:
        state = state_el.text.strip()

    parent_el = root.find("./parent/name")
    if parent_el is not None and parent_el.text:
        parent_name = parent_el.text.strip()

    mem_el = root.find("memory")
    if mem_el is not None and mem_el.attrib.get("snapshot", "").lower() == "external":
        is_external = True

    disks_el = root.find("disks")
    if disks_el is not None:
        for d in disks_el.findall("disk"):
            dname = d.attrib.get("name", "").strip()
            dpol = d.attrib.get("snapshot", "").strip().lower()
            if dname:
                disk_policies[dname] = dpol
            if dpol == "external":
                is_external = True

    if state == "disk-snapshot":
        is_external = True

    dom_el = root.find("domain")
    if dom_el is not None:
        embedded_domain_xml = ET.tostring(dom_el, encoding="unicode")

    return {
        "parseError": False,
        "description": description,
        "creationTime": creation_time,
        "state": state,
        "parent": parent_name,
        "isExternal": is_external,
        "diskPolicies": disk_policies,
        "embeddedDomainXml": embedded_domain_xml,
    }


def _serialize_snapshot(
    snap: Any,
    *,
    domain_uuid: str,
    persistent: bool,
    domain_state: str,
    current_domain_xml: str | None = None,
    writable_targets: list[str] | None = None,
    writable_targets_error: str | None = None,
    has_managed_save: bool = False,
    managed_save_error: str | None = None,
) -> dict[str, Any]:
    """Serialize snapshot metadata and fail-closed offline revert/delete eligibility."""
    name = snap.getName()

    metadata_readable = True
    metadata_error: str | None = None
    snap_xml = ""
    try:
        snap_xml = snap.getXMLDesc(0)
        if not isinstance(snap_xml, str) or not snap_xml.strip():
            metadata_readable = False
            metadata_error = "Snapshot XML metadata was empty."
    except Exception as exc:
        metadata_readable = False
        metadata_error = f"Unable to read snapshot XML metadata: {exc}"

    parsed = _parse_snapshot_xml(snap_xml) if metadata_readable else None
    if parsed is not None and parsed.get("parseError"):
        metadata_readable = False
        metadata_error = "Snapshot XML metadata could not be parsed."

    fingerprint = (
        _compute_snapshot_fingerprint(domain_uuid, name, snap_xml)
        if metadata_readable
        else None
    )

    is_current = False
    try:
        is_current = bool(snap.isCurrent(0))
    except Exception:
        is_current = False

    children_count: int | None = None
    children_error: str | None = None
    try:
        children_count = int(snap.numChildren(0))
    except Exception as exc:
        children_count = None
        children_error = f"Unable to verify child snapshot dependencies: {exc}"

    is_external: bool | None = bool(parsed["isExternal"]) if parsed is not None else None
    snap_state = parsed["state"] if parsed is not None else "unknown"

    # Check BOTH disk coverage (across union of current + snapshot-embedded writable disks)
    # AND exact disk configuration drift between current VM XML and snapshot embedded <domain>.
    coverage_error: str | None = None
    disk_mismatch_error: str | None = None
    if writable_targets_error:
        coverage_error = writable_targets_error
    elif parsed is not None:
        union_writable: list[str] = list(writable_targets or [])
        embedded_xml = parsed.get("embeddedDomainXml")
        if embedded_xml:
            emb_writable, _emb_excl, emb_err = _extract_writable_disk_targets(embedded_xml)
            if emb_err:
                coverage_error = emb_err
            else:
                for dev in emb_writable:
                    if dev not in union_writable:
                        union_writable.append(dev)
        if coverage_error is None and union_writable:
            coverage_error = _verify_snapshot_disk_coverage(parsed, union_writable)

        if coverage_error is None and current_domain_xml:
            if not embedded_xml:
                disk_mismatch_error = (
                    "Snapshot metadata does not contain embedded domain disk configuration; "
                    "cannot verify revert safety."
                )
            else:
                mismatches = compare_domain_disks_to_snapshot(current_domain_xml, embedded_xml)
                if mismatches:
                    disk_mismatch_error = (
                        "Current disk configuration differs from snapshot ("
                        + "; ".join(mismatches)
                        + "); reconcile in virt-manager before reverting."
                    )

    # Fail-closed Revert eligibility (offline support matrix + complete coverage + zero disk drift)
    can_revert = True
    revert_blocked: str | None = None
    revert_blocked_code: str | None = None
    if not metadata_readable:
        can_revert = False
        revert_blocked = metadata_error or "Snapshot metadata is unreadable; revert disabled."
        revert_blocked_code = "DEPENDENCY_CHECK_FAILED"
    elif not persistent:
        can_revert = False
        revert_blocked = "Snapshots cannot be reverted on transient domains."
        revert_blocked_code = "INVALID_STATE"
    elif is_external:
        can_revert = False
        revert_blocked = "Reverting external snapshots is not supported; use virt-manager."
        revert_blocked_code = "SNAPSHOT_UNSUPPORTED"
    elif domain_state != "shutoff":
        can_revert = False
        revert_blocked = "Shut down the VM before reverting a snapshot."
        revert_blocked_code = "INVALID_STATE"
    elif managed_save_error:
        can_revert = False
        revert_blocked = managed_save_error
        revert_blocked_code = "DEPENDENCY_CHECK_FAILED"
    elif has_managed_save:
        can_revert = False
        revert_blocked = "Clear managed-save state before reverting a snapshot."
        revert_blocked_code = "HAS_MANAGED_SAVE"
    elif snap_state != "shutoff":
        can_revert = False
        revert_blocked = (
            f"Snapshot contains '{snap_state}' guest state; only offline (shutoff) snapshots can be reverted here."
        )
        revert_blocked_code = "SNAPSHOT_UNSUPPORTED"
    elif coverage_error:
        can_revert = False
        revert_blocked = coverage_error
        revert_blocked_code = "SNAPSHOT_UNSUPPORTED"
    elif disk_mismatch_error:
        can_revert = False
        revert_blocked = disk_mismatch_error
        revert_blocked_code = "SNAPSHOT_DISK_MISMATCH"

    # Fail-closed Delete eligibility (aligned with conservative offline support matrix;
    # incomplete-disk offline leaf snapshots remain deletable when otherwise verified safe)
    can_delete = True
    delete_blocked: str | None = None
    if not metadata_readable:
        can_delete = False
        delete_blocked = metadata_error or "Snapshot metadata is unreadable; deletion disabled."
    elif not persistent:
        can_delete = False
        delete_blocked = "Snapshots cannot be deleted on transient domains."
    elif is_external:
        can_delete = False
        delete_blocked = "Deleting external snapshots is not supported; use virt-manager."
    elif domain_state != "shutoff":
        can_delete = False
        delete_blocked = "Shut down the VM before deleting a snapshot."
    elif managed_save_error:
        can_delete = False
        delete_blocked = managed_save_error
    elif has_managed_save:
        can_delete = False
        delete_blocked = "Clear managed-save state before deleting a snapshot."
    elif snap_state != "shutoff":
        can_delete = False
        delete_blocked = (
            f"Snapshot contains '{snap_state}' guest state; only offline (shutoff) snapshots can be deleted here."
        )
    elif children_count is None:
        can_delete = False
        delete_blocked = children_error or "Snapshot child dependencies could not be verified; deletion disabled."
    elif children_count > 0:
        can_delete = False
        delete_blocked = f"Delete dependent child snapshot(s) first ({children_count} child)."

    return {
        "name": name,
        "fingerprint": fingerprint,
        "metadataReadable": metadata_readable,
        "description": parsed["description"] if parsed is not None else "",
        "creationTime": parsed["creationTime"] if parsed is not None else 0,
        "state": snap_state,
        "parent": parsed["parent"] if parsed is not None else None,
        "isCurrent": is_current,
        "childrenCount": children_count,
        "isExternal": is_external,
        "canRevert": can_revert,
        "revertBlockedReason": revert_blocked,
        "revertBlockedCode": revert_blocked_code,
        "canDelete": can_delete,
        "deleteBlockedReason": delete_blocked,
    }


def _revalidate_before_mutation(
    dom: Any,
    libvirt_mod: Any,
    *,
    domain_uuid: str,
    snapshot_name: str,
    expected_fp: str,
    check_disk_match: bool = False,
) -> Any:
    """Re-query domain offline eligibility, disk layout (for revert), and snapshot fingerprint."""
    fresh_state = _domain_state_name(dom)
    if fresh_state != "shutoff":
        raise BackendError(
            "INVALID_STATE",
            f"Domain '{dom.name()}' is no longer shut off (currently {fresh_state}); operation aborted.",
            details={"uuid": domain_uuid, "state": fresh_state},
        )
    if not dom.isPersistent():
        raise BackendError(
            "INVALID_STATE",
            f"Domain '{dom.name()}' is transient; operation aborted.",
            details={"uuid": domain_uuid},
        )

    fresh_ms, fresh_ms_err = _check_managed_save(dom, libvirt_mod)
    if fresh_ms_err:
        raise BackendError("DEPENDENCY_CHECK_FAILED", fresh_ms_err, details={"uuid": domain_uuid})
    if fresh_ms:
        raise BackendError(
            "HAS_MANAGED_SAVE",
            "Managed-save state detected before mutation; operation aborted.",
            details={"uuid": domain_uuid},
        )

    try:
        fresh_snap = dom.snapshotLookupByName(snapshot_name, 0)
    except libvirt_mod.libvirtError as exc:
        raise BackendError(
            "SNAPSHOT_NOT_FOUND",
            f"Snapshot '{snapshot_name}' disappeared before mutation.",
            details={"uuid": domain_uuid, "snapshot": snapshot_name},
        ) from exc

    try:
        fresh_xml = fresh_snap.getXMLDesc(0)
        if not isinstance(fresh_xml, str) or not fresh_xml.strip():
            raise ValueError("empty snapshot XML")
    except Exception as exc:
        raise BackendError(
            "DEPENDENCY_CHECK_FAILED",
            f"Snapshot metadata became unreadable before mutation: {exc}",
            details={"uuid": domain_uuid, "snapshot": snapshot_name},
        ) from exc

    fresh_fp = _compute_snapshot_fingerprint(domain_uuid, snapshot_name, fresh_xml)
    if fresh_fp != expected_fp:
        raise BackendError(
            "SNAPSHOT_CHANGED",
            f"Snapshot '{snapshot_name}' changed before mutation. Refresh snapshots and confirm again.",
            details={"uuid": domain_uuid, "snapshot": snapshot_name},
        )

    if check_disk_match:
        parsed_fresh = _parse_snapshot_xml(fresh_xml)
        embedded_xml = parsed_fresh.get("embeddedDomainXml")
        if not embedded_xml:
            raise BackendError(
                "SNAPSHOT_DISK_MISMATCH",
                "Snapshot metadata does not contain embedded domain disk configuration; revert aborted.",
                details={"uuid": domain_uuid, "snapshot": snapshot_name},
            )
        inactive_flag = int(getattr(libvirt_mod, "VIR_DOMAIN_XML_INACTIVE", 2))
        try:
            fresh_dom_xml = dom.XMLDesc(inactive_flag)
        except Exception as exc:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                f"Unable to read inactive domain XML before snapshot revert: {exc}",
                details={"uuid": domain_uuid, "snapshot": snapshot_name},
            ) from exc
        mismatches = compare_domain_disks_to_snapshot(fresh_dom_xml, embedded_xml)
        if mismatches:
            raise BackendError(
                "SNAPSHOT_DISK_MISMATCH",
                (
                    "Current disk configuration differs from snapshot ("
                    + "; ".join(mismatches)
                    + "); revert aborted."
                ),
                details={"uuid": domain_uuid, "snapshot": snapshot_name, "mismatches": mismatches},
            )
    return fresh_snap


def list_snapshots(uri: str, domain_uuid: str) -> dict[str, Any]:
    """List snapshots for a domain along with strict offline support-matrix metadata."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    conn, _state, last_error = open_connection(uri, require_write=False)
    if conn is None:
        raise BackendError("LIBVIRT_UNAVAILABLE", last_error or "Unable to connect to libvirt.")

    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        dom_name = dom.name()
        dom_state = _domain_state_name(dom)
        persistent = bool(dom.isPersistent())
        inactive_flag = int(getattr(libvirt, "VIR_DOMAIN_XML_INACTIVE", 2))
        xml_text = dom.XMLDesc(inactive_flag) if persistent else dom.XMLDesc(0)

        has_managed_save, ms_err = _check_managed_save(dom, libvirt)
        can_create, _create_code, create_reason, _w, _e = _evaluate_create_support(
            uri, dom, xml_text, dom_state, libvirt
        )
        writable_targets, _excluded_targets, targets_err = _extract_writable_disk_targets(xml_text)

        try:
            raw_snaps = dom.listAllSnapshots(0)
        except libvirt.libvirtError as exc:
            no_support = getattr(libvirt, "VIR_ERR_NO_SUPPORT", -1)
            if exc.get_error_code() == no_support:
                return {
                    "uuid": normalized,
                    "name": dom_name,
                    "supported": False,
                    "canCreate": False,
                    "createBlockedReason": "Snapshot operations are not supported by this hypervisor driver.",
                    "snapshots": [],
                }
            raise BackendError(
                "LIBVIRT_ERROR",
                f"Failed to list snapshots for '{dom_name}': {exc}",
                details={"uuid": normalized},
            ) from exc

        snapshots = [
            _serialize_snapshot(
                s,
                domain_uuid=normalized,
                persistent=persistent,
                domain_state=dom_state,
                current_domain_xml=xml_text,
                writable_targets=writable_targets,
                writable_targets_error=targets_err,
                has_managed_save=has_managed_save,
                managed_save_error=ms_err,
            )
            for s in raw_snaps
        ]
        snapshots.sort(key=lambda s: (-int(s["creationTime"]), s["name"].lower()))

        return {
            "uuid": normalized,
            "name": dom_name,
            "supported": True,
            "canCreate": can_create,
            "createBlockedReason": create_reason,
            "snapshots": snapshots,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def create_snapshot(
    uri: str,
    domain_uuid: str,
    snapshot_name: str,
    description: str = "",
) -> dict[str, Any]:
    """Create a validated offline internal snapshot with explicit internal disk coverage."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    clean_name = validate_resource_name(snapshot_name, label="snapshot")

    if description is None:
        clean_desc = ""
    elif isinstance(description, str):
        if "\x00" in description:
            raise BackendError("INVALID_PARAM", "Snapshot description contains illegal null bytes.")
        clean_desc = description.strip()[:MAX_DESCRIPTION_LEN]
    else:
        raise BackendError("INVALID_PARAM", "Snapshot description must be a string.")

    conn, _state, _err = open_connection(uri, require_write=True)
    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        dom_name = dom.name()
        dom_state = _domain_state_name(dom)
        xml_text = dom.XMLDesc(0)

        can_create, err_code, reason, writable_targets, excluded_targets = _evaluate_create_support(
            uri, dom, xml_text, dom_state, libvirt
        )
        if not can_create:
            raise BackendError(
                err_code or "SNAPSHOT_UNSUPPORTED",
                reason or "Snapshot creation is not supported for this VM.",
                details={"uuid": normalized},
            )

        try:
            dom.snapshotLookupByName(clean_name, 0)
            raise BackendError(
                "SNAPSHOT_EXISTS",
                f"Snapshot '{clean_name}' already exists on domain '{dom_name}'.",
                details={"uuid": normalized, "snapshot": clean_name},
            )
        except libvirt.libvirtError:
            pass

        snap_root = ET.Element("domainsnapshot")
        name_el = ET.SubElement(snap_root, "name")
        name_el.text = clean_name
        if clean_desc:
            desc_el = ET.SubElement(snap_root, "description")
            desc_el.text = clean_desc
        mem_el = ET.SubElement(snap_root, "memory")
        mem_el.set("snapshot", "no")

        if writable_targets or excluded_targets:
            disks_el = ET.SubElement(snap_root, "disks")
            for dev in writable_targets:
                d_el = ET.SubElement(disks_el, "disk")
                d_el.set("name", dev)
                d_el.set("snapshot", "internal")
            for dev in excluded_targets:
                d_el = ET.SubElement(disks_el, "disk")
                d_el.set("name", dev)
                d_el.set("snapshot", "no")

        snap_xml = ET.tostring(snap_root, encoding="unicode")

        # Final offline recheck immediately before snapshotCreateXML
        if _domain_state_name(dom) != "shutoff":
            raise BackendError(
                "INVALID_STATE",
                f"Domain '{dom_name}' became active before snapshot creation; aborted.",
                details={"uuid": normalized},
            )

        try:
            created = dom.snapshotCreateXML(snap_xml, 0)
        except libvirt.libvirtError as exc:
            raise BackendError(
                "LIBVIRT_ERROR",
                f"Failed to create snapshot '{clean_name}' on '{dom_name}': {exc}",
                details={"uuid": normalized, "snapshot": clean_name},
            ) from exc

        # Post-create verification: require internal snapshot AND explicit internal coverage
        # for EVERY expected writable disk (rejecting missing or unknown disk policies).
        try:
            created_xml = created.getXMLDesc(0)
        except Exception as exc:
            raise BackendError(
                "SNAPSHOT_VERIFICATION_FAILED",
                f"Snapshot '{clean_name}' was created, but its metadata could not be verified: {exc}",
                details={"uuid": normalized, "snapshot": clean_name},
            ) from exc

        parsed_created = _parse_snapshot_xml(created_xml)
        if parsed_created["parseError"] or parsed_created["isExternal"]:
            raise BackendError(
                "SNAPSHOT_VERIFICATION_FAILED",
                f"Snapshot '{clean_name}' did not verify as an internal snapshot.",
                details={"uuid": normalized, "snapshot": clean_name},
            )
        coverage_err = _verify_snapshot_disk_coverage(parsed_created, writable_targets)
        if coverage_err:
            raise BackendError(
                "SNAPSHOT_VERIFICATION_FAILED",
                f"Created snapshot '{clean_name}' failed disk coverage verification: {coverage_err}",
                details={"uuid": normalized, "snapshot": clean_name},
            )

        has_managed_save, ms_err = _check_managed_save(dom, libvirt)
        return {
            "uuid": normalized,
            "name": dom_name,
            "snapshot": _serialize_snapshot(
                created,
                domain_uuid=normalized,
                persistent=bool(dom.isPersistent()),
                domain_state=_domain_state_name(dom),
                current_domain_xml=xml_text,
                writable_targets=writable_targets,
                has_managed_save=has_managed_save,
                managed_save_error=ms_err,
            ),
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def revert_snapshot(
    uri: str,
    domain_uuid: str,
    snapshot_name: str,
    expected_fingerprint: str,
) -> dict[str, Any]:
    """Revert an offline persistent domain to a verified complete offline internal snapshot."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    if not isinstance(snapshot_name, str) or not snapshot_name.strip() or "\x00" in snapshot_name:
        raise BackendError("INVALID_NAME", "Snapshot name must be a non-empty string.")
    expected_fp = _validate_fingerprint(expected_fingerprint)

    conn, _state, _err = open_connection(uri, require_write=True)
    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        dom_name = dom.name()
        dom_state = _domain_state_name(dom)
        has_managed_save, ms_err = _check_managed_save(dom, libvirt)
        persistent = bool(dom.isPersistent())
        inactive_flag = int(getattr(libvirt, "VIR_DOMAIN_XML_INACTIVE", 2))
        xml_text = dom.XMLDesc(inactive_flag) if persistent else dom.XMLDesc(0)
        writable_targets, _excluded_targets, targets_err = _extract_writable_disk_targets(xml_text)

        try:
            snap = dom.snapshotLookupByName(snapshot_name, 0)
        except libvirt.libvirtError as exc:
            raise BackendError(
                "SNAPSHOT_NOT_FOUND",
                f"Snapshot '{snapshot_name}' was not found on domain '{dom_name}'.",
                details={"uuid": normalized, "snapshot": snapshot_name},
            ) from exc

        info = _serialize_snapshot(
            snap,
            domain_uuid=normalized,
            persistent=bool(dom.isPersistent()),
            domain_state=dom_state,
            current_domain_xml=xml_text,
            writable_targets=writable_targets,
            writable_targets_error=targets_err,
            has_managed_save=has_managed_save,
            managed_save_error=ms_err,
        )
        if not info["metadataReadable"] or ms_err or targets_err:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                info["revertBlockedReason"] or "Snapshot metadata is unreadable; revert aborted.",
                details={"uuid": normalized, "snapshot": snapshot_name},
            )
        if info["fingerprint"] != expected_fp:
            raise BackendError(
                "SNAPSHOT_CHANGED",
                f"Snapshot '{snapshot_name}' changed after confirmation. Refresh snapshots and confirm again.",
                details={"uuid": normalized, "snapshot": snapshot_name},
            )
        if not info["canRevert"]:
            code = info.get("revertBlockedCode") or (
                "HAS_MANAGED_SAVE"
                if has_managed_save
                else ("INVALID_STATE" if dom_state != "shutoff" else "SNAPSHOT_UNSUPPORTED")
            )
            raise BackendError(
                code,
                info["revertBlockedReason"] or "Reverting this snapshot is not supported.",
                details={"uuid": normalized, "snapshot": snapshot_name},
            )

        # Revalidate domain state, managed-save, disk layout, and fingerprint immediately before revert.
        fresh_snap = _revalidate_before_mutation(
            dom,
            libvirt,
            domain_uuid=normalized,
            snapshot_name=snapshot_name,
            expected_fp=expected_fp,
            check_disk_match=True,
        )

        try:
            dom.revertToSnapshot(fresh_snap, 0)
        except libvirt.libvirtError as exc:
            raise BackendError(
                "LIBVIRT_ERROR",
                f"Failed to revert '{dom_name}' to snapshot '{snapshot_name}': {exc}",
                details={"uuid": normalized, "snapshot": snapshot_name},
            ) from exc

        return {
            "uuid": normalized,
            "name": dom_name,
            "snapshot": snapshot_name,
            "state": _domain_state_name(dom),
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def delete_snapshot(
    uri: str,
    domain_uuid: str,
    snapshot_name: str,
    expected_fingerprint: str,
) -> dict[str, Any]:
    """Delete a verified offline leaf internal snapshot (failing closed on any ambiguity)."""
    libvirt = _import_libvirt()
    normalized = validate_uuid(domain_uuid)
    if not isinstance(snapshot_name, str) or not snapshot_name.strip() or "\x00" in snapshot_name:
        raise BackendError("INVALID_NAME", "Snapshot name must be a non-empty string.")
    expected_fp = _validate_fingerprint(expected_fingerprint)

    conn, _state, _err = open_connection(uri, require_write=True)
    try:
        dom = _lookup_domain_by_uuid(conn, normalized, libvirt)
        dom_name = dom.name()
        dom_state = _domain_state_name(dom)
        has_managed_save, ms_err = _check_managed_save(dom, libvirt)

        try:
            snap = dom.snapshotLookupByName(snapshot_name, 0)
        except libvirt.libvirtError as exc:
            raise BackendError(
                "SNAPSHOT_NOT_FOUND",
                f"Snapshot '{snapshot_name}' was not found on domain '{dom_name}'.",
                details={"uuid": normalized, "snapshot": snapshot_name},
            ) from exc

        info = _serialize_snapshot(
            snap,
            domain_uuid=normalized,
            persistent=bool(dom.isPersistent()),
            domain_state=dom_state,
            has_managed_save=has_managed_save,
            managed_save_error=ms_err,
        )
        if not info["metadataReadable"] or info["childrenCount"] is None or ms_err:
            raise BackendError(
                "DEPENDENCY_CHECK_FAILED",
                info["deleteBlockedReason"] or "Snapshot dependencies could not be verified; deletion aborted.",
                details={"uuid": normalized, "snapshot": snapshot_name},
            )
        if info["fingerprint"] != expected_fp:
            raise BackendError(
                "SNAPSHOT_CHANGED",
                f"Snapshot '{snapshot_name}' changed after confirmation. Refresh snapshots and confirm again.",
                details={"uuid": normalized, "snapshot": snapshot_name},
            )
        if not info["canDelete"]:
            if has_managed_save:
                code = "HAS_MANAGED_SAVE"
            elif dom_state != "shutoff" or not dom.isPersistent():
                code = "INVALID_STATE"
            elif (info["childrenCount"] or 0) > 0:
                code = "SNAPSHOT_HAS_CHILDREN"
            else:
                code = "SNAPSHOT_UNSUPPORTED"
            raise BackendError(
                code,
                info["deleteBlockedReason"] or "Deleting this snapshot is not supported.",
                details={"uuid": normalized, "snapshot": snapshot_name},
            )

        # Revalidate domain state, managed-save, and snapshot fingerprint immediately before delete.
        fresh_snap = _revalidate_before_mutation(
            dom,
            libvirt,
            domain_uuid=normalized,
            snapshot_name=snapshot_name,
            expected_fp=expected_fp,
        )

        try:
            fresh_snap.delete(0)
        except libvirt.libvirtError as exc:
            raise BackendError(
                "LIBVIRT_ERROR",
                f"Failed to delete snapshot '{snapshot_name}' on '{dom_name}': {exc}",
                details={"uuid": normalized, "snapshot": snapshot_name},
            ) from exc

        return {
            "uuid": normalized,
            "name": dom_name,
            "snapshot": snapshot_name,
            "deleted": True,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass
