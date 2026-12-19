# SPEC.md — KVM Manager (`net.cloudadrift.kvm-widget`)

## 1. Guiding Product Principle

> KVM Manager should make frequent VM operations fast and accessible from the Omarchy bar while keeping advanced management available through `virt-manager`.

## 2. Scope & Boundaries

### In Scope (v1)
- Local KVM/QEMU domain management via `qemu:///system` using Python 3 + `libvirt-python`.
- Bar status indicator (`running/total` badge) opening a keyboard-friendly management panel.
- VM discovery, search/filtering, lifecycle actions, console launch, details/statistics, autostart, snapshots, hardware/disk/network updates, cloning, host networking/storage pool inspection, New VM wizard, and local OVA/VMDK import.
- Launching `virt-manager` for advanced operations outside the widget's scope.

### Out of Scope (v1)
- Remote connections (`qemu+ssh`, TLS, TCP) and credential/password storage.
- Telemetry or external network calls.
- Background systemd services, HTTP servers, or custom privileged daemons.
- Automated bulk storage migration of existing VM images (deferred past initial release; v1 covers pool creation, preferred pool selection, and per-VM disk relinking).
- Full OVF appliance XML orchestration (v1 OVA import focuses on safely extracting/converting embedded VMDK disks and creating a local guest).
- Automatic `chmod 755`/`711` mutations on user home directories.

## 3. Omarchy Plugin Metadata & Repository Layout

The repository root is directly installable via `omarchy plugin add <git-url>`.

| Property | Value |
|---|---|
| Repository | `kvm-widget` |
| Plugin ID | `net.cloudadrift.kvm-widget` |
| Display name | `KVM Manager` |
| Plugin kind | `bar-widget` |
| Category | `Tools` |
| Default section | `right` |
| `barWidget.allowMultiple` | `false` |
| Initial version | `0.1.0` |

### Target Structure (introduced incrementally by phase)

```text
kvm-widget/
├── manifest.json
├── BarWidget.qml
├── KvmPanel.qml
├── components/
│   ├── VmCard.qml
│   ├── VmDetails.qml
│   ├── SnapshotManager.qml
│   ├── NetworkCard.qml
│   ├── StorageCard.qml
│   ├── VmWizard.qml
│   └── VmImporter.qml
├── backend/
│   ├── main.py
│   ├── job_deadline.py
│   ├── cloning.py
│   ├── wizard.py
│   ├── importer.py
│   ├── domains.py
│   ├── storage.py
│   ├── networks.py
│   └── validation.py
├── scripts/
│   └── ova_to_qcow2.py
├── i18n/
│   └── en.json
├── tests/
│   └── fixtures/
├── docs/
│   └── screenshots/
├── AGENTS.md
├── SPEC.md
├── ROADMAP.md
├── TASKS.md
├── HANDOFF.md
├── README.md
└── LICENSE
```

## 4. Architecture

```text
Omarchy Shell (Quickshell / QML)
└── KVM Manager (net.cloudadrift.kvm-widget)
    ├── BarWidget.qml          (icon + running/total badge)
    ├── KvmPanel.qml           (investigate KeyboardPanel.qml + yielding for focus handoff)
    ├── UI Components          (VmCard, VmDetails, SnapshotManager, NetworkCard, StorageCard, VmWizard)
    └── Backend Interface      (async Quickshell Process, JSON over stdin/stdout, timeouts)
            │
            ▼
    Python 3 Helper (backend/main.py)
    ├── Input & path validation
    ├── libvirt-python (qemu:///system, test:///default for tests)
    └── XML manipulation (xml.etree.ElementTree, namespace-preserving)
            │
            ├── External GUI/CLI tools (argv-only invocation):
            │   ├── virt-viewer / remote-viewer / virt-manager --show-domain-console
            │   ├── virt-manager (full launcher)
            │   ├── virt-install (wizard & import domain creation)
            │   ├── virt-clone (cloning)
            │   ├── qemu-img (disk inspection/conversion)
            │   └── osinfo-query (OS variants)
            └── No sudo; elevated actions only via explicit polkit/pkexec or admin guidance
```

### Backend Contracts
- **Domain Identity**: Identify all domains internally by **UUID** (never rely on transient numeric IDs or mutable names). Existing domains with non-standard names remain manageable via UUID.
- **IPC Protocol**: Single-shot async JSON request on `stdin` → structured JSON response on `stdout` (`{ "ok": true, "data": ... }` or `{ "ok": false, "error": { "code": "...", "message": "...", "details": "..." } }`). Start with short-lived async invocations; evaluate a persistent helper only if polling or event measurements justify it.
- Each streaming clone, create or import request has one monotonic deadline across preflight, execution and verification. The top-level JSON `timeout` accepts 0.5 to 86,400 seconds and defaults to 3,600. Progress never resets the deadline.
- On expiry, cancel the process group and report preserved artifacts. The streaming backend allows ten additional seconds for recovery. If recovery stalls, return a terminal timeout with `terminationConfirmed: false` and `artifactsVerified: false`. An empty list in this case cannot establish that the destination is clean.
- Wizard capabilities, OS search and ISO diagnostics run independently. Accept only matching request IDs. Expanded VM details, statistics and snapshots must also match the selected UUID. Switching or collapsing the drawer invalidates pending reads.
- When matching ISO diagnostics, creation plans and import plans, compare absolute paths with redundant separators and `.` segments removed. Preserve whitespace and reject `..` segments. Keep request and fingerprint checks in place.
- **Connection & Authorization States**: Restrict libvirt connection URIs strictly to `qemu:///system` (production default) and `test:///default` (automated testing only); reject arbitrary URIs. Distinguish `connected (rw)`, `connected (ro)`, and `unavailable` (daemon stopped, permission denied). Treat `libvirt` group membership as a diagnostic hint only—actual libvirt/polkit connection capabilities determine enabled actions.
- **Internationalization**: User-facing strings live in `i18n/en.json` and integrate with Omarchy's `Commons.Translations`.

## 5. UI & Interaction Specification

### Refined Panel Layout
- **Panel geometry**: Cap panel height relative to available monitor height; make the VM list scrollable. Test with 0, 1, 5, 20, and 50 domains.
- Keep the panel open while a file picker owns the keyboard. Use `KeyboardPanel.yielding` to return focus to panel search when the picker exits.
- **Header**: Icon + `KVM Manager`, subtitle (`<running>/<total> running · <primary network status>`), and a recognizable `virt-manager` launcher button with tooltip.
- **Search & Filters**: Single clean search input (no redundant external search icon) + filter tabs (`All`, `Running`, `Off`, `Paused`). Domains in other libvirt states (`blocked`, `shutting down`, `crashed`, `pmsuspended`, `nostate`) remain visible under `All` with clear state badges.
- **Primary Action Row**: Compact single row combining `[+ New VM]` and `[Import Image]`.
- **Inline Status Banner**: Actionable feedback for recent operations, errors, or unavailable connection states. Failed refreshes preserve last-known state with an error banner and never render `0 VMs` erroneously.
- **VM Cards**:
  - Summary: State icon, name (plain text), state, vCPU, RAM (GiB/MiB), expand chevron.
  - Show only applicable actions. Keep the warning color and visible label on `Shutdown`. Confirm `Force off` and `Undefine (keep storage)` from the overflow menu. Storage deletion stays disabled.
  - Each Undefine confirmation needs a fresh inspection. Display storage and enable Confirm only for a keep-storage reply matching both the pending request ID and VM UUID. Cancellation invalidates the inspection. Commit also requires an actionable plan and write access.
  - Show persistence, firmware, known guest OS and known snapshot counts in the footer. Include zero for an empty snapshot list and omit unknown counts. Cache counts by UUID across collapse. Invalidate them on snapshot changes, VM removal or stale inventory.
- **Host Sections (collapsible)**:
  - `Networking`: Dynamically discovered libvirt networks (not hardcoded to `virbr0`/`br0`) with status, autostart, Start/Stop (warning which running guests may lose connectivity before stop), and DHCP leases.
  - `Image Storage`: Preferred pool path (middle-elided with copy action), capacity summary, pool creation, and preferred pool selection.
  - `Pools & Networks`: Detailed pools (`info`, `volumes`, `create`) and networks (`info`, `DHCP leases`).
- **Footer Tip**: Contextual or dismissible rather than permanently consuming vertical space.

## 6. Refresh & Polling Strategy

| Data | Refresh Cadence |
|---|---|
| Running/total badge (panel closed) | 10–15 s |
| Visible VM states (panel open) | 3 s (non-overlapping) |
| Expanded VM statistics (`domstats`, IPs, disks) | 2–3 s while expanded |
| Hardware / XML configuration | On expansion or after modification |
| Snapshot list / count | On expansion or after snapshot operations |
| Storage pools & host networks | On expansion, after mutation, or manual refresh |
| Lifecycle action | Immediate optimistic/pending feedback, immediate refresh, then reconcile |

### Lifecycle Semantics
- User actions receive immediate visual feedback and lock duplicate submissions while pending.
- Graceful `Shutdown` is asynchronous (guests may take >3 s or ignore ACPI); do not assume completion within one poll cycle. Surface pending/stalled states and offer `Force off` via confirmation if needed.

## 7. Feature Requirements by Domain

### VM Details & Snapshots
- Guest IP addresses (`domifaddr` via lease/arp/agent): missing guest agent or lease yields "unavailable", never failing the domain query.
- CPU/memory stats (`domstats` compact scrollable view), disk allocation/capacity, network interfaces, firmware (BIOS/UEFI), TPM presence, autostart toggle.
- List snapshots and explain blocked actions. Require confirmation for revert and deletion. Support offline internal snapshots on persistent, shut-off VMs. Creation in production requires writable qcow2 disks. Exclude only explicitly read-only media from coverage. Block creation and revert for writable LUNs, floppies and other unsupported disk devices.
- Recheck storage before mutation. Verify internal coverage across both the VM definition and the snapshot's embedded domain after creation and before revert. Keep the existing leaf deletion checks independent of revert eligibility.

### Hardware, Disk Relink, Per-VM Network & Clone
- **Hardware (vCPU / RAM)**: Support explicit scopes where libvirt allows—`Persistent` (next boot), `Live` (running only), and `Live + Persistent`. Implement `Persistent` for stopped VMs first, then supported live changes (surfacing balloon/max-mem/guest-agent constraints cleanly). Include `virtio` / `host-passthrough` hints.
- **XML Mutation Contract** (Python `xml.etree.ElementTree`):
  1. Read inactive persistent XML.
  2. Target the exact device (never assume primary disk is `vda`; handle SATA, SCSI, multiple virtio disks, and volume-backed disks).
  3. Preserve unrelated configuration and XML namespaces.
  4. Validate modified definition.
  5. Retain prior XML for rollback/recovery on failure.
  6. Re-read resulting definition and verify the change.
- **Disk Relink**: Inspect target disk source path, allow picking replacement image (`*.qcow2`, etc.), update via XML mutation contract.
- **Per-VM Network**: Switch between discovered libvirt networks (NAT) and host bridges with scope selection and disconnect warning.
- **Clone**: Async `virt-clone` with validated destination name and progress/error output.

### Host Storage & Networking
- Separate three distinct operations:
  1. **Create a storage pool** (directory-based initially, validated path & name).
  2. **Select the preferred pool** for future VM creation/imports.
  3. **Migrate existing VM storage** (deferred past v1; documented recovery workflow: preflight → affected domains/disks → destination capacity & permissions → copy → verify → update domain XML → verify VM access → explicit opt-in source cleanup).
- **Permissions** — Check QEMU traversal on the managed pool directory and its parents. Check ISO readability and the importing user's destination write access separately. Report inferred identities and uncertain ACLs. Only suggest targeted pool ACL changes for confirmed denials. Never change existing host permissions.
- **Networking**: Dynamic discovery of libvirt networks and host bridges; pre-stop impact check listing affected running domains.

### New VM Wizard (5 Steps)
1. **General** requires a valid, unique name and an exact installed OS short ID from `osinfo-query` or the `generic` fallback. Recheck during job preflight.
   - Distinguish an active search, an empty result and an unavailable catalog. Clearing the search restores the initial choices. Use translated strings for Windows driver and firmware guidance.
2. **Resources**: vCPU, RAM (with host availability indicators), firmware (`BIOS` / `UEFI` capability check), optional TPM (`swtpm` check).
3. **Storage**: Disk size, target pool (with free capacity check), destination path collision check, ISO path + QEMU accessibility check.
4. **Network**: Discovered network or host bridge, OS-appropriate defaults (`virtio` for Linux; warn/adjust for Windows media requiring VirtIO drivers).
5. **Summary**: Full review, async `virt-install` execution with streaming log, `Copy`, bounded process-group cancellation, and preserve-and-report `partialArtifacts` recovery (destination images and domains are preserved for manual review rather than auto-deleted).

### OVA/VMDK Importer
- For VM imports, verify the OS short ID at preflight and again before publishing the converted disk. Convert-only jobs need no OS metadata.
- Standalone Python CLI (`scripts/ova_to_qcow2.py`, sharing `backend/importer.py`) invoked asynchronously with streaming output (`SplitParser`), `Copy`/`Clear`, and `--no-create` (convert-only) mode.
- Local target (`qemu:///system`), file picker (`*.ova`, `*.vmdk`, `*.vmdk.gz`), VM name, RAM, vCPUs, target pool, OS variant.
- Security/safety requirements: archive path traversal prevention, symlink/hardlink/special-file rejection, decompression & virtual disk size limits, explicit source format flags (`qemu-img`), backing-file inspection/rejection, multi-VMDK detection, destination collision checks, free-space checks, automatic cleanup of exclusively job-owned staging `mktemp` directories, and preserve-and-report `partialArtifacts` recovery for destination images and domains on cancellation or failure.

## 8. Continuous Security Requirements

- **Execution**: Argument-array subprocess execution only; zero `sudo`; `pkexec` strictly scoped if/where polkit elevation is required.
- **Rendering**: Use `Text.PlainText` everywhere external data is rendered in QML (VM names, titles, paths, error messages, tooltips, notifications, command logs).
- **Validation**: Newly created names match `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$` (reject `.`, `..`, leading `-`, and length > 100). Paths validated against traversal and null bytes.
- **Secrets & Privacy**: No stored credentials, no telemetry, `settings.json` written `0600` only if needed. Pre-publish `grep -R` verification ensuring zero personal/homelab data leaks.

## 9. Verification Strategy

- **Automated Backend Tests**: `python3 -m unittest discover -s tests` against `libvirt`'s `test:///default` driver plus XML mutation regression fixtures (UEFI, TPM, PCI passthrough, multi-disk).
- **Omarchy Manifest Check**: `omarchy plugin validate .`.
- **Bar Widget Check**: `omarchy agent look plugin .` (QML error check + bar strip render).
- **Popup Panel Visual Verification**: Live Hyprland screenshot capture of the open panel across states (0, 1, 5, 20, 50 mock/real domains; expanded/collapsed sections).
