# ROADMAP.md — KVM Manager (`net.cloudadrift.kvm-widget`)

## Milestones after v0.1.1

Prioritize reliability before expanding the feature set. Keep storage deletion disabled and automated storage migration deferred.

| Order | Target | Exit criteria |
|---|---|---|
| 1 · Data integrity (P0) | v0.1.2 | Snapshot creation and revert reject unsupported writable devices, including those recorded only in a snapshot. Undefine shows and accepts only the latest keep-storage plan for the selected VM. |
| 2 · Reliability (P1) | v0.1.2 | Wizard requests and expanded VM replies stay with their callers. Clone, create and import jobs have bounded runtimes and report leftovers. Invalid OS variants fail before disk creation or publication. |
| 3 · Panel accuracy (P2) | v0.1.2 | Path checks, OS search results and snapshot counts match backend state. Wizard warnings use translations. Documentation and desktop checks reflect the release candidate. |
| 4 · Maintainability (P3) | v0.2.0 | Runtime integration tests run in CI. Extract shared process handling and smaller panel components while preserving tested behavior. |

Track individual checks in [TASKS.md](TASKS.md).

## Original release phases

| Phase | Focus | Priority | Target Milestone |
|---|---|---|---|
| 0 | Plugin scaffold, backend contracts, environment verification | Essential | Internal dev foundation |
| 1 | VM listing, filtering, lifecycle, console | MVP | First public preview (`0.1.0`) |
| 2 | VM details, statistics, autostart, snapshots | High | Day-2 inspection & recovery |
| 3 | Hardware, disk relinking, networking, cloning | High | Domain configuration |
| 4 | Host networking, storage pools, storage strategy | High | Host resource management |
| 5 | New VM wizard | Medium | Provisioning from scratch |
| 6 | OVA/VMDK importer | Medium | Local image import |
| 7 | Final testing, documentation, packaging, publication | Essential | Public v0.1.0 release |

---

## Phase 0 — Plugin Scaffold, Backend Contracts & Environment Verification
**Priority**: Essential

### Deliverables
- Root `manifest.json` for `net.cloudadrift.kvm-widget` (`bar-widget`, `Tools`, `right`, `barWidget.allowMultiple: false`, `0.1.0`), `BarWidget.qml`, `KvmPanel.qml`, and `AGENTS.md`.
- Investigate Omarchy's `KeyboardPanel.qml` (`yielding` property) and built-in clock/audio plugins for focus handling, theming, and motion parity.
- English translation catalog (`i18n/en.json`) integrated with Omarchy's `Commons.Translations`.
- Python 3 + `libvirt-python` backend entrypoint (`backend/main.py`) and validation module (`backend/validation.py`):
  - Defined JSON request/response and structured error contract over `stdin`/`stdout`.
  - UUID-based domain identification.
  - Strict creation-name validation (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$`, rejecting `.`, `..`, leading `-`).
  - Explicit operation timeouts and argument-only subprocess helpers.
  - Restricted URI allowlist (`qemu:///system` for production, `test:///default` for automated tests; arbitrary URIs rejected).
  - Connection state detection (`rw`, `ro`, `unavailable`) with `libvirt` group treated as diagnostic only.
- Plain-text rendering convention (`Text.PlainText`) enforced across all dynamic QML text, tooltips, and banners.
- Mock VM dataset (0, 1, 5, 20, 50 domains) for UI development and layout stress testing.
- Automated `unittest` suite exercising backend contracts against `test:///default`.

### Exit Criteria
- `omarchy plugin validate .` passes with zero errors.
- `omarchy agent look plugin .` renders the bar widget with zero QML errors.
- Live Hyprland screenshot confirms popup panel rendering and clean focus behavior.
- `python3 -m unittest discover -s tests` passes against `test:///default`.

---

## Phase 1 — VM Listing, Filtering, Lifecycle & Console (MVP — First Public Preview)
**Priority**: MVP

### Deliverables
- Bar widget icon + `running/total` badge (polled every 10–15 s when closed).
- Management panel matching the refined layout:
  - Header with `KVM Manager`, `running/total` + primary network status, and recognizable `virt-manager` launcher with tooltip.
  - Single search input (`Filter name, title...`) and state tabs (`All`, `Running`, `Off`, `Paused`), while rendering other libvirt states (`blocked`, `shutting down`, `crashed`, `pmsuspended`) accurately under `All`.
  - Capped panel height relative to monitor height with scrollable VM list.
  - Inline status/error banner; failed refreshes retain last-known state rather than showing zero VMs.
- Non-overlapping 3 s VM list refresh while open (`backend/domains.py` via `libvirt-python`).
- VM cards (`components/VmCard.qml`):
  - State icon, plain-text name, state, vCPU, RAM, expand placeholder, high-contrast footer (`Persistent/Transient · BIOS/UEFI`, omitting misleading `OS: hvm`).
  - State-appropriate actions: `Start`, `Shutdown` (explicit label + warning color), `Reboot`, `Suspend`/`Resume`, `Console` (`virt-viewer` → `remote-viewer` → `virt-manager --show-domain-console` fallback).
  - Overflow (`⋮`) menu with explicit confirmation for `Force off` and `Undefine (keep storage)`.
- Pending-action locks preventing duplicate submissions, with immediate refresh and reconciliation.

### Exit Criteria
- All lifecycle controls verified on a live test domain (start, graceful shutdown, reboot, suspend/resume, confirmed force-off, console launch).
- Verify on disposable domains that `Undefine` preserves backing disks and storage deletion returns `FEATURE_DISABLED`.
- Graceful shutdown handles slow/ignored ACPI without false failure; stalled actions surface actionable feedback.
- Failed backend refresh preserves existing list and displays an error banner.
- Layout verified via live Hyprland screenshots with 0, 1, 5, 20, and 50 mock domains.
- Ready for first public preview (`0.1.0`).

---

## Phase 2 — VM Details, Statistics, Autostart & Snapshots
**Priority**: High

### Deliverables
- Expandable `components/VmDetails.qml` (on-expand queries; 2–3 s stats refresh only while expanded):
  - Guest IP addresses (`domifaddr` lease/arp/agent), degrading gracefully to "unavailable" when agent/lease is absent without failing the VM query.
  - Compact scrollable CPU/memory statistics (`90px`, `caption-2`).
  - Disk allocation & capacity, network interface summary, firmware (BIOS/UEFI), TPM status, and guest OS metadata (when present).
  - Autostart toggle (`domain.setAutostart`).
- `components/SnapshotManager.qml`:
  - List, Create (validated name), Revert (confirmed), and Delete (confirmed).
  - Documented and enforced support matrix (internal vs. external, running vs. stopped, multi-disk, UEFI/NVRAM, snapshot chains); unsupported actions disabled with a clear reason.

### Exit Criteria
- Expanding a VM displays IPs (or clean "unavailable"), disks, interfaces, firmware/TPM, and live stats without leaking timers on collapse.
- Autostart toggle persists across refreshes.
- Supported snapshot create/revert/delete workflows pass on a test VM; unsupported configurations explain why they are disabled.

---

## Phase 3 — Hardware, Disk Relinking, Per-VM Networking & Cloning
**Priority**: High

### Deliverables
- **Safe XML Mutation Layer** (`backend/domains.py` + `tests/fixtures/`):
  - Inactive persistent XML read → exact device targeting → namespace/config preservation → validation → rollback backup → post-define verification.
  - Regression fixtures covering UEFI, TPM, PCI passthrough, and multi-disk (SATA/SCSI/virtio/volume-backed) domains.
- **Hardware Controls (vCPU / RAM)**:
  - Explicit scope selection where supported: `Persistent`, `Live`, `Live + Persistent`.
  - Persistent updates for stopped VMs first, followed by supported live updates with clear balloon/max-mem/guest-agent feedback and `virtio`/`host-passthrough` hints.
- **Disk Relink**:
  - Enumerate attached disk devices (not hardcoded to `vda`), display current source path, file picker (`*.qcow2` / disk images) using verified `KeyboardPanel` yielding focus flow, and safe XML relink.
- **Per-VM Network Configuration**:
  - Switch between dynamically discovered libvirt networks and host bridges with scope selection and live-disconnect warning.
- **Cloning**:
  - Async `virt-clone` with validated destination name, collision check, and inline progress/error reporting.

### Exit Criteria
- XML mutation regression suite passes across all fixture profiles (`python3 -m unittest discover -s tests`) with zero unrelated diff regressions.
- Verified on a test domain: persistent + supported live vCPU/RAM apply, disk relink after relocating a disk image, NAT↔bridge switch, and VM clone.

---

## Phase 4 — Host Networking, Storage Pools & Storage Strategy
**Priority**: High

### Deliverables
- **Host Networking** (`backend/networks.py`, `components/NetworkCard.qml`):
  - Dynamic discovery of libvirt networks and host bridges (no hardcoded `virbr0`/`br0` assumptions).
  - Global networking card showing primary/active networks, autostart status, Start/Stop, and autostart toggle.
  - Pre-stop impact check listing running domains that may lose connectivity.
  - Expandable `Pools & Networks` network detail view (info + DHCP leases).
- **Storage Pools & Image Storage** (`backend/storage.py`, `components/StorageCard.qml`):
  - Collapsible `Image Storage` card showing active/preferred pool path (middle-elided + copy button), free capacity, pool list/info/volumes, **Create storage pool**, and **Select preferred pool** for new VMs.
  - QEMU service identity detection and explicit permission diagnostics (no automatic `chmod 755`/`711` on `/home`; recommend dedicated storage paths or targeted ACLs with admin guidance).
  - Documented post-v1 recovery workflow design for automated existing-VM storage migration (deferred from v1 implementation).

### Exit Criteria
- Networks and bridges are discovered dynamically; stopping an in-use network warns about affected running domains.
- Creating a new directory pool, inspecting volumes, and selecting the preferred pool work end-to-end without mutating `/home` permissions.
- Permission diagnostics accurately detect unreadable image paths and report the active QEMU identity.

---

## Phase 5 — New VM Wizard
**Priority**: Medium

### Deliverables
- 5-step `components/VmWizard.qml` launched from the compact `[+ New VM]` action button:
  1. **General**: Validated VM name, duplicate-name check, OS variant selector (`osinfo-query`).
  2. **Resources**: vCPU & RAM with host availability indicators, BIOS/UEFI firmware detection (`edk2-ovmf`), optional TPM (`swtpm` detection).
  3. **Storage**: Disk size (GB), preferred/selected pool with free capacity check, destination collision check, ISO file picker + QEMU read-access check.
  4. **Network**: Discovered libvirt network or host bridge, OS-appropriate defaults (`virtio` for Linux; driver guidance for Windows media).
  5. **Summary**: Configuration review, async `virt-install` execution with streaming log (`SplitParser`), `Copy`, cancel button, and preserve-and-report `partialArtifacts` recovery on cancellation/failure (never auto-deleting destination disks or domains).

### Exit Criteria
- Wizard creates bootable BIOS and UEFI+TPM VMs end-to-end.
- Pre-checks block duplicate names, insufficient free space, and unreadable ISOs before launching `virt-install`.
- Cancelling mid-creation terminates the installer process group cleanly and preserves + reports any partial destination disk/domain state for manual review.

---

## Phase 6 — OVA/VMDK Importer
**Priority**: Medium

### Deliverables
- Standalone Python CLI importer (`scripts/ova_to_qcow2.py`, backed by `backend/importer.py`) with `--no-create` (convert-only) mode.
- Security & integrity controls (aligned with libvirt secure usage guidance):
  - Reject archive path traversal (`..`, absolute paths) and unsafe links (symlinks/hardlinks/special files).
  - Enforce decompression & virtual disk size limits and check available disk space before extraction/conversion.
  - Require explicit `qemu-img` source formats (`-f vmdk`); inspect and reject unexpected backing-file or multi-extent external references.
  - Detect multi-VMDK appliances clearly (v1 supports single embedded VMDK conversion + local guest creation; full OVF config import documented as out of scope).
  - Prevent destination collisions; automatically clean up exclusively job-owned staging directories (`mktemp` `0700`) while preserving and reporting any destination `.qcow2` or VM domain in `partialArtifacts` on cancellation or failure.
- Collapsible UI importer triggered from `[↑ Import OVA/VMDK]`: file picker (`*.ova`, `*.vmdk`, `*.vmdk.gz`), `qemu:///system` target, VM Name, RAM, vCPUs, Pool Path, OS Variant, `Convert only` checkbox, real-time log (`SplitParser`) + `Copy`/`Clear`.

### Exit Criteria
- Automated security tests pass against malicious/edge-case archive fixtures (path traversal, symlink, backing file, oversized header, gzip bomb, multi-VMDK).
- Verified convert-only (`--no-create`) and full import on local `.vmdk`, `.vmdk.gz`, and `.ova` test fixtures.
- Cancellation terminates subprocess groups cleanly, leaves zero orphaned job-owned staging directories, and preserves + reports any partial destination target images or domains.

---

## Phase 7 — Final Testing, Documentation, Packaging & Publication
**Priority**: Essential

### Deliverables
- Full security & reliability audit across QML, Python backend, and CLI importer:
  - Zero `sudo` calls; minimal/verified polkit boundaries; `Text.PlainText` everywhere; `0600` permissions if `settings.json` is written.
  - Graceful degradation across failure modes (daemon down, read-only auth, missing `virt-viewer`/`swtpm`/`edk2-ovmf`, empty pools/networks).
  - Scale & visual verification with 0, 1, 5, 20, and 50 domains on live Hyprland.
- Documentation & assets:
  - Complete `README.md` (installation via `omarchy plugin add`, prerequisites, polkit/`libvirt` setup, feature overview, troubleshooting).
  - Clean screenshots in `docs/screenshots/` containing zero personal paths or hostnames.
- Pre-publish privacy scan (`grep -R` for homelab hostnames, personal usernames, IPs, local paths).

### Exit Criteria
- `omarchy plugin validate .`, `omarchy agent look plugin .`, live Hyprland visual check, and full `unittest` suite all pass.
- Clean install test via `omarchy plugin add` succeeds.
- Privacy scan returns zero hits.

---

## Key Risks & Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Scope creep into rebuilding `virt-manager` | High | Enforce guiding principle; keep `virt-manager` one click away in header. |
| Panel focus dismissal on file pickers / search | Medium | Evaluate `KeyboardPanel.qml` (`yielding`) in Phase 0 before building interactive forms. |
| Polling overhead or UI flicker on errors | Medium | Differentiated refresh intervals, non-overlapping polls, retain last-known state on error. |
| XML corruption during disk/HW/network edits | High | Python `ElementTree` mutation contract with rollback backup and multi-profile test fixtures. |
| Data loss from destructive VM or storage actions | High | Overflow menu + confirmations; defer automated storage migration; never auto-delete source images. |
| Untrusted OVA/VMDK security flaws | High | Dedicated Phase 6 with archive traversal/link checks, backing-file rejection, size/space caps. |
| QML rich-text/markup injection from VM metadata | Medium | Enforce `Text.PlainText` on all external strings from Phase 0 onward. |
