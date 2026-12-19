# HANDOFF.md — KVM Manager (`net.cloudadrift.kvm-widget`)

## Current Status
- **[KVM Manager v0.1.3](https://git.cloudadrift.net/mcsco/kvm-widget/releases/tag/v0.1.3) is published on Forgejo (release 51) and installed.** See [TASKS.md](TASKS.md) for validation and remaining work.

### Publication and installation — v0.1.3 (2026-12-18)

- All 222 tests passed from the extracted archive with extended ACL support. Verified the manifest, 56×26 mock bar preview, archive checksum, executable flags and all 63 files.
- Pushed `main` and annotated tag `v0.1.3` atomically. The public checkout matched the archive at `87b14b3`. Verified the latest release page and all seven public downloads byte for byte.
- Omarchy updated the installed plugin to a clean checkout of `87b14b3`. Manifest validation passed and the enabled widget registered with the running shell. The installed backend reported successful traversal of the default pool with an inferred identity, no issues and no ACL suggestions. No host permissions were changed.

### Directory pool permissions — v0.1.3 (2026-12-18)

- Reproduced a false warning on a traversable directory and blocked VM creation and import plans with a confirmed QEMU account. Pool diagnostics now check traversal through the full path. Direct directory access, ISO readability and import destination writes retain separate checks.
- The first mock preview clipped the service account. Shortened the label and verified both the full account and the blocked parent warning on Hyprland. The read-only host check reported successful pool traversal with no ACL suggestion. No host permissions, live VMs or installed files changed.
- All 222 tests passed with resource warnings treated as errors on a host supporting extended ACLs. Manifest validation, the 56×26 bar preview and `git diff --check` passed.

### Publication — v0.1.2 (2026-12-18)

- Pushed `main` and annotated tag `v0.1.2` atomically. Public HTTPS resolved the tag to `4963dd0`. All 63 files in the clean public checkout matched the verified archive and the manifest passed validation.
- Verified the public release page, latest release status and all seven downloads byte for byte, including the five screenshots, source archive and SHA-256 checksum.
- All 220 tests passed in the sandbox from the public tag. The sandbox rejected the extended ACL fixture, so the test skipped that branch. On the host, one test failed because it hid `osinfo-query` while simulating a missing `getfacl`. The follow-up on `main` limits the mock to `getfacl`. The focused test and all 220 tests passed on the host with extended ACLs enabled. The tagged application code is unchanged.

### Release preparation — v0.1.2 (2026-12-18)

- Updated the manifest and README. The source archive contains all 63 Git files, including `backend/job_deadline.py`, the executable converter and all five screenshots. Checked file contents, executable flags and the archive checksum.
- A clean clone passed all 220 tests with resource warnings treated as errors, manifest validation and the 56×26 mock bar preview. Verified the overview, details, wizard, importer and OS search states in a separate Quickshell window on Hyprland.
- Tested `omarchy plugin add --enable`, mock inventory, disable and removal from a local Git URL with a temporary home and Omarchy's plugin registry in an offscreen Quickshell harness. The sandbox initially blocked IPC. After enabling local IPC, the smoke check needed to read the backend's `data` field instead of `result`. The full rerun passed.
- No live QEMU acceptance run, installed plugin update, tag, push or Forgejo release was performed.

### Milestone 3 — Panel accuracy and release checks (2026-12-18)

- Regression tests reproduced plan mismatches for equivalent paths and the default OS list appearing after an empty search. ISO diagnostics and create and import plans now ignore redundant separators and dot segments while preserving whitespace. The wizard distinguishes loading, empty and unavailable results and translates Windows guidance.
- VM cards cache known snapshot counts by UUID without additional polling. The live preview exposed a mock VM with zero snapshots in inventory and two in the drawer. Generated histories now match their inventory counts.
- Verified the working tree on Hyprland in an isolated Quickshell instance with Omarchy components. Inspected the matching Undefine plan and cancelled it. Return alone did not select the temporary ISO in Zenity. Entering its full path selected the file, preserved the space in its name and restored keyboard focus to the open panel's search field.
- Refreshed four mock panel screenshots. All 220 tests passed with resource warnings treated as errors. Manifest validation, the 56×26 bar preview and `git diff --check` passed. The installed plugin and live VMs were unchanged.

### Milestone 2 — Reliability (2026-12-18)

- Quickshell now runs wizard capabilities, OS search and ISO diagnostics independently. Each read checks its request ID. Drawer reads also check VM identity and discard replies after switches or collapse.
- Creation and VM import check exact installed OS short IDs, with `generic` available as a fallback. Imports recheck before publishing converted disks. Convert-only work does not need the catalog.
- Clone, create and import use one monotonic deadline per job, defaulting to one hour. Expiry follows the existing process group cancellation and artifact reporting paths. If the streaming helper stalls for ten more seconds, its watchdog reports unconfirmed termination and unknown artifacts. Check running tools and storage before retrying in that case.
- Regression checks reproduced stale replies, acceptance of misspelled OS IDs and ignored stream timeouts. Verified both wizard reply orders, rapid drawer changes, retry after OS catalog changes, silent and logging subprocesses, partial disk preservation, staging cleanup and a blocked preflight.
- All 217 tests passed with resource warnings treated as errors. The manifest and 56×26 mock bar preview passed. A separate Quickshell smoke check loaded mock VM details, stats, snapshots and filtered OS choices together. No live VM operations or installed plugin changes were made.

### Milestone 1 — Data integrity (2026-12-18)

- Snapshot checks now distinguish read-only media from unsupported writable devices. Creation and revert recheck the VM definition before mutation. Verification includes the snapshot's embedded storage. Eligible leaf snapshots remain deletable.
- Undefine discards cancelled and superseded inspections. The widget and panel check the request ID, VM UUID and keep-storage policy. Confirm also requires write access. Storage deletion remains disabled.
- The original code missed writable LUNs and floppies and allowed a delayed plan to appear under a different VM. Regression tests exercise both failures. The first full run exposed a mock setup error in the post-create test. After fixing the fixture, all 213 tests passed with resource warnings treated as errors.
- Manifest validation and the 56×26 mock bar preview passed. Checked matching and stale confirmations offscreen, then captured a matching confirmation in an isolated Qt window on Hyprland. The popup used mock data and shell components. No production VM operations or installed plugin changes were made.

## v0.1.1 release
- [KVM Manager v0.1.1](https://git.cloudadrift.net/mcsco/kvm-widget/releases/tag/v0.1.1) is published on Forgejo (release 49). It includes the approved popup layout and refreshed mock screenshots. The VM backend and bar indicator are unchanged.
- Pushed `main` and annotated tag `v0.1.1` atomically. Verified commit `66c2944` over public HTTPS and checked all five release downloads against the tagged files.
- The installed preview matched the release QML. Omarchy updated the enabled plugin to a clean checkout of `v0.1.1`. Manifest validation passed and the live 488-pixel popup opened and closed successfully.

## v0.1.0 release
- **Phase 7 complete.** [KVM Manager v0.1.0](https://git.cloudadrift.net/mcsco/kvm-widget/releases/tag/v0.1.0) is published on Forgejo (release 43).
- The atomic push published `main` and annotated tag `v0.1.0` (`f3a579b`). At publication, anonymous HTTPS lookup confirmed that `HEAD`, `main`, and the peeled tag all resolved to `4d5c8471735c49d6dc4aa54fe8484e8a2ee703a6`.
- Installation from the public repository, enablement, and panel open/close passed. The installed checkout matched the tagged commit and remained enabled. The release includes five screenshots from the tag.

## What Changed (Phase 7.5.1 – 7.5.5)
1. **Unreadable peer disk safety split (7.5.1 + 7.5.5 P1 #1 — `backend/disks.py`, `backend/cloning.py`, `backend/storage.py`, `tests/test_disks.py`, `tests/test_wizard.py`)**:
   - Added `_inspect_unreadable_peer_via_libvirt(..., allow_unreadable_qcow2=False)` inside `_collect_peer_on_disk_chain()`.
   - **Disk relinking & pool stop** (`allow_libvirt_unreadable_qcow2=False`, default): fail closed with `DEPENDENCY_CHECK_FAILED` whenever a peer `qcow2` header is unreadable (even if libvirt manages the volume), because absence of `<dataStore>` in storage volume XML does not prove absence of a qcow2 external `data_file`. Unreadable managed `raw`/`iso` peer volumes remain verifiable safely.
   - **Brand-new destination creation** (`allow_libvirt_unreadable_qcow2=True` in `backend/cloning.py:_collect_all_existing_storage_identities`, used by New VM Wizard, OVA Importer, and Cloning): preserves consecutive VM creation and pool-backed imports alongside `0600` libvirtd-owned peer disks (allocating a brand-new inode with destination non-existence checks) while preserving `<backingStore>` / `<dataStore>` tracking and failing closed on untracked unreadable files.
2. **Inode/size/mtime-bound staging file cleanup (7.5.1 P1 #3 — `backend/importer.py`, `tests/test_importer.py`)**:
   - Replaced the filename-only allowlist with `trackedFiles` recording exact `(dev, ino, uid, sizeBytes, mtimeNs)` for `disk.vmdk` and pre-created `converted.qcow2` so same-name replacements in staging directories are preserved untouched and reported in `cleanupWarnings`, `residualStagingDirs`, and `partialArtifacts`.
3. **Shared bridge-expanded live attachment equivalence (7.5.2 + 7.5.5 P2 #2 — `backend/networking.py`, `tests/test_networking.py`)**:
   - Extracted `_network_forward_bridge_name()` and `_live_attachment_matches_config()` and reused them across discovery (`pendingNextBoot: false`), planning (`changed: false`, `interruptsConnectivity: false`), and live mutation verification for `<forward mode='bridge'/>` networks.
4. **Documentation corrections (`README.md`, `TASKS.md`, `HANDOFF.md`)**:
   - Fixed Arch package names (`libvirt-python`, `libosinfo` for `osinfo-query`), documented authorized `qemu:///system` access (polkit or `libvirt` group), fixed `--network-source default`, set public URL `https://git.cloudadrift.net/mcsco/kvm-widget.git`, added a **Troubleshooting** section, and corrected tracked-file count references to `62`.
5. **Release commit & clean installation verification (7.5.3 + 7.5.5)**:
   - Audited all 62 tracked files (including `AGENTS.md`, `SPEC.md`, `ROADMAP.md`, `TASKS.md`, `HANDOFF.md`) with 0 privacy hits.
   - Verified from a clean Git clone: `omarchy plugin validate` (exit 0), `210/210` tests passing under `-W error::ResourceWarning`, `omarchy agent look plugin` (`56x26`, zero QML errors), anonymous HTTPS reachability (`git ls-remote https://git.cloudadrift.net/mcsco/kvm-widget.git`), and full plugin lifecycle (`omarchy plugin add` → `enable` → live `omarchy-shell open`/`close` → `disable` → `remove`).

## Verified Results (2026-12-18)
- Clean clone `python3 -W error::ResourceWarning -m unittest discover -s tests -v`: **210/210 OK** (zero `ResourceWarning`s).
- Clean clone `omarchy plugin validate`: **exit 0**.
- Clean clone `omarchy agent look plugin --set mockCount=5`: **exit 0**, `56x26`, zero QML errors.
- Pre-release install/enable/open-close/disable/remove lifecycle: **PASS** (zero residual files or enabled state).
- Anonymous HTTPS remote reachability (`https://git.cloudadrift.net/mcsco/kvm-widget.git`): **PASS** (exit 0).
- Live `qemu:///system` acceptance suites (7.2 + 7.5.2): **20/20 PASS**; host spotless (`domains: []`, `pools: []`).

## Documented Release Limitations (v0.1.0)
- `Undefine + delete storage` remains intentionally disabled (`FEATURE_DISABLED`).
- Automated existing-VM storage migration remains deferred past v1.
- Milestone 3 completed the outstanding Zenity selection and focus check. The optional `kdialog` fallback remains unverified on this host.

## v0.1.1 popup layout (2026-12-18)
- Widened the popup to 488 logical pixels with 20 pixels of padding at default scale. Increased text sizes, card spacing and control heights throughout the popup. The collapsed list fits whole cards within its height cap.
- The first preview clipped the importer's convert-only label. It now wraps. Three Qt tests initially failed because their mock panels lacked padding. The mocks now account for the insets and include the Omarchy font and spacing values used by the popup.
- All 210 tests passed, including the 768p and 1080p scroll checks. Manifest validation and the Omarchy bar preview passed. Verified the popup on Hyprland with mock inventories of 0, 1, 2, 5, 20 and 50 VMs, plus details, wizard, importer and expanded host sections.
- Backed up the installed QML and copied the nine updated QML files into the enabled plugin for local testing. A plugin reload still showed the old 400-pixel panel. Restarting the Omarchy shell loaded the 488-pixel layout. Verified the installed files, manifest, live popup screenshot and open/close behavior.
- The user approved the installed preview. The release includes the same nine QML files.

## Next Step
Begin Milestone 4 for v0.2.0 with CI and runtime integration coverage.
