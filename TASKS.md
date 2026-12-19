# TASKS.md — KVM Manager (`net.cloudadrift.kvm-widget`)

## Current work

[v0.1.3](https://git.cloudadrift.net/mcsco/kvm-widget/releases/tag/v0.1.3) is published and installed. Milestone 4 targets v0.2.0.

### v0.1.3 — Directory pool permissions

- [x] Check QEMU traversal in the pool list, new pool checks, VM wizard and importer. Preserve separate direct access, ISO and import write checks.
- [x] Cover execute-only directories, blocked parents and targets, masked ACLs, inferred accounts and unknown permissions. Inspect healthy and blocked storage cards on Hyprland.
- [x] Verify the packaged checkout, publish the annotated tag and release, verify all seven downloads and update the installed plugin.

### Milestone 1 — Data integrity

- [x] Block snapshot creation and revert for unsupported writable devices. Test current and embedded storage, late configuration changes, post-create verification, read-only media and leaf deletion.
- [x] Bind Undefine to the pending request ID, VM UUID and keep-storage policy. Test delayed replies, cancellation, repeated confirmation, failed helpers and loss of write access.
- [x] Run the full suite, validate the manifest, preview the bar and inspect matching and stale plans in the offscreen popup.

### Milestone 2 — Reliability

- [x] Isolate wizard capabilities, OS search and ISO diagnostics. Test both reply orders while typing during setup.
- [x] Ignore superseded details, stats and snapshot replies when switching or collapsing VMs.
- [x] Bound the total runtime of clone, create and import jobs, including process group cancellation, recovery and reporting of partial artifacts. Test silent and logging children and a stalled driver.
- [x] Check the OS variant against installed choices before creating a disk or publishing a converted image. Verify a corrected retry without manual cleanup.

### Milestone 3 — Panel accuracy and release checks

- [x] Compare normalized ISO and import paths while preserving meaningful whitespace.
- [x] Show known snapshot counts for the correct VM and distinguish zero OS search matches from unavailable results.
- [x] Translate wizard warnings, update release notes and refresh the four mock panel screenshots.
- [x] Verify the live popup in an isolated Quickshell instance on Hyprland. Inspect a mock Undefine plan without committing it and verify focus returns after file selection in Zenity.

### Release preparation — v0.1.2

- [x] Update the manifest and README, include `backend/job_deadline.py` and verify the source archive against Git.
- [x] Run the suite, validate the manifest and preview the bar and popup from a clean checkout. Exercise installation and removal in a temporary home.
- [x] Tag and publish v0.1.2, then verify the public checkout and all seven release assets.

### Milestone 4 — Maintainability (v0.2.0)

- [ ] Establish CI and runtime integration coverage before consolidating process handling and splitting the panel into components.

## Validation Status

The v0.1.3 checks covered the source archive, public downloads, installed plugin and read-only pool diagnostics. Live QEMU lifecycle results below are from earlier release checks.

| Check | Command | Status | Last Verified |
|---|---|---|---|
| Python `libvirt-python` (`test:///default`) | `python3 -c "import libvirt; ..."` | Passed (`12010000`) | 2026-12-17 |
| Host virtualization CLI binaries | `command -v virsh virt-install ...` | Passed (all present; `zenity` & `qemu-img` ready) | 2026-12-17 |
| Standard automated test suite | `python3 -W error::ResourceWarning -m unittest discover -s tests -v` | Passed (222/222 tests on the ACL-capable host, zero `ResourceWarning`) | 2026-12-18 |
| v0.1.3 directory diagnostic | Read-only backend checks and isolated Hyprland popup | Passed (traversable pool, blocked parent, complete account label) | 2026-12-18 |
| v0.1.3 release and local installation | Public HTTPS clone, download comparison, Omarchy update and shell IPC | Passed (63 files, 7 downloads, installed and enabled at `87b14b3`) | 2026-12-18 |
| Source package | `git archive` and SHA-256 verification | Passed (63 files, executable converter, mock inventory and manifest) | 2026-12-18 |
| Public v0.1.2 checkout and downloads | Anonymous HTTPS clone, manifest validation and byte comparison | Passed (63 files and 7 downloads). The tagged ISO test had one host-only mock error. All 220 tests passed on the ACL-capable host after the test fix on `main`. | 2026-12-18 |
| Isolated plugin lifecycle | Omarchy CLI with a temporary home and offscreen plugin registry | Passed (add, enable, mock inventory, disable and remove) | 2026-12-18 |
| Isolated live popup | Quickshell on Hyprland with mock VMs and Zenity 4.2.2 | Passed (counts, Undefine preview, OS search states, Windows warnings, file selection and focus return) | 2026-12-18 |
| Concurrent panel reads | Quickshell with delayed helpers and a separate mock backend smoke check | Passed (wizard and expanded drawer) | 2026-12-18 |
| Omarchy plugin manifest validation | `omarchy plugin validate .` | Passed (exit 0) | 2026-12-18 |
| Bar widget QML check (mock `2/5`) | `omarchy agent look plugin . --set mockCount=5` | Passed (exit 0, `56x26`, zero QML errors) | 2026-12-18 |
| Undefine confirmation | Qt 6 with mock storage plans | Passed (matching and mismatched replies offscreen, matching reply in an isolated Hyprland window) | 2026-12-18 |
| Production QML wizard, importer & panel render | Offscreen Qt 6 `qml6` (`docs/screenshots/*.png`) | Passed (4 clean screenshots, zero QML/anchor warnings, zero TypeErrors) | 2026-12-18 |
| Live Hyprland panel UI check | `omarchy-shell net.cloudadrift.kvm-widget open` + `grim` | Passed (bar & `shell.json` restored) | 2026-12-18 |
| Live QEMU acceptance suite (`qemu:///system`) | Disposable pool + QEMU VMs (14/14 checks, full cleanup verified) | **Passed** (OVA import, Wizard UEFI `--tpm=none` + `0600` volume verification, snapshots, persistent HW, disk relink, networking, `virt-clone`, start/stats/suspend/resume/force-off/undefine, pool lifecycle) | 2026-12-18 |
| Actual QEMU graphical console launch | Live disposable QEMU SPICE guest + `virt-viewer --connect qemu:///system` | **Passed** (launched and remained connected to live SPICE guest before clean termination) | 2026-12-18 |
| Pre-publish privacy & security audit | Automated scan (`Text.PlainText`, `shell=False`, zero `sudo`, zero personal paths/hostnames/secrets) | **Passed** (100% `Text.PlainText`, zero `shell=True`, zero secrets/personal data) | 2026-12-18 |

---

## Phase 3.3 — Multi-Disk Relinking & File Picker

- [x] Implement `backend/disks.py` (`inspect_replacement_image`, `inspect_disk_relink_plan`, `relink_domain_disk`, `compute_relink_plan_fingerprint`):
  - Offline-only for persistent domains without managed-save conflicts (rechecked immediately before `defineXMLFlags`).
  - Explicit `<target dev>` and original source identity targeting (never assumes `vda`), preserving all other disks, UEFI/TPM, and XML namespaces.
  - Snapshot dependency checks (`check_snapshot_disk_conflict`) during plan preview, precheck, and pre-define recheck.
  - Replacement validation via `qemu-img info -U --output=json --backing-chain` (`shell=False`): regular file existence, readability, parent-directory traversal warnings (zero `chmod`), format compatibility (`qcow2`/`raw`, rejecting mismatches & corrupt images), backing-chain integrity/safety (rejecting missing backing files, implicit formats, and non-local URIs), and cross-domain exclusivity (`DISK_IN_USE`).
  - Fingerprint-bound confirmation (`planFingerprint` + `configFingerprint`, rejecting drift with `PLAN_CHANGED`/`CONFIG_CHANGED`) and rollback verification preserving unrelated XML and both image files without deleting, moving, or modifying file permissions.
- [x] Wire `domain_disk_relink_inspect`, `domain_disk_relink`, `zenity`/`kdialog` tool detection, and per-disk `sourceExists` / `relinkable` metadata into `backend/main.py`, `backend/details.py`, and `backend/mock_data.py`.
- [x] Build multi-disk relink UI in `components/VmDetails.qml`, `components/VmCard.qml`, `KvmPanel.qml`, `BarWidget.qml`, `BackendState.js`, and `i18n/en.json`:
  - Per-disk `missing` indicator and `Relink…` button (disabled while VM is running with tooltip).
  - Inline replacement path editor + Wayland `zenity`/`kdialog` argv-only file picker wired to `KeyboardPanel.yielding` (`root.yieldingFocus || root.filePickerActive`) to preserve panel open state and focus.
  - Fingerprint-bound confirmation card displaying complete wrapped original/replacement paths, detected format & virtual size, backing chain, warnings, and blockers.
- [x] Add comprehensive backend + direct production `components/VmDetails.qml` offscreen Qt 6 tests in `tests/test_disks.py` (`98/98` passing).

---

## Phase 3.3.1 — Multi-Disk Relinking Storage-Safety Pass

- [x] **Storage exclusivity across full file identities (`backend/disks.py`)**: Resolve both canonical paths and `(st_dev, st_ino)` across peer active/inactive XML, peer on-disk & XML `<backingStore>` chains, hard links, pool-backed volumes, peer snapshots, and peer qcow2 external `data_file` entries; reject replacement images with qcow2 external data files (`UNSUPPORTED_IMAGE_DATA_FILE`); fail closed (`DEPENDENCY_CHECK_FAILED`) whenever storage dependencies cannot be inspected.
- [x] **Reject explicit `<backingStore>` XML targets (`backend/disks.py`)**: Reject relinking target disks declaring `<backingStore>` (`UNSUPPORTED_BACKING_STORE_XML`) or `<dataStore>`/`<slices>`/`<encryption>` (`UNSUPPORTED_DISK_XML`) and verify no `<backingStore>` exists after mutation.
- [x] **Reorder final inspection ahead of final fingerprint/state recheck (`backend/xml_config.py`, `backend/disks.py`)**: Add `predefine_inspect_fn` to `mutate_inactive_domain_xml()` so expensive `qemu-img` and peer-exclusivity checks execute BEFORE Step 4b's final secure inactive XML fingerprint check and Step 4c's fast offline/managed-save/snapshot recheck.
- [x] **Bind `planFingerprint` to full file & backing-chain identity (`backend/disks.py`)**: Include canonical path, `(st_dev, st_ino)`, file size, `st_mtime_ns`, detected format, virtual size, and ordered backing-chain layer identities in `compute_relink_plan_fingerprint()` and recompute during final inspection (`PLAN_CHANGED` on in-place replacement).
- [x] **Step-by-step non-recursive image inspection (`backend/disks.py`)**: Replace `qemu-img info --backing-chain` with single-image `qemu-img info -U --output=json` traversal (`MAX_BACKING_CHAIN_DEPTH = 32`), validating each backing reference BEFORE following it, detecting cycles, and checking per-layer corruption & external data files.
- [x] **Bind async relink plan responses & scrollable confirmation details (`BackendState.js`, `BarWidget.qml`, `KvmPanel.qml`)**: Add per-request `planRequestId` + queued process cancellation (`_relinkQueuedReq`), validate `(requestId, uuid, target, newPath)` via `BackendState.parseRelinkPlanResponse` / `isMatchingRelinkPlan` / `canCommitRelinkPlan`, and wrap plan details in a height-capped scrollable `Flickable` (`confirmPlanFlick`, max `220px`) so `Cancel`/`Confirm` stay visible.
- [x] **Regression tests & verification (`tests/test_disks.py`, `tests/test_backend_contracts.py`)**: Added regression coverage for all 6 findings (`104/104` passing), validated manifest & bar render, and verified Zenity 4.2.2 argv invocation on Wayland (interactive `kdialog` fallback remains unverified on this host where `kdialog` is not installed).

---

## Phase 3.3.2 — Final Disk-Relink Storage-Safety Corrections

- [x] **Peer snapshot on-disk backing-chain traversal & fail-closed metadata (`backend/disks.py`)**: Traverse on-disk backing chains and external data files of every image referenced by peer snapshots (both embedded `<domain><devices>` and `<disks>`), and fail closed with `DEPENDENCY_CHECK_FAILED` whenever snapshot metadata lacks complete `<domain><devices>` or disk `<target dev>`.
- [x] **Post-peer-scan lightweight file & backing-layer identity verification (`backend/disks.py`)**: Added `_verify_plan_file_identities_unchanged()` verifying canonical path, `(st_dev, st_ino)`, `st_size`, and `st_mtime_ns` for the replacement image and every backing layer both right after `_check_replacement_exclusivity()` and inside Step 4c (`predefine_recheck`) alongside the final XML fingerprint and offline checks (`PLAN_CHANGED` on any discrepancy).
- [x] **QEMU-consistent symlink lookup-path resolution & whitespace preservation (`backend/disks.py`, `BackendState.js`, `BarWidget.qml`, `KvmPanel.qml`, `components/VmDetails.qml`)**: Preserve each layer's `lookupPath` separately from its canonical ownership identity, pass `lookupPath` to `qemu-img`, resolve relative backing & external data-file references against `os.path.dirname(lookup_path)` (cross-checked against QEMU's `full-backing-filename`), reject ambiguous top-level cross-directory symlinks with relative backings, and stop stripping leading/trailing whitespace from filesystem paths.
- [x] **Fail-closed peer traversal & writable external data-file checks across all replacement layers (`backend/disks.py`)**: Raise `DEPENDENCY_CHECK_FAILED` when peer XML or on-disk backing traversal hits `MAX_BACKING_CHAIN_DEPTH`, encounters a cycle, or encounters an uninspectable non-local URI; separate `backing_deps` from writable `external_data_deps` and check `external_data_deps` against EVERY replacement layer (top and backing) while preserving legitimate sharing of read-only backing bases.
- [x] **Strict async plan response validation (`BackendState.js`, `BarWidget.qml`)**: Require an explicit matching response `id` for successful inspections, align JS `_normalizePosixPath()` with Python `os.path.normpath` (resolving `.` segments without trimming spaces), and terminate `relinkPlanLoading` with a recoverable error on invalid/mismatched active responses.
- [x] **Regression tests (`tests/test_disks.py`, `tests/test_backend_contracts.py`)**: Added regression coverage for all five Phase 3.3.2 findings (`108/108` passing).

---

## Phase 3.3.3 — Symlink+`..`, XML `<dataStore>`, & UEFI NVRAM Pass

- [x] **Preserve symlink + `..` traversal without lexical `normpath` (`backend/disks.py`)**: Removed `os.path.normpath()` across replacement, peer, and external data-file traversal (`_extract_external_data_file`, `_resolve_next_backing_path`, `_file_identity_for_existing_path`, `_collect_peer_on_disk_chain`) and compare resolved canonical paths + `(st_dev, st_ino)` via `_paths_resolve_same_file()` against QEMU's `full-backing-filename`.
- [x] **Protect XML-declared `<dataStore>` external data files (`backend/disks.py`)**: Added `_collect_xml_data_store_paths()` and `_check_xml_data_stores()` inspecting `<dataStore>` across peer active, inactive, `<backingStore>`, and snapshot XML (`<domain><devices>` and `<disks>`), comparing against every replacement layer (`DISK_IN_USE`) and failing closed (`DEPENDENCY_CHECK_FAILED`) on unresolved or non-local data stores.
- [x] **Protect guest UEFI NVRAM storage (`backend/disks.py`)**: Added `_collect_xml_nvram_paths()` and `_check_xml_nvram()` covering both `<os><nvram>/path</nvram></os>` and nested `<os><nvram type='...'><source .../></nvram></os>` across target and peer domains (active, inactive, and snapshot XML), comparing against every replacement layer (`DISK_IN_USE`).
- [x] **Regression tests (`tests/test_disks.py`)**: Added regression coverage for both directions of `link/../base.qcow2` + `link/../ext_data.raw`, XML `<dataStore>` across active/inactive/backing/snapshot + unresolved fail-closed, and text + nested `<source>` UEFI NVRAM on peer and target domains, asserting domain XML stays unchanged (`111/111` passing).

---

## Phase 3.4 — Per-VM Networking

- [x] **Phase 3.3.3 carry-in (`backend/disks.py`, `tests/test_disks.py`)**: Use `os.path.realpath(..., strict=True)` in `_verify_plan_file_identities_unchanged()` so disappearing intermediate symlink directories raise `PLAN_CHANGED` without modifying domain XML, with regression test.
- [x] **Dynamic network & host bridge discovery (`backend/networking.py`, `backend/main.py`, `backend/details.py`)**: Discover libvirt virtual networks via `conn.listAllNetworks(0)` (active/autostart/bridge/forwardMode) and host Linux bridges via `/sys/class/net/*/bridge` (operstate, excluding loopback and libvirt-managed bridges); expose `network_options`, `domain_interface_network_inspect`, `domain_interface_network_set`, and `networkConfig` in `domain_details`.
- [x] **MAC-targeted persistent & live mutations (`backend/networking.py`)**: Target `<interface>` uniquely by lowercase MAC address; mutate only `type` and `<source network|bridge>` while preserving & verifying `<mac>`, `<model>`, `<address>`, `<alias>`, `<target>`, `<bandwidth>`, `<driver>`, `<filterref>`, `<vlan>`, `<mtu>`, `<boot>`, `<link>`, `<rom>`, and sibling interfaces; reject unsupported types (`user`, `direct`, `<virtualport>`, `portgroup`) cleanly.
- [x] **Explicit scopes, partial-success reporting & connectivity warnings (`backend/networking.py`, `components/VmDetails.qml`, `KvmPanel.qml`, `BarWidget.qml`, `BackendState.js`, `i18n/en.json`)**: Default to `Persistent` scope; support `Live` and `Live + Persistent` via `updateDeviceFlags(VIR_DOMAIN_AFFECT_LIVE)` with independent verification, runtime domain ID verification, and non-reversing partial-success reporting (`outcome: "partial"`, `reconciliationRequired: true`); warn inline and require explicit confirmation before live changes that interrupt active guest connectivity; protect against external XML drift with `_syncedNetFp` + `Reload`.
- [x] **Tests & visual verification (`tests/test_networking.py`, `tests/test_backend_contracts.py`)**: Added backend, mocked live `updateDeviceFlags`, partial-success, JS formatting, and direct production `components/VmDetails.qml` offscreen Qt 6 tests (`119/119` passing), plus live Hyprland expanded screenshot verification.

---

## Phase 3.4.1 — Network Mutation Reliability

- [x] **Fresh UUID lookup for runtime ID verification (`backend/networking.py`)**: Obtain a fresh domain handle via `conn.lookupByUUIDString()` before live `updateDeviceFlags`, during live verification, and during final `_read_actual_interface_state()` so VM restarts whose runtime IDs change on fresh lookup are caught and reported as `LIVE_STATE_LOST` with `reconciliationRequired: true`.
- [x] **Exception-safe post-persistent live phase (`backend/networking.py`)**: Protect all post-persistent live state, ID, and XML calls (`except BackendError` and `except Exception`) so libvirt/read errors never discard a successful persistent update into `INTERNAL_ERROR`, returning structured `outcome: "partial"` with `reconciliationRequired: true`.
- [x] **Final reconciliation against observed attachments (`backend/networking.py`)**: Reconcile every requested scope (`persistent` and `live`) against final observed `(type, source)` and runtime ID; downgrade drifted/missing scopes to `"unverified"` with `CONFIG_CHANGED` / `LIVE_STATE_LOST` / `PERSISTENT_STATE_LOST` and preserve concurrent external changes.
- [x] **Verbatim network-name preservation (`backend/networking.py`)**: Remove `.strip()` on discovered and requested network/bridge names so distinct names like `"lab"` vs `"lab "` are preserved verbatim across discovery, inspection, validation, submission, and verification.
- [x] **Restrict bridge exclusion to libvirt-managed modes (`backend/networking.py`)**: Exclude bridges from host-bridge discovery ONLY when the libvirt network's forward mode is `isolated`, `nat`, `route`, or `open` (leaving externally configured bridges referenced by `<forward mode="bridge"/>` selectable).
- [x] **NIC editor post-success baseline sync & combined warnings (`BarWidget.qml`, `KvmPanel.qml`, `components/VmCard.qml`, `components/VmDetails.qml`)**: Emit `lastAppliedNetworkResult` on verified success (`applied`/`unchanged`) to close the NIC editor cleanly before refreshed details arrive (avoiding false `netExternalDrift` while preserving drafts on failure), and display both live connectivity and down-bridge warnings together when applicable.
- [x] **Regression tests (`tests/test_networking.py`)**: Added regression coverage for all seven Phase 3.4.1 findings (`124/124` passing).

---

## Phase 3.5 — Asynchronous Cloning

- [x] **Offline-first & destination preflight (`backend/cloning.py`, `backend/main.py`)**: Implemented `inspect_clone_plan()` (`domain_clone_inspect`) requiring persistent shut-off source VM without managed-save conflicts, validating clone name (`validate_resource_name`), checking domain-name collisions, rejecting pre-existing destination disks/NVRAM (never overwrites), checking cross-domain storage collisions, verifying free filesystem capacity with safety headroom (`os.statvfs`), and generating a deterministic SHA-256 `planFingerprint` + safe `--opt=value` `virt-clone` argv array.
- [x] **Streaming asynchronous execution & safe cancellation (`backend/cloning.py`, `backend/main.py`, `BarWidget.qml`, `BackendState.js`)**: Implemented `--stream-clone` NDJSON runner (`run_clone_job`) hosted on `BarWidget.qml` with `SplitParser` so cloning continues uninterrupted if the popup panel closes; handles `SIGTERM` cancellation and failures by cleaning up ONLY newly created artifacts in a pre-launch non-existence whitelist (never deleting pre-existing files) and explicitly reporting any remaining `partialArtifacts` requiring manual intervention.
- [x] **Post-clone identity isolation verification (`backend/cloning.py`)**: Implemented `verify_cloned_domain()` confirming destination persistence, distinct UUID, disjoint unique MAC addresses, independent writable disk paths & `(st_dev, st_ino)` inodes, and distinct UEFI NVRAM before reporting success.
- [x] **Clone UI & persistent job card (`components/VmDetails.qml`, `components/VmCard.qml`, `KvmPanel.qml`, `BarWidget.qml`, `i18n/en.json`)**: Added compact `Clone…` button + inline clone form in `VmDetails.qml`, fingerprint-bound clone confirmation card in `KvmPanel.qml`, and persistent background clone job banner with scrollable plain-text log, `Cancel Clone`, `Copy Log`, `Dismiss`, and `Partial artifacts` list.
- [x] **Tests & visual verification (`tests/test_cloning.py`, `tests/test_backend_contracts.py`)**: Added backend, mocked `virt-clone` streaming, identity-isolation failure detection, cancellation/whitelist cleanup, CLI URI rejection, JS reducer, and direct production `components/VmDetails.qml` offscreen Qt 6 tests (`130/130` passing), plus live Hyprland expanded screenshot verification.

---

## Phase 3.5.1 — Clone Safety and Recovery

- [x] **Disable unproven automatic cleanup & bind destination directory identities (`backend/cloning.py`)**: Removed automatic `undefine()` / `unlink()` cleanup completely; replaced with `_report_partial_artifacts()` preserving all destination domains and files untouched on cancellation, failure, or verification failure and reporting explicit `partialArtifacts` (including `"status unknown: libvirt unavailable"` during outages). Bound destination directory `(destDirCanonical, destDirDev, destDirIno)` via `_dir_identity_strict()` (`os.path.realpath(..., strict=True)`) into `planFingerprint` and pre-launch revalidation.
- [x] **Fail-closed storage & dependency inspection (`backend/cloning.py`)**: Replaced partial storage collection with fail-closed `_collect_all_existing_storage_identities()` reusing Phase 3.3 helpers (`_collect_peer_on_disk_chain`, `_collect_xml_backing_store_paths`, `_collect_xml_data_store_paths`, `_collect_xml_nvram_paths`, `_file_identity_for_existing_path`) across active/inactive XML, pool volumes, XML `<backingStore>`/`<dataStore>`, UEFI NVRAM, on-disk backing chains & external data files, and all snapshot XML/on-disk chains (`DEPENDENCY_CHECK_FAILED` on any inspection error or incomplete snapshot metadata).
- [x] **Complete post-clone writable-storage & NVRAM isolation verification (`backend/cloning.py`)**: Updated `verify_cloned_domain()` to require exact writable disk target set equality, reject `<backingStore>`/`<dataStore>`/`<shareable>`/`<transient>` XML, inspect every cloned writable image header via `_run_qemu_img_single_json()` for external qcow2 data files and backing dependencies, and verify destination UEFI NVRAM canonical path & existence (requiring on-disk creation when `sourceExists=True` while permitting deferred creation when `sourceExists=False`).
- [x] **Align preflight strictly with `virt-clone` disk selection (`backend/cloning.py`)**: Reject `<shareable/>` disks, `<transient/>` disks, diskless/read-only-only VMs, non-file writable disks, explicit `<backingStore>`/`<dataStore>`/`<slices>`/`<encryption>` XML, non-file UEFI NVRAM types, and source disks with on-disk backing chains or external data files (`inspect_replacement_image`).
- [x] **Source/destination locking & pre-launch/post-clone source verification (`backend/cloning.py`, `BackendState.js`, `BarWidget.qml`, `KvmPanel.qml`, `components/VmCard.qml`, `i18n/en.json`)**: Lock lifecycle/configuration actions for the cloning source UUID and destination name in the UI while leaving unrelated VMs manageable (`BackendState.isDomainLockedByClone`, `status.cloneLocked`, `clone.lockedSubtitle`); recheck source persistence, `shutoff` state, managed-save, secure XML fingerprint, and source disk identities immediately before `Popen` (`_verify_source_and_dest_dirs_prelaunch`) and after `virt-clone` exits (`_verify_source_unchanged_postclone`, `CLONE_SOURCE_CHANGED`).
- [x] **Bounded non-blocking cancellation & safe verification signals (`backend/cloning.py`)**: Stream `proc.stdout` through a daemon reader thread + `queue.Queue` (draining bounded batches per tick so neither silent nor noisy children can starve deadlines), enforcing `SIGTERM` → `SIGKILL` within `cancel_grace_seconds` + closing `proc.stdout`, and deferring `SIGTERM`/`SIGINT` during final verification so `CLONE_CANCELLED` always emits a structured `partialArtifacts` report.
- [x] **Regression tests (`tests/test_cloning.py`, `tests/test_backend_contracts.py`)**: Added 6 Phase 3.5.1 regression tests plus `isDomainLockedByClone` reducer coverage (`135/135` passing).

---

## Phase 3.5.2 — Final Clone Verification and Process Reliability

- [x] **Post-clone peer storage exclusivity, directory revalidation & symlink rejection (`backend/cloning.py`)**: Added `exclude_uuids` to `_collect_all_existing_storage_identities()` and updated `verify_cloned_domain()` to revalidate destination disk & NVRAM directory `(canonical, dev, ino)` identities, reject symlinks at destination paths (`os.path.islink()` / `stat.S_ISLNK()`), compare canonical destination paths directly against reviewed `destPath` (without re-resolving new symlinks), and fail closed with `CLONE_VERIFICATION_FAILED` whenever any cloned disk or NVRAM collides with any other domain's active/inactive XML, backing chains, `<dataStore>`, NVRAM, or snapshots.
- [x] **Destination image integrity verification (`backend/cloning.py`)**: Recorded `sourceFormat` and `sourceVirtualSizeBytes` in the fingerprint-bound clone plan (rejecting zero-capacity source images), verified destination detected format, virtual capacity, XML `<driver type='...'/>` match, header `corrupt` flag, and read-only `qemu-img check -f qcow2 --output=json` integrity (`CLONE_VERIFICATION_FAILED` on empty, truncated, mismatched, or corrupt images).
- [x] **Exception-safe post-launch verification & accurate artifact lookup reporting (`backend/cloning.py`)**: Routed all ordinary exceptions during post-launch verification through `_report_partial_artifacts()` into structured `CLONE_VERIFICATION_FAILED` responses carrying `partialArtifacts`, and updated `_report_partial_artifacts()` to distinguish `VIR_ERR_NO_DOMAIN` from other lookup failures (reporting `"status unknown: lookup failed"`).
- [x] **Process-group cancellation, non-blocking `selectors` & zero `ResourceWarning` (`backend/cloning.py`)**: Spawned `virt-clone` with `start_new_session=True`, delivered `SIGTERM` → `SIGKILL` to the child process group when `os.getpgid(pid) == pid`, monitored real pipe FDs via `selectors.DefaultSelector()` + `os.read()` (eliminating reader-thread contention on close and blocking on descendant-inherited stdout), and unconditionally closed `proc.stdout` and reaped the child in `finally:`.
- [x] **Reject writable removable media in preflight (`backend/cloning.py`)**: Treated only `<readonly/>` devices as `share_readonly` and blocked writable non-`disk` devices (such as writable floppies/LUNs) during `inspect_clone_plan()`.
- [x] **Regression tests (`tests/test_cloning.py`)**: Added 5 Phase 3.5.2 regression tests (`140/140` passing under `-W error::ResourceWarning`).

---

## Phase 3.5.3 — Final Concurrency Corrections

- [x] **Retained process-group cancellation through early leader exit (`backend/cloning.py`)**: Capture `clone_pgid` immediately after `Popen(..., start_new_session=True)`, monitor live (non-zombie via `/proc/<pid>/stat`) members of `clone_pgid` (`_pgid_alive`, `_ensure_pgid_terminated`) through `cancel_grace_seconds` even after the group leader exits early, and complete `SIGTERM` → `SIGKILL` termination of all surviving descendants before collecting `partialArtifacts` or returning `CLONE_CANCELLED`.
- [x] **Lightweight final clone XML & file-identity revalidation (`backend/cloning.py`)**: Immediately before `verify_cloned_domain()` returns success, obtain a fresh handle via `conn.lookupByUUIDString(clone_uuid)`, verify persistence, name, and unchanged inactive XML `configFingerprint`, and recheck verified disk and NVRAM directory identities, non-symlink status, and `(st_dev, st_ino, st_size, st_mtime_ns)` (`CLONE_VERIFICATION_FAILED` with preserved `partialArtifacts` on any drift; non-atomic libvirt boundary documented).
- [x] **Regression tests (`tests/test_cloning.py`)**: Added `test_phase353_cancellation_kills_surviving_descendant_after_early_leader_exit` (both `cancel_check` and real `SIGTERM`, waiting for descendant initialization and confirming zero post-cancel writes) and `test_phase353_final_revalidation_detects_clone_xml_and_file_drift_during_integrity_check` (`142/142` passing under `-W error::ResourceWarning`).

---

## Phase 4 — Host Networking, Storage Pools & Storage Strategy

- [x] **4.0 — Close Phase 3.5.3 clone cancellation findings (`backend/cloning.py`, `tests/test_cloning.py`)**:
  - Routed verification-stage cancellation across both successful and exceptional verification paths through `_ensure_pgid_terminated()` before collecting `partialArtifacts`.
  - Updated `_ensure_pgid_terminated()` to return `bool` and emit explicit `CLONE_TERMINATION_UNCONFIRMED` (with `terminationConfirmed: false` and warning that destination files may still change) when the bounded kill deadline expires with live processes remaining.
  - Added regression tests `test_phase40_p1_cancellation_during_verification_terminates_surviving_descendant` and `test_phase40_p2_unconfirmed_termination_returns_explicit_error`.
- [x] **4.1 — Host network discovery, status, autostart & DHCP leases (`backend/networks.py`, `backend/main.py`, `backend/mock_data.py`)**:
  - Dynamically discovers all libvirt virtual networks (UUID-identified, verbatim name matching, IP subnets/DHCP ranges, attached domains, running VM counts, graceful `net.DHCPLeases` degradation) and external Linux host bridges without hardcoding `default` or `virbr0`.
- [x] **4.2 — Network lifecycle controls & pre-stop confirmation (`backend/networks.py`, `components/NetworkCard.qml`, `KvmPanel.qml`, `BarWidget.qml`)**:
  - Added Start, Stop, and Autostart toggle with fresh-handle verification and fail-closed `inspect_network_stop_plan` (`NETWORK_IN_USE` / `PLAN_CHANGED` bound to SHA-256 `planFingerprint` covering affected running VMs and transient-network warnings).
  - Built compact global primary network summary card (`components/NetworkCard.qml`) matching the reference panel layout.
- [x] **4.3 — Storage pool discovery, volume inspection, creation & refresh (`backend/storage.py`, `components/PoolsNetworksCard.qml`, `backend/main.py`)**:
  - Added UUID-targeted pool listing, volume inspection (`list_pool_volumes`), validated directory pool creation (`validate_resource_name`, duplicate name/path guards, optional leaf-dir creation without touching parent permissions), pool refresh/start/stop (`POOL_IN_USE` check for running VMs), and autostart toggle.
  - Built collapsible `Pools & Networks` card (`components/PoolsNetworksCard.qml`) displaying all storage pools with expandable volumes, all virtual networks with expandable DHCP leases, and external host bridges.
- [x] **4.4 — Preferred storage location & read-only QEMU permission diagnostics (`backend/storage.py`, `components/StorageCard.qml`, `BarWidget.qml`, `i18n/en.json`)**:
  - Added atomic `0600` `settings.json` persistence for preferred pool selection (`set_preferred_storage_pool`).
  - Added read-only QEMU service identity detection (`/etc/libvirt/qemu.conf` with system fallbacks) and ancestor traversal / target permission diagnostics (`diagnose_storage_path`, inspecting POSIX + `getfacl`, zero automatic `/home` `chmod`, copyable `setfacl` & dedicated-directory recommendations).
  - Built collapsible `Image Storage` card (`components/StorageCard.qml`) with middle-elided preferred path + Copy, preferred pool pills, QEMU diagnostic status, and inline directory pool creation + Wayland directory picker (`KeyboardPanel.yielding`).
- [x] **Tests & visual verification (`tests/test_host_resources.py`)**: Added backend, IPC, `0600` settings, read-only permission diagnostic, and direct production Qt 6 offscreen tests for `NetworkCard.qml`, `StorageCard.qml`, and `PoolsNetworksCard.qml` (`151/151` passing under `-W error::ResourceWarning`), plus live Hyprland panel screenshot capture.

---

## Phase 4.1 — Host Resource Safety & UI Reconciliation

- [x] **Strict boolean validation & mandatory confirmation fingerprints (`backend/networks.py`, `backend/storage.py`, `backend/main.py`)**: Rejected non-boolean IPC values (such as `"false"`) with `INVALID_PARAM` across `network_stop`, `storage_pool_create`, and `storage_diagnose_path`, and required a valid matching `planFingerprint` whenever stopping an in-use or transient network (`INVALID_FINGERPRINT` if omitted).
- [x] **Direct managed-bridge guest impact detection (`backend/networks.py`)**: Included running guests attached via `<interface type='bridge'><source bridge='<managed_bridge>'/></interface>` when the selected libvirt network manages that bridge (`isolated`, `nat`, `route`, `open`), deduplicated by lowercase UUID, included them in `planFingerprint`, and preserved external `<forward mode='bridge'/>` boundaries.
- [x] **Complete storage pool stop dependency protection (`backend/storage.py`, `components/PoolsNetworksCard.qml`)**: Reused Phase 3.3 helpers (`_collect_peer_on_disk_chain`, `_collect_xml_backing_store_paths`, `_collect_xml_data_store_paths`, `_collect_xml_nvram_paths`, `_file_identity_for_existing_path`) across `dir`/`fs`/`netfs` pools with verbatim target paths (never stripping trailing spaces) and volume `(st_dev, st_ino)` checks; rejected unsupported pool types with `UNSUPPORTED_POOL_TYPE` and disabled `Stop` in UI when `canStop === false`.
- [x] **POSIX.1e ACL precedence, effective mask, confirmed vs inferred identity & `shlex.join()` (`backend/storage.py`, `components/StorageCard.qml`, `i18n/en.json`)**: Evaluated extended POSIX ACLs via `os.listxattr()` + `getfacl -p --omit-header --numeric` using strict POSIX precedence (`user::` → `user:<uid>: & mask` → union of `group::`/`group:<gid>: & mask` → `other::`), reported `accessCertainty` (`confirmed` / `inferred` / `uncertain`) and `identityConfirmed`, and formatted copyable `setfacl` commands with `shlex.join()`.
- [x] **Surface pool creation warnings & protect preferred selection (`backend/storage.py`, `BarWidget.qml`, `i18n/en.json`)**: Refused to persist a failed-to-start pool as preferred (`preferredApplied: false`) and surfaced partial-success warnings with active/autostart state in `BarWidget.qml`.
- [x] **Bounded outer panel scrolling, scrollable network stop confirmation & duplicate removal (`KvmPanel.qml`)**: Wrapped `mainColumn` in a bounded outer `Flickable` (`panelScroll` + scrollbar), moved `host_net_stop` details into the height-capped scrollable `confirmPlanFlick`, and removed the duplicate network confirmation block from the Environment card.
- [x] **Regression tests & multi-resolution geometry checks (`tests/test_host_resources.py`)**: Added `QT_FORCE_STDERR_LOGGING=1` and 6 new Phase 4.1 regression tests including production `KvmPanel.qml` offscreen geometry verification at 768p (`730px`) and 1080p (`1000px`) with 5, 20, and 50 VMs (`157/157` passing under `-W error::ResourceWarning`).

---

## Phase 5 — New VM Wizard

- [x] **5.0 — Close all five Phase 4.1 review findings (`backend/networks.py`, `backend/storage.py`, `components/StorageCard.qml`, `BarWidget.qml`, `tests/test_host_resources.py`)**:
  - Fail-closed bridge/mode metadata inspection during `inspect_network_stop_plan()` and `stop_host_network()` (`DEPENDENCY_CHECK_FAILED` on unreadable `XMLDesc(0)` or `bridgeName()`, while preserving graceful degradation in read-only discovery).
  - Extended `stop_storage_pool()` active-guest checks to inspect `<disk type='dir'><source dir='...'/>` and `<filesystem type='mount|file|block|template'><source .../>` and to fail closed (`DEPENDENCY_CHECK_FAILED`) on unreadable pool volumes or `vol.path()` errors instead of skipping volumes.
  - Preserved filesystem paths verbatim (removed `.trim()`) across `components/StorageCard.qml` and `BarWidget.qml`.
  - Distinguished saved preferred pool from usable creation pool (`usableForCreation`, `usableCreationPool`, `savedPreferredUuid`) so automatic fallback prefers active usable directory pools over an inactive `default` pool.
  - Tracked `userConfirmed` and `groupConfirmed` independently in `detect_qemu_identity()`.
- [x] **5.1–5.5 — Backend capabilities, preflight plan, streaming `virt-install` runner & 5-step UI (`backend/wizard.py`, `backend/main.py`, `backend/mock_data.py`, `BackendState.js`, `components/VmWizard.qml`, `BarWidget.qml`, `KvmPanel.qml`, `i18n/en.json`)**:
  - Host capability discovery (`wizard_capabilities`, `mock_wizard_capabilities`), `osinfo-query` OS variant search (`wizard_os_variants`) with `generic` fallback, and OS-appropriate defaults (`recommended_defaults_for_os`: Linux `virtio`/`virtio` + UEFI; Windows `sata`/`e1000e` + VirtIO driver warning + Win11 UEFI/TPM 2.0 capability checks).
  - Read-only ISO accessibility diagnostics (`wizard_diagnose_iso`) preserving verbatim paths (including trailing spaces), verifying regular non-empty files, evaluating POSIX.1e ACL precedence without modifying host permissions, and formatting copyable `shlex.join()` `setfacl` hints.
  - Fingerprint-bound preflight validation (`wizard_create_inspect`): strict int/bool checks, fail-closed host CPU/RAM bounds, duplicate VM name check, active directory pool & free-space check (+ 64 MiB headroom), destination disk collision & fail-closed peer storage identity check, comma-in-path rejection for `virt-install` option safety, verbatim network/bridge checks, safe `--opt=value` argv preview, and SHA-256 `planFingerprint`.
  - Persistent background `--stream-create` NDJSON runner hosted on `BarWidget.qml` (survives popup close), with `PLAN_CHANGED` revalidation, fresh-UUID + qcow2 integrity + peer-exclusivity post-creation verification (`verify_created_domain`), bounded process-group cancellation (`CREATE_CANCELLED` / `CREATE_TERMINATION_UNCONFIRMED`, including early leader exit and verification-stage cancellation), and preserve-and-report `partialArtifacts` recovery.
  - Built 5-step `components/VmWizard.qml` (`General → Resources → Storage → Network → Summary`), Wayland ISO picker (`KeyboardPanel.yielding`), `[+ New VM (wizard)]` trigger button, persistent Create VM Job Card, and `PanelKeyCatcher.blocked` input focus handling; all user-facing strings in `i18n/en.json` and `Text.PlainText` throughout.
- [x] **Tests & visual verification (`tests/test_wizard.py`)**: Added 11 Phase 5 unit/integration/JS/Qt 6 production tests (`170/170` total passing under `-W error::ResourceWarning`), including offscreen Qt 6 renders of `KvmPanel.qml` + `VmWizard.qml` and bounded scroll checks at `730px` and `1000px`.

---

## Phase 5.1 — Creation Plan Integrity & Verification

- [x] **P1 #1 — Lossless `virt-install` compound-option enforcement (`backend/wizard.py`, `tests/test_wizard.py`)**: Reject `,`, `'`, `"`, and `\` in destination disk paths, ISO paths, and network/bridge names during preflight; verified lossless spaces & trailing spaces against real `virt-install --dry-run --print-xml=all` XML output.
- [x] **P1 #2 — Fail-closed ISO readability (`backend/wizard.py`, `tests/test_wizard.py`)**: Block creation whenever ISO access is denied or uncertain regardless of confirmed vs inferred QEMU identity, while preserving confirmed/inferred diagnostic explanations.
- [x] **P1 #3 — Tight pre-launch ISO identity revalidation (`backend/wizard.py`, `tests/test_wizard.py`)**: Revalidate ISO canonical path, regular-file status, `(st_dev, st_ino, st_size, st_mtime_ns)` inside `_revalidate_prelaunch_plan_identities()` immediately before `Popen` (`PLAN_CHANGED` on drift).
- [x] **P1 #4 — Complete post-creation domain verification (`backend/wizard.py`, `tests/test_wizard.py`)**: Pass reviewed `plan` into `verify_created_domain()` to verify exact requested disk virtual capacity, `qcow2` XML driver & detected format, single writable disk & bus, persistent vCPU/RAM allocations, requested network attachment & NIC model, firmware (`bios`/`uefi`), TPM 2.0 emulator presence/absence, image corruption flags (`qemu-img info -U`, safe with active installing guests), and peer storage exclusivity, preserving all artifacts on failure.
- [x] **P1 #5 — Network UUID binding & active requirement (`backend/networking.py`, `backend/wizard.py`, `tests/test_wizard.py`)**: Include network UUID in `discover_network_options()`, require active virtual networks during preflight, bind `(networkUuid, networkActive)` into `planFingerprint`, and revalidate network UUID+active / host bridge presence immediately before `Popen` (`PLAN_CHANGED` on drift).
- [x] **P2 #6–#8 — Summary free-space binding, Win11 override warnings & screenshot pluralization (`components/VmWizard.qml`, `backend/wizard.py`, `i18n/en.json`, `tests/test_wizard.py`)**: Bound Summary capacity line to `createPlan.spaceSummary` (`required · available`), added Win11 BIOS/no-TPM manual-override warnings in both preflight and UI, and corrected `Translations.tn()` pluralization in the offscreen screenshot harness (`176/176` tests passing).

---

## Phase 5.2 — Final Creation Runner Verification & Race Hardening

- [x] **P1 #1 — Explicit `--tpm=none` when TPM disabled (`backend/wizard.py`, `tests/test_wizard.py`)**: Explicitly append `--tpm=none` when `tpm=False` so `virt-install` never auto-adds an emulated TPM to UEFI guests (verified with real `virt-install --dry-run --print-xml=all`).
- [x] **P1 #2 — Final pre-launch cancellation recheck (`backend/wizard.py`, `tests/test_wizard.py`)**: Recheck both `cancel_event` and `cancel_check` immediately before `subprocess.Popen` after all validation and event emission, ensuring zero installer launches when `SIGTERM` arrives during final network lookup.
- [x] **P1 #3 — Reorder pre-launch revalidation (`backend/wizard.py`, `tests/test_wizard.py`)**: Execute network UUID+active / bridge lookups FIRST in `_revalidate_prelaunch_plan_identities()`, then execute lightweight local destination directory, destination disk non-existence, and ISO `(canonicalPath, dev, ino, size, mtime_ns)` checks LAST immediately before launch (catching concurrent disk appearance and ISO drift during network lookup).
- [x] **P1 #4 — Strict post-creation attachment & network UUID verification (`backend/wizard.py`, `tests/test_wizard.py`)**: Require exactly 1 matching NIC in `verify_created_domain()`, re-verify the reviewed virtual network UUID via `conn.networkLookupByUUIDString()`, and reject any unexpected writable storage device regardless of `device` classification (e.g. writable LUNs/floppies) while allowing readonly installation CDROMs and preserving all artifacts on failure (`180/180` tests passing).

---

## Phase 6 — OVA/VMDK Importer

- [x] **6.0 — Close Phase 5.2 P2 items (`backend/wizard.py`, `SPEC.md`, `ROADMAP.md`, `tests/test_wizard.py`)**: Moved pre-launch `stage`/`log` emissions ahead of `_revalidate_prelaunch_plan_identities()` (keeping final cancellation check immediately before `Popen`, with regression test), and updated `SPEC.md`/`ROADMAP.md` to document preserve-and-report cancellation recovery distinguishing automatically removable job-owned staging directories from preserved destination images and domains.
- [x] **6.1–6.4 — Python importer backend & standalone CLI (`backend/importer.py`, `scripts/ova_to_qcow2.py`, `backend/main.py`)**:
  - Archive & source validation (`inspect_import_source`, `inspect_vmdk_file`): rejects path traversal (`..`, absolute/backslash/drive/NUL), symlinks, hardlinks, special files, duplicate normalized members, member-count/uncompressed-size caps, 0-VMDK & multi-VMDK OVAs, invalid gzip headers, gzip bombs, VMDK backing files (`backing-filename`, `parentFileNameHint`), external/multi-extent VMDKs, corrupt headers, and oversized virtual disks; uses `os.fstat()` open-FD checks to close extraction TOCTOU.
  - Safe streaming extraction/decompression into exclusively job-owned `0700` staging directory (`O_EXCL | O_NOFOLLOW`, always removed in `finally:`), `qemu-img convert -p -f vmdk -O qcow2` in a process group with non-blocking `selectors` streaming (`\r` & `\n` progress lines) and `qemu-img check -f qcow2` output verification.
  - Standalone `--no-create` mode (`scripts/ova_to_qcow2.py`) and fingerprint-bound full local KVM import (`import_inspect`, `--stream-import`) reusing Phase 5.2 network UUID/active checks, `--tpm=none`, `verify_created_domain()`, process-group cancellation (`IMPORT_CANCELLED` / `IMPORT_TERMINATION_UNCONFIRMED`), and preserve-and-report `partialArtifacts`.
- [x] **6.5 — Importer UI, persistent job card & comprehensive tests (`components/VmImporter.qml`, `BackendState.js`, `BarWidget.qml`, `KvmPanel.qml`, `i18n/en.json`, `tests/test_importer.py`)**:
  - Added `[↑ Import OVA/VMDK]` button, collapsible `VmImporter` with Wayland file picker (`*.ova *.vmdk *.vmdk.gz`, verbatim paths, `KeyboardPanel.yielding`), `Convert only (--no-create)` toggle, pool/resource/network selectors, fingerprint-bound `Validate Plan` / `Start Import`, and persistent background Import Job Card with `Copy Log`, `Clear`, `Cancel Import`, `Dismiss`, and `partialArtifacts`.
  - Added 7 comprehensive test suites in `tests/test_importer.py` (`187/187` total passing under `-W error::ResourceWarning`), including malicious OVA/VMDK/gzip-bomb fixtures, standalone CLI tests on `.vmdk`/`.vmdk.gz`/`.ova`, real `virt-install --import --dry-run --print-xml=all`, end-to-end import + verification + cancellation, JS reducer, and offscreen Qt 6 production `VmImporter.qml` + `KvmPanel.qml` renders.

---

## Phase 6.1 — Import Integrity & Recovery

- [x] **P0 #1 — Staging conversion + atomic no-replace publish (`backend/importer.py`, `tests/test_importer.py`)**: Convert into an exclusively job-owned `0700` staging directory on the destination filesystem and publish atomically via `os.link` (with Linux `renameat2(RENAME_NOREPLACE)` fallback), guaranteeing concurrently created destinations remain byte-for-byte unchanged (`DESTINATION_EXISTS` with `partialArtifacts`).
- [x] **P1 #2 — Final post-check, post-publish & pre-import identity revalidation incl. `st_mtime_ns` (`backend/importer.py`, `tests/test_importer.py`)**: Revalidate `(dir, canonicalPath, regular-file, dev, ino, size, st_mtime_ns)` at the end of `verify_converted_qcow2()`, immediately after atomic publish, and immediately before `virt-install --import`.
- [x] **P1 #3 — Fail-closed pool-backed convert-only verification (`backend/importer.py`, `tests/test_importer.py`)**: Require a live libvirt connection and peer-storage exclusivity check whenever `poolUuid` is selected (even when `convertOnly=True`), while keeping standalone `--no-create --dest-dir` working without libvirt.
- [x] **P1 #4 — Exception-safe verification recovery & cancellation precedence (`backend/importer.py`, `tests/test_importer.py`)**: Catch `qemu-img check` `TimeoutExpired` / `OSError` and ordinary exceptions across Stage 3 disk verification and Stage 4 pre-import revalidation, prioritizing `_is_cancelled()` + `_ensure_pgid_terminated()` and always returning structured errors with `partialArtifacts`.
- [x] **P1 #5 — Incremental OVA tar enumeration (`backend/importer.py`, `tests/test_importer.py`)**: Replaced `tarfile.getmembers()` with incremental `for m in tf:` iteration enforcing member-count, size, and cancellation caps immediately during enumeration without reading past the limit.
- [x] **P2 #6 — Require live draft validity in `VmImporter.qml` (`components/VmImporter.qml`, `tests/test_importer.py`)**: Removed silent hardware fallbacks in `currentSpec` and required `canInspect` in `canCommitImport` so invalid hardware edits immediately disable `Start Import`.
- [x] **P2 #7 — Surface staging cleanup failures explicitly (`backend/importer.py`, `tests/test_importer.py`)**: Replaced silent `shutil.rmtree(..., ignore_errors=True)` with `_cleanup_staging_dirs()` emitting warnings and returning `cleanupWarnings` / `residualStagingDirs` (and appending to `partialArtifacts` on errors) while preserving primary outcomes (`193/193` tests passing).

---

## Phase 6.2 — Staging Ownership & Recovery Closure

- [x] **P0 #1 — Ownership-verified, descriptor-relative staging cleanup (`backend/importer.py`, `tests/test_importer.py`)**: Added `_create_owned_staging_dir()`, `_remove_dir_contents_fd()`, and `_remove_owned_staging_dir()` capturing `(path, dev, ino, uid, parentPath, parentDev, parentIno, basename)` for both extraction and conversion staging directories and verifying parent/directory identity & UID through `O_DIRECTORY | O_NOFOLLOW` + `dir_fd` operations before removing any entry; refuses deletion and preserves/reports replaced directories or symlinks via `cleanupWarnings`, `residualStagingDirs`, and `partialArtifacts`.
- [x] **P1 #2 — Shared post-refresh & pre-return destination identity verification (`backend/importer.py`, `tests/test_importer.py`)**: Extracted `_verify_published_disk_identity()` and invoked it after atomic publish, after storage pool `refresh(0)`, immediately before returning convert-only success, and in Stage 4 pre-import revalidation (rejecting replacements made during pool refresh with `IMPORT_VERIFICATION_FAILED`).
- [x] **P1 #3 — Structured subprocess launch error recovery (`backend/importer.py`, `tests/test_importer.py`)**: Wrapped `_run_streaming_pgid_subprocess()` calls for both `qemu-img convert` (`IMPORT_CONVERSION_FAILED`) and `virt-install --import` (`IMPORT_VM_CREATE_FAILED`) so launch `OSError`/exceptions return structured operation-specific errors with `partialArtifacts`, cleanup warnings/residuals, and cancellation precedence rather than escaping as `INTERNAL_ERROR`.
- [x] **P2 #4 — Centralized cleanup finalization across all failure paths (`backend/importer.py`, `tests/test_importer.py`)**: Made `_finalize_cleanup()` idempotent and wrapped `run_import_job()` with centralized `except BackendError` / `except Exception` finalization so early failures (e.g., `INVALID_VMDK` after extraction) attach `cleanupWarnings`, `residualStagingDirs`, and `partialArtifacts` while preserving the original error code and message.
- [x] **P2 #5 — Honor cancellation during initial OVA inspection (`backend/importer.py`, `tests/test_importer.py`)**: Propagated `cancel_check` through `inspect_import_plan()` and `inspect_import_source()`, checking cancellation during incremental tar header enumeration and propagating `IMPORT_CANCELLED` immediately without enumerating remaining members (`198/198` tests passing).

---

## Pre-Release Corrections Carried Forward (Resolved in Phase 7.1)

### From Phase 3.2.2 Review (Hardware Reliability)
- [x] **Runtime identity check during live hardware verification** (`backend/hardware.py`, `tests/test_hardware.py`): Captured original runtime domain ID in `_preflight_live_hardware()`, added `_fresh_runtime_identity()` performing fresh UUID lookups before/during/after `XMLDesc(0)` in `_verify_live_convergence()` and `_read_actual_allocations()`, and preserved `LIVE_STATE_LOST` as unresolved whenever the VM stops or restarts.
- [x] **Concurrent undefine during combined hardware update** (`backend/hardware.py`, `tests/test_hardware.py`): Downgraded persistent status to `"unverified"` with `PERSISTENT_STATE_LOST` (or `PERSISTENT_VERIFICATION_UNAVAILABLE`), cleared obsolete `configFingerprint`, and required reconciliation when `actual.persistent is None`.
- [x] **Response-independent hardware reconciliation deadline & reload-verified unlock** (`BackendState.js`, `BarWidget.qml`, `tests/test_backend_contracts.py`): Added `evaluateHardwareReconcileDeadlines()` invoked on timers and failed details responses, plus `requestHardwareReconcileReload()` / `handleHardwareReconcileReloadFailed()` keeping reconciliation locked until a fresh details fetch succeeds.

### From Phase 3.3.1 Review (Mock Data & Interactive Picker)
- [x] **Mock domain details consistency** (`backend/mock_data.py`, `tests/test_backend_contracts.py`): Resolved mock profiles by UUID/name in `build_mock_domain_details()` so expanded vCPU, RAM, firmware, NVRAM, TPM, and disk paths match the selected mock domain card.
- [x] **Wayland file-picker check**: Verified real `zenity --file-selection` argv launch and clean cancellation under Wayland (`kdialog` is not installed on this host).

### From Phase 3.4.1 Review (Networking Diagnostics & Partial Baseline)
- [x] **Distinguish verification read failure from confirmed VM state loss** (`backend/networking.py`, `tests/test_networking.py`): Distinguished `VIR_ERR_NO_DOMAIN` / inactive / runtime-ID-changed (`PERSISTENT_STATE_LOST` / `LIVE_STATE_LOST`) from temporary lookup or `XMLDesc(0)` read failures (`PERSISTENT_VERIFICATION_UNAVAILABLE` / `LIVE_VERIFICATION_UNAVAILABLE`).
- [x] **Partial-success NIC editor baseline sync** (`components/VmDetails.qml`, `BarWidget.qml`, `tests/test_networking.py`): Propagated `outcome: "partial"` with per-scope statuses to `VmDetails.qml`, syncing `_syncedNetFp` / `_syncedNetLiveFp` for applied scopes without triggering false `netExternalDrift` while preserving the unsuccessful scope's draft.

---

## Phase 7 — Final Testing, Reliability Closure, Documentation & Release Candidate

- [x] **7.0 — Importer staging ownership & explicit cleanup (`backend/importer.py`, `tests/test_importer.py`)**: Retained verified `dir_fd` descriptors on staging records, verified staging ownership before extraction/VMDK inspection/conversion/publish (`_verify_staging_dir_unchanged`, `IMPORT_STAGING_CHANGED`), bound extraction/decompression to `dir_fd`, restricted `_remove_owned_staging_dir()` strictly to explicitly recorded `allowedFiles` (`disk.vmdk`, `converted.qcow2`) preserving any unexpected entries, and handled `_create_owned_staging_dir()` initialization failures with ownership-verified cleanup and explicit residual reporting (`3` new regression tests).
- [x] **7.1 — Seven tracked pre-release corrections**: Resolved all 7 items above with automated unit, JS reducer, and production Qt 6 regression coverage.
- [x] **7.2 — Live QEMU acceptance testing (`backend/wizard.py`, `tests/test_wizard.py`)**: Ran 14/14 end-to-end checks on live `qemu:///system` (libvirt `12.10.0`) with disposable guests/pool (OVA import, Wizard UEFI `--tpm=none`, live SPICE `virt-viewer` console, snapshots, persistent HW, disk relink, networking, `virt-clone`, lifecycle, pool lifecycle), fixed live-QEMU `0600` libvirtd-owned disk verification via `_verify_created_disk_via_libvirt()` fallback with regression tests, and verified `qemu:///system` returned to spotless `domains: []`, `pools: []`.
- [x] **7.3 — UI consistency, plain-text & security audit (`KvmPanel.qml`, `components/PoolsNetworksCard.qml`)**: Eliminated both `MouseArea` layout-anchor warnings, confirmed 100% `Text.PlainText` across all QML `Text` blocks, zero `shell=True`, zero `sudo`, and zero QML warnings across offscreen renders.
- [x] **7.4 — Documentation, screenshots & privacy scan (`README.md`, `docs/screenshots/*.png`)**: Completed `README.md`, generated 5 clean anonymized screenshots (`bar-widget.png`, `panel-overview.png`, `panel-details.png`, `panel-wizard.png`, `panel-importer.png`), validated manifest (`omarchy plugin validate .`), and passed the pre-publish privacy scan (zero local user paths, hostnames, keys, or tokens).
- [x] **7.5.1 — Storage-integrity blockers & documentation corrections (`backend/disks.py`, `backend/cloning.py`, `backend/storage.py`, `backend/importer.py`, `README.md`, `tests/`)**:
  - Extended `_collect_peer_on_disk_chain()` with `_inspect_unreadable_peer_via_libvirt()` so `0600` libvirtd-owned managed peer volumes allow consecutive VM creation and pool-backed imports while preserving backing-chain discovery and failing closed on untracked unreadable files.
  - Replaced filename-only `allowedFiles` in `backend/importer.py` with exact `(dev, ino, uid, sizeBytes, mtimeNs)` `trackedFiles` (pre-creating `converted.qcow2` exclusively before `qemu-img convert` and locking size/mtime after conversion) so same-name replacements in staging directories are preserved untouched and reported.
  - Updated `README.md` with Arch `libvirt-python` & `libosinfo` packages, authorized libvirt access wording, `--network-source default`, repo URL, and Troubleshooting section.
- [x] **7.5.2 — Outstanding live QEMU acceptance checks (`backend/networking.py`, `tests/test_networking.py`)**: Verified 6/6 live `qemu:///system` scenarios (BIOS boot, consecutive UEFI + TPM 2.0 boot while VM #1's `0600` disk exists, pool-backed OVA import alongside unreadable peer disks, live `updateDeviceFlags` NIC switch including `<forward mode='bridge'/>` expansion fix, live RAM balloon partial-success/reconciliation, and live vCPU hotplug) with spotless host cleanup (`domains: []`, `pools: []`). Interactive Wayland GUI file selection + focus restoration inside the live Omarchy shell remains documented as manual/desktop-session verification (`zenity` argv launch verified on Wayland).
- [x] **7.5.3 — Release commit & clean installation verification**: Audited all 62 tracked files (including `AGENTS.md`, `SPEC.md`, `ROADMAP.md`, `TASKS.md`, `HANDOFF.md`) for personal/host-specific information, created local release commit `feat: release KVM Manager for Omarchy v0.1.0`, verified clean Git clone (`omarchy plugin validate` exit 0, full test suite under `-W error::ResourceWarning`, `omarchy agent look plugin` `56x26`), verified anonymous HTTPS reachability (`git ls-remote https://git.cloudadrift.net/mcsco/kvm-widget.git`), and verified full plugin lifecycle (`omarchy plugin add` → `enable` → live `omarchy-shell open`/`close` → `disable` → `remove`).
- [x] **7.5.5 — Final storage-integrity & networking corrections (`backend/disks.py`, `backend/cloning.py`, `backend/networking.py`, `tests/test_disks.py`, `tests/test_networking.py`, `TASKS.md`, `HANDOFF.md`)**:
  - Restricted unreadable libvirt-managed peer `qcow2` fallback strictly to brand-new destination creation (`allow_libvirt_unreadable_qcow2=True` in `backend/cloning.py`) while requiring readable headers (or guaranteed headerless `raw`/`iso` format) for disk relinking (`backend/disks.py`) and pool stop (`backend/storage.py`), rejecting unreadable peer `qcow2` disks with `DEPENDENCY_CHECK_FAILED` on both inspection and execution without modifying domain XML.
  - Extracted shared `_live_attachment_matches_config()` in `backend/networking.py` and reused it across discovery (`pendingNextBoot: false`), planning (`changed: false`), and live mutation verification for `<forward mode='bridge'/>` networks.
  - Corrected tracked-file counts (`62`) in `TASKS.md` and `HANDOFF.md`, updated the local release commit, and re-verified clean clone, full test suite (`210/210`), manifest validation, bar preview, and `omarchy plugin add` / `enable` / `disable` / `remove`.
- [x] Published v0.1.0 and the v0.1.1 popup update. See [HANDOFF.md](HANDOFF.md) for verification.
