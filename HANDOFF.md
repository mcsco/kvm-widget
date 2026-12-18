# HANDOFF.md — KVM Manager (`net.cloudadrift.kvm-widget`)

## Current Status
- **Active Phase**: Phase 7.5.5 complete; **paused for Final Release Sign-Off** (not pushed, not tagged).
- **Last Completed Milestone**: Phase 7.5.5 (2026-12-18)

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
- Plugin install/enable/open-close/disable/remove lifecycle: **PASS** (zero residual files or enabled state).
- Anonymous HTTPS remote reachability (`https://git.cloudadrift.net/mcsco/kvm-widget.git`): **PASS** (exit 0).
- Live `qemu:///system` acceptance suites (7.2 + 7.5.2): **20/20 PASS**; host spotless (`domains: []`, `pools: []`).

## Documented Release Limitations (v0.1.0)
- `Undefine + delete storage` remains intentionally disabled (`FEATURE_DISABLED`).
- Automated existing-VM storage migration remains deferred past v1.
- Interactive GUI file selection inside a live Zenity dialog and Omarchy panel focus restoration after dialog close remain a manual desktop check (`zenity --file-selection` argv launch and cancellation verified on Wayland; `kdialog` not installed on host).

## Next Step
Await **Final Release Sign-Off** and explicit authorization before tagging `v0.1.0` and pushing to `origin`.
