# KVM Manager for Omarchy (`net.cloudadrift.kvm-widget`)

A native [Omarchy](https://omarchy.org) shell bar widget and management panel for local KVM/QEMU virtual machines powered by `libvirt-python`.

**Guiding principle:** keep frequent VM operations fast in the Omarchy bar panel; hand off advanced configuration to `virt-manager` with one click.

![Bar Widget](docs/screenshots/bar-widget.png)

## Screenshots

| Overview | Expanded Details |
|---|---|
| ![KVM Manager Overview](docs/screenshots/panel-overview.png) | ![Expanded VM Details](docs/screenshots/panel-details.png) |

| New VM Wizard | OVA / VMDK Importer |
|---|---|
| ![New VM Wizard](docs/screenshots/panel-wizard.png) | ![OVA/VMDK Importer](docs/screenshots/panel-importer.png) |

## Features

- **Bar Indicator & Live Inventory**: Running/total VM counter (`running/total`) on the Omarchy bar with adaptive polling (`3s` while open or reconciling, `12s` while idle), preserving last-known inventory with a stale banner if `libvirtd` restarts.
- **Search & Filter**: Instant client-side search across VM name/title and status filters (`All`, `Running`, `Off`, `Paused`) plus one-click `virt-manager` handoff.
- **VM Lifecycle & Console**: Start, graceful Shutdown (with asynchronous reconciliation), Reboot, Pause/Resume, Force Off (with confirmation, including transient-VM warning), Undefine (confirmation-gated), and graphical SPICE/VNC console launch (`virt-viewer` / `remote-viewer` / `virt-manager --show-domain-console`).
- **Expandable VM Details**: Live CPU/RAM/block/network stats (`2.5s` only while expanded), guest IP addresses (`lease`/`arp`/`agent`), firmware (`BIOS`/`UEFI`), TPM 2.0, autostart toggle, and offline internal snapshot management (`Create`, `List`, `Revert`, `Delete` with metadata-fingerprint confirmations).
- **Persistent & Live Hardware Editor**: Edit vCPUs and RAM with explicit `Persistent`, `Live`, and `Live + Persistent` scopes, split-allocation preservation, `<cputune>` pinning guards, host capacity validation, and bounded convergence reconciliation.
- **Multi-Disk Relinking**: Inspect and relink missing or moved `.qcow2`/`.raw` disks targeting the exact `<target dev>`, with Wayland file picker (`zenity`/`kdialog`), backing-chain & peer-exclusivity checks, UEFI NVRAM protection, and rollback verification.
- **Per-VM Networking**: Switch MAC-targeted NICs between libvirt virtual networks (`default` NAT, isolated networks) and externally managed host Linux bridges (`br0`) while preserving model, PCI address, and bandwidth settings.
- **Asynchronous Cloning**: Offline-first `virt-clone` with preflight storage/capacity/name checks, live progress log, process-group cancellation (`SIGTERM` → `SIGKILL`), and post-clone UUID/MAC/disk/NVRAM isolation verification.
- **Host Networks & Storage Pools**: Primary NAT network (`virbr0`) quick controls with affected-VM pre-stop confirmation, collapsible Pools & Networks drawer with DHCP leases and pool volumes, preferred pool selection (`0600` atomic config), directory pool creation, and read-only POSIX.1e ACL QEMU traversal diagnostics (never runs `chmod` on `/home`).
- **New VM Wizard**: Five-step wizard (`General → Resources → Storage → Network → Summary`) backed by `virt-install`, `osinfo-query` OS variants, `edk2-ovmf` UEFI, optional `swtpm` TPM 2.0 (explicit `--tpm=none` when disabled), ISO readability diagnostics, and strict post-creation verification.
- **OVA / VMDK Importer & Standalone CLI**: Imports local `.ova` (single-VMDK), `.vmdk`, and `.vmdk.gz` images with incremental archive inspection, decompression/gzip-bomb caps, VMDK backing-file/external-extent rejection, atomic no-replace `.qcow2` publication (`os.link` / Linux `renameat2(RENAME_NOREPLACE)`), optional `--no-create` convert-only mode, and standalone CLI usage via [`scripts/ova_to_qcow2.py`](scripts/ova_to_qcow2.py).

## Requirements

### Required
- Omarchy desktop shell (Quickshell / Qt 6)
- `libvirt` (`libvirtd` / `virtqemud`) and `qemu-full` (or `qemu-desktop` + `qemu-img`)
- Python 3 with `libvirt-python` (Arch Linux package: `libvirt-python`)
- Authorized local `qemu:///system` libvirt access (no `sudo` is ever used). Depending on your host policy, this can be configured via polkit rules or by adding your user to the `libvirt` group:
  ```bash
  sudo usermod -aG libvirt "$USER"
  # Log out and back in for group membership to take effect
  ```

### Optional (enables corresponding UI features)
- `virt-viewer` (graphical SPICE/VNC console)
- `virt-install` (New VM Wizard, OVA/VMDK full VM import, `virt-clone`)
- `libosinfo` (`osinfo-query` OS variant database for the New VM Wizard)
- `edk2-ovmf` (UEFI firmware) and `swtpm` (emulated TPM 2.0)
- `zenity` or `kdialog` (Wayland file/directory pickers)
- `virt-manager` (one-click handoff for advanced VM management)
- `wl-clipboard` (`wl-copy` for Copy Log / Copy Command buttons)

## Installation

### From Git (recommended)
```bash
omarchy plugin add https://git.cloudadrift.net/mcsco/kvm-widget.git --enable
```

### From a local checkout (development)
```bash
omarchy plugin validate /path/to/kvm-widget
ln -s /path/to/kvm-widget ~/.config/omarchy/plugins/net.cloudadrift.kvm-widget
omarchy plugin enable net.cloudadrift.kvm-widget
```

Then enable **KVM Manager** (`net.cloudadrift.kvm-widget`) on your Omarchy bar via Omarchy bar settings or `~/.config/omarchy/shell.json`.

### Standalone OVA / VMDK Converter CLI
`scripts/ova_to_qcow2.py` can also be invoked directly outside the Omarchy panel:

```bash
# Convert-only (.ova, .vmdk, or .vmdk.gz -> .qcow2 without creating a VM)
./scripts/ova_to_qcow2.py \
  --source /path/to/appliance.ova \
  --name my-vm \
  --dest-dir /var/lib/libvirt/images \
  --no-create

# Full local KVM import into an existing libvirt directory pool
./scripts/ova_to_qcow2.py \
  --source /path/to/appliance.ova \
  --name my-vm \
  --pool-uuid <pool-uuid> \
  --os-variant archlinux \
  --vcpus 2 --memory 2048 \
  --network-source default
```

## Security & Architecture

- **Native libvirt IPC**: All libvirt interactions run inside `backend/main.py` (Python 3 + `libvirt-python`) via newline-delimited JSON over `stdin`/`stdout`. External CLIs (`virt-viewer`, `virt-install`, `virt-clone`, `qemu-img`, `virt-manager`, `zenity`, `kdialog`) are always executed with argument arrays (`shell=False`).
- **Zero `sudo`, zero secrets, zero telemetry**: Uses only local `qemu:///system` (`test:///default` is opt-in for automated tests only), stores no credentials, makes no network requests, and never modifies `/home` directory permissions.
- **UUID identity & strict input validation**: Domains are addressed internally by lowercase RFC 4122 UUID. Newly created resource names match `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$` (rejecting `.`, `..`, and leading `-`). Filesystem paths are preserved verbatim without trimming.
- **Plain-text QML rendering**: Every QML `Text` element displaying dynamic or external data sets `textFormat: Text.PlainText`.
- **Safe XML mutations & recovery**: Configuration edits read secure inactive XML (`require_secure=True`), verify configuration fingerprints before `defineXMLFlags`, and preserve unrelated XML namespaces and devices. Background jobs clean up only ownership-verified, explicitly tracked staging files and preserve destination images and domains for manual inspection via `partialArtifacts`.

## Troubleshooting

### Read-only connection or permission denied
- Confirm your user has authorized `qemu:///system` access (e.g., `virsh -c qemu:///system list --all` succeeds without `sudo`).
- If using group-based polkit authorization, verify `id -Gn` includes `libvirt` (re-login after `usermod -aG libvirt "$USER"`).
- When connected read-only (`ro`), VM inventory, details, and graphical consoles remain usable while mutating controls are disabled.

### Libvirt daemon unavailable
- Check that the local libvirt daemon socket is active:
  ```bash
  systemctl status libvirtd.service virtqemud.socket
  ```
- While the daemon is unreachable, the widget preserves the last-known VM inventory with a stale banner and disables mutations until connectivity recovers.

### Inaccessible storage pool or ISO path
- **Traversal OK** means the QEMU account can follow the directory path to a managed disk. **Inferred** means the widget used a system default for the account. The check covers the pool and its parents. Each disk still needs appropriate file permissions, which [libvirt can manage](https://libvirt.org/drvqemu.html#file-ownership).
- QEMU does not need directory write access just to use an existing disk. The wizard checks ISO readability separately. Imports also check whether your login account can write the converted image.
- If an older version suggested a QEMU write grant, inspect the current ACL with `getfacl -p /var/lib/libvirt/images` before making changes. An entry for your login account is separate from one for QEMU. The widget never changes permissions or removes existing ACL entries.

### Missing optional tools
- Open **Environment & Connection** at the bottom of the panel to see which host binaries (`virt-viewer`, `virt-install`, `virt-clone`, `qemu-img`, `osinfo-query`, `zenity`, `kdialog`, `virt-manager`) are detected and install any missing Arch packages (`virt-viewer`, `virt-install`, `libosinfo`, `edk2-ovmf`, `swtpm`, `zenity`, `wl-clipboard`).

### Preserved partial artifacts or residual staging directories
- If a clone, VM creation, or OVA/VMDK import fails or is cancelled, destination `.qcow2` images and libvirt domain definitions are intentionally preserved and listed under **Partial artifacts** so existing data is never deleted automatically.
- Exclusively job-owned staging files are cleaned up automatically only after inode/UID/size/mtime ownership verification; if any staging directory or file was modified externally or could not be removed, its path is reported in `residualStagingDirs` / `cleanupWarnings` for manual inspection and removal.

## v0.1.3 release notes

- Fixed a false QEMU permission warning in **Image Storage** and incorrect blocks during VM creation and import. Directory pools now check traversal, including execute-only paths.
- The storage card shows which directory blocks traversal. It withholds copyable ACL changes when the QEMU account is inferred or permissions cannot be verified.

## v0.1.2 release notes

- The widget blocks snapshot creation and revert when it finds a writable LUN, floppy or other unsupported disk device. Read-only media can stay attached. Use `virt-manager` to inspect unsupported configurations.
- Reopening **Undefine** or switching VMs starts a fresh storage check. Confirm stays disabled until the current VM's keep-storage plan passes.
- OS search and ISO checks can run while the wizard loads. Switching VMs discards outstanding detail, statistics and snapshot replies.
- VM creation and import require an installed OS short ID or `generic`. An invalid ID leaves the destination free for a corrected retry. Convert-only imports skip this check.
- Clone, create and import jobs have a one-hour default time limit. If recovery stalls, the widget reports that it could not verify cleanup. Check the VM, destination files and running tools before retrying.
- Expand a VM to fetch its snapshot count. The card keeps the last known count after collapse, including zero. Reopen the drawer to refresh changes made in other tools.
- The wizard and importer recognize equivalent paths containing repeated slashes or `./`, including during ISO checks. Spaces in file and directory names remain significant.
- OS search distinguishes an empty result from an unavailable catalog. Clear the search to restore the default choices. Windows installation warnings now use the translation catalog.

## Known Scope Boundaries

- **Undefine + delete storage** is disabled (`FEATURE_DISABLED`). Use **Undefine (keep storage)** and remove disk files manually or via `virt-manager`.
- **Automated existing-VM storage migration** is deferred past v1; create/select a preferred directory pool for new VMs or use **Disk Relink** after moving disk images manually.
- **Snapshots** support offline internal snapshots on persistent shut-off `qcow2` VMs only.
- **OVA import** supports single-VMDK appliances only (multi-disk OVAs are rejected cleanly with guidance to extract individual VMDKs).

## Development & Verification

```bash
# Run the full automated backend, JS reducer, and Qt 6 QML test suite
python3 -W error::ResourceWarning -m unittest discover -s tests -v

# Validate the Omarchy plugin manifest
omarchy plugin validate .

# Preview the bar widget with mock data
omarchy agent look plugin . --set mockCount=5
```

## License

[GPL-3.0](LICENSE)
