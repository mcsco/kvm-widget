# AGENTS.md — KVM Manager (`net.cloudadrift.kvm-widget`)

Repository-specific instructions for agents working on `kvm-widget`.

## Planning Documents
Read only the documents needed for the current task:
- `SPEC.md` — product principle, boundaries, architecture, UI layout, security requirements.
- `ROADMAP.md` — Phases 0–7, priorities, risks, and measurable exit criteria.
- `TASKS.md` — active phase, task checklist, and validation status.
- `HANDOFF.md` — milestone log, verified environment facts, and next steps.

## Non-Negotiable Architecture & Security Rules
1. **Guiding principle**: Keep frequent VM operations fast in the Omarchy bar panel; hand off advanced management to `virt-manager`.
2. **Backend IPC**: All libvirt interactions go through `backend/main.py` (Python 3 + `libvirt-python`) via JSON over `stdin`/`stdout`. Never invoke `sudo`. External CLI tools (`virt-viewer`, `virt-install`, `virt-clone`, `qemu-img`, `virt-manager`) must be invoked with argument arrays (`shell=False`).
3. **URI restriction**: Only `qemu:///system` (production) and `test:///default` (automated test opt-in) are allowed. Reject arbitrary URIs.
4. **Domain identity**: Identify domains internally by lowercase RFC 4122 UUID. Newly created resource names must match `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}$` (rejecting `.`, `..`, and leading `-`). Existing domains with other names remain manageable by UUID.
5. **QML plain text**: Set `textFormat: Text.PlainText` on every QML `Text` element displaying external/dynamic data (VM names, titles, paths, errors, logs, tooltips).
6. **Translations**: Put user-facing strings in `i18n/en.json` and read them through `Commons.Translations`.
7. **XML edits (Phase 3+)**: Read inactive persistent XML, target exact device (never assume `vda`), preserve namespaces/unrelated config, validate, keep rollback backup, and re-read to verify.
8. **No secrets or homelab data**: Never store credentials or commit personal hostnames, IPs, or local user paths.

## Verification Commands
- Backend tests: `python3 -m unittest discover -s tests -v`
- Manifest schema check: `omarchy plugin validate .`
- Bar widget QML check: `omarchy agent look plugin .`
- Popup panel verification: live Hyprland screenshot capture (`omarchy agent look plugin` captures the bar strip only).
