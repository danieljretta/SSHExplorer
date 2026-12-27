# SSHExplorer specification

A Windows 11 SSH file explorer that integrates with File Explorer.

## Links and addresses
- A link (`sshe://`, optionally `ssh://`, configurable in Settings) opens the target in Windows Explorer.
- Format `sshe://[user@]host[:port][/path]`, IPv6 in brackets.
- Paths: `/etc/nginx`, `/~/src`, `/C:\Windows\`, `/C:/Windows`, `/%USERPROFILE%\Desktop`.
  Accept percent-encoded and literal `%` and backslashes.
- Explorer shows `\\sshe\user@host\...`. Windows remotes' drives appear as `C$`.
- Right click in Explorer offers copying the full `sshe://` URL.

## Credential rules
- Rules match on host (exact, prefix, suffix), port, or `*`. First match wins; only one applies.
- Priority order is drag-reorderable. A new exact-host rule is inserted at the top.
- Prefill from configuration found on the system where possible.
- Agents: OpenSSH agent pipe and Pageant. Keys: OpenSSH, PEM, PPK v2/v3; Ed25519, ECDSA, RSA.
- Passphrases: prompt, then remember in the vault or keep in memory for N minutes.
- A rule that names a key uses only that key.
- Password auth and keyboard-interactive (Duo etc.). 2FA hosts cannot reconnect silently.
- Read `~/.ssh/config` (alias, user, port, key file). Jump hosts are v1.x.
- Optional per rule: take the login username from the server banner.
- Host key policy: global default, per-rule override: Ask (default), Trust on first use (changed key is
  a hard stop), Accept everything (per rule only, red warning).
- Do not send a password to a never-trusted host from a link unless the rule names that exact host.

## Mounting (per rule)
- Default: not kept; closing the window disconnects.
- Timed: stays X minutes, then as long as used within the last Y minutes.
- Permanent: restored at sign-in and kept connected.
- Expiry drops the connection only; the path stays and reconnects on use.

## Packaging
- One self-contained, self-installing exe: management UI, installer, uninstaller. Start menu shortcut
  opens Settings. Links can never carry security settings.

## Settings
- Initial pane: host history (sortable, searchable, exportable; first and last connected).
- Rules, defaults, appearance (follow system, or manual dark/light), backup, with usage descriptions.
- Toggle for the Internet-zone mapping of `\\sshe` (on by default).
- Granular export/import (one, many, all hosts; whole configuration) in a single file.
- Keep GUI text terse. Polish at the end.

## Explorer integration (both v1)
- "SSH Hosts" folder in the sidebar.
- Linux permissions tab in file properties (mode bits, recursive option; owner/group read-only).

## Project constraints
- Intended to be open source, as WinFsp's FLOSS exception requires. Released under the Apache License 2.0.
- Show "WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos" and
  https://github.com/winfsp/winfsp in the UI and docs. Ship only the unmodified WinFsp installer.
