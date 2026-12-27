# SSHExplorer

Created using Claude Code.

Browse SSH servers in Windows File Explorer. An `sshe://` link opens the server's files at
`\\sshe\user@host\…`, as an ordinary folder.

Windows 11. One self-installing exe.

Uses WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos,
<https://github.com/winfsp/winfsp> (GPLv3 with the FLOSS exception).

## Features

- `sshe://` links, and optionally `ssh://`, open straight in Explorer.
- Sign-in rules by host and port: keys (OpenSSH, PEM, PuTTY), SSH agent or Pageant, passwords and
  two-factor prompts. `~/.ssh/config` is read too.
- A changed server key is refused.
- Connections close when you are done, after a set time, or stay on and return at sign-in.
- In Explorer: a Linux permissions tab in file properties, **Copy SSH link** and **Open terminal here** in
  the right-click menu, and an **SSH Hosts** folder in the sidebar.
- Per rule: read-only access, start folder, drive letter, connect timeout and keep-alive.
- A library of saved hosts, history, backup and restore.
- A Server tab to let other PCs sign in to this one.
- Linux and Windows servers.

## Screenshots

The Settings window at its smallest size, with example data.

<table>
<tr>
<td valign="top"><b>Library</b>: saved hosts in categories<br><img src="docs/images/window-library.png" width="400" alt="Library tab"></td>
<td valign="top"><b>Rules</b>: how to sign in, host by host<br><img src="docs/images/window-rules.png" width="400" alt="Rules tab"></td>
</tr>
<tr>
<td valign="top"><b>Server</b>: let other PCs sign in to this one<br><img src="docs/images/window-server.png" width="400" alt="Server tab"></td>
<td valign="top"><b>Settings</b>: hover a setting to read what it does<br><img src="docs/images/window-settings.png" width="400" alt="Settings tab"></td>
</tr>
<tr>
<td valign="top"><b>History</b><br><img src="docs/images/window-history.png" width="400" alt="History tab"></td>
<td valign="top"><b>About</b><br><img src="docs/images/window-about.png" width="400" alt="About tab"></td>
</tr>
</table>

The rule editor:

<img src="docs/images/window-rule.png" width="400" alt="Rule editor">

## Install

Run `SSHExplorer.exe` and accept the prompt. It installs WinFsp if needed, adds a Start menu entry for
Settings, and registers `sshe://` links. Run it again to upgrade or uninstall (also in Installed apps).
The exe is not code-signed, so SmartScreen will warn.

## Use

Links are `sshe://[user@]host[:port][/path]`:

    sshe://192.168.1.1
    sshe://root@box.local:2222/etc/nginx
    sshe://me@host/~/src
    sshe://me@winbox/%USERPROFILE%\Desktop

Without a rule, SSHExplorer uses `~/.ssh/config`, your agent and default keys, then asks for a password.
A rule can hold a password (for one host and user). It is saved with Windows DPAPI and used when keys fail.

Tabs in Settings (Ctrl+1 to Ctrl+7):

- **Library:** saved hosts in categories up to five levels deep. Drag to file hosts or nest categories;
  right-click for the rest. Export writes a category and everything under it, with no passwords or keys.
- **History:** type `user@host` and press Enter to connect. **Add to library** saves selected hosts.
  **Import…** adds servers found in past `ssh`, `scp` and `sftp` commands in PowerShell, bash and zsh
  history on Windows (not inside WSL).
- **Rules:** the first match wins. The tab shows which rule a host gets and flags rules that can never be
  used; the editor can test a sign-in.
- **Connections:** open shares, trusted server keys and saved passwords.
- **Settings:** appearance, new server keys, Explorer and background options, how long to keep history,
  and **Backup** (settings, rules, library, history and trusted keys; passwords only with a passphrase).
- **Server:** sets up the Windows OpenSSH Server so other PCs can sign in to this one: install, which
  networks and addresses may connect, allowed keys, and optionally your Windows password with a block after
  wrong tries. A list at the top shows who can get in.
- **About:** versions, licenses, and **Check for updates** (asks GitHub, only when pressed).

### Terminal and devices without SFTP

**Open terminal here** opens a console on SSHExplorer's own connection, so it signs in the way the share
does (saved passwords, PuTTY keys, agents, rules, trusted keys). `~/.ssh/config` forwarding and other
`ssh.exe` options do not apply, and "Disconnect when the PC locks" does not close terminals.

Some devices, such as many routers, allow sign-in but have no SFTP. A link to one offers a terminal instead.

## Security

- A link only chooses where to go; it cannot carry settings, passwords or key paths.
- A changed server key is refused unless a rule explicitly accepts everything.
- A password is not sent to a never-seen server without confirmation, unless a rule names that host.
- Saved passwords are protected with Windows DPAPI; exports encrypt them with your passphrase.
- Anyone you let into the Server gets a full shell as you; file-only sharing is not offered.
- `\\sshe` is in the Internet zone by default, so Windows warns before running server files.

## Command line

Installing also adds a console copy, `C:\Program Files\SSHExplorer\sshe.exe`. It prints to the terminal and
returns an exit code, so it works in scripts; no window opens. `sshe help` (or
`sshe help --json`) lists everything.

```
sshe status                              version, agent, open shares, server
sshe hosts                               servers connected to before
sshe rules [add|remove] ...              sign-in rules
sshe library [list|add|remove|move|category|export|import]  saved hosts in categories
sshe password set|forget|list ...        saved passwords (from stdin: --password-stdin)
sshe test <user@host[:port]>             sign in and report
sshe ls|cat|get|put|exec <user@host> ... browse, read, copy and run
sshe open <user@host>                    mount it as \\sshe\... (starts the agent if needed)
sshe mounts | unmount <share> | quit
sshe server status|set|check-password|apply|install|uninstall|start|stop|keys ...
```

- `--json` on any command gives one JSON object: `{"ok":true,...}` or `{"ok":false,"code":"...","error":"..."}`.
- Exit codes: 0 done, 1 failed, 2 wrong usage, 3 needs input (password, unknown host key), 4 not found,
  5 not approved (Windows prompt declined). `exec` returns the remote command's own exit code, or 255 if it
  could not run.
- It never prompts. Pass answers as flags: `--password-stdin`, `--trust-new` (accept a new host key; a
  changed key is always refused), `--force` (replace a file).
- Server install, apply, uninstall, start and stop still show the Windows approval prompt; `server uninstall`
  also needs `--yes`.

## Build

Needs the .NET 10 SDK and Visual Studio C++ Build Tools (x64 and ARM64).

    .\build.ps1            # produces dist\SSHExplorer.exe

The first build downloads the WinFsp installer and checks its signature. Versions are in `version.txt`;
each build counts up the last number, and the middle one is changed by hand.

## Test

The mount and integration tests need WinFsp installed and a test server that runs in QEMU
(`winget install SoftwareFreedomConservancy.QEMU`).

    .\vm\start-vm.ps1      # downloads Alpine, creates keys and a password; first boot takes a few minutes
    .\build.ps1 -Test
    .\vm\stop-vm.ps1

| Tests | Cover |
|---|---|
| `tests/Unit` | links, paths, rules, ssh config, known hosts, vault, backup, library, lifetimes |
| `tests/Integration` | key formats, passwords, 2FA prompts, host key rules, agent; a mounted share including links, permissions and reconnect |
| `tests/Setup` | installer, Windows registration and the command line, redirected to temporary folders |
| `tests/Ui` | renders every screen off-screen and checks what the screens do |
| `tests/ShellHost/test-page.ps1` | the permissions tab, hosted outside Explorer |
| `tests/Scenarios` | timed and permanent shares, random file operations with the connection cut |

`SSHE_DATA_DIR` runs the program on a separate data folder without touching the registry. The pictures
above come from `tests\Ui\bin\Release\net48\Ui.exe <scratch folder>` run with `SSHE_SHOTS=docs\images`.

## Layout

- `src/Core` addresses, rules, connections, storage (no UI)
- `src/FileSystem` SFTP presented through WinFsp
- `src/App` the exe: tray agent, Settings, installer
- `src/Shell` the Explorer permissions tab (C++)
- `vm` the test server
- [`SPEC.md`](SPEC.md) what it is meant to do

## Known limits

- Untested on a real install: uninstall, `ssh://` links, "Always" shares across a sign-in. Also untested on ARM64.
- Windows servers were tested with OpenSSH 10.4 on Windows 11. Junctions are found by asking the server
  (`dir /AL`); if it will not answer (SFTP-only accounts), deleting there is refused.
- A delete the server refuses is reported in a tray notice, because Windows cannot report it any other way.
- Links are followed and shown as links; new symlinks cannot be created from Windows.
- **Copy SSH link**, **Open terminal here** and the permissions tab work under `\\sshe`, not on a rule's
  drive letter. Read-only covers the share, not a terminal opened from it.
- The Server tab's install, firewall, guard and key files are only tested against temporary folders. The guard logs any failure line it does not understand to
  `C:\ProgramData\SSHExplorer\server.log`.
- No jump hosts yet.

## License

Copyright (C) 2026 Daniel Retta. Apache License 2.0, see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) lists the software SSHExplorer uses.
