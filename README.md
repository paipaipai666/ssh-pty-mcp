# ssh-pty-mcp

[![CI](https://github.com/paipaipai666/ssh-pty-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/paipaipai666/ssh-pty-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

MCP server that gives AI agents **fluent SSH**: persistent PTY shell sessions
(`cd` / `export` / aliases survive across calls), a virtual keyboard for TUI
programs (top/htop/less/menus), a server-side rendered terminal screen model
with change/quiet wait semantics, expect-style pattern waits, and SFTP file
operations guarded by a read-before-write rule.

Written in Go on `golang.org/x/crypto/ssh` + `pkg/sftp` +
`charmbracelet/x/vt` + the official MCP Go SDK. (Earlier versions were
Rust; the full history, including the original implementation, is in git.)

## Install

Prebuilt binaries (linux/windows/darwin, amd64+arm64) are attached to each
[GitHub release](https://github.com/paipaipai666/ssh-pty-mcp/releases);
`ssh-pty-mcp -version` prints the build version. Or build from source:

```sh
cd go
go build -o ssh-pty-mcp .
```

## MCP client config

```json
{
  "mcpServers": {
    "ssh-pty-mcp": {
      "command": "ssh-pty-mcp"
    }
  }
}
```

## Tools

| Tool | Purpose |
|---|---|
| `ssh_open` / `ssh_close` / `ssh_list` | Session lifecycle (key / SSH-agent / password / interactive MFA auth, `~/.ssh/config` resolution, known_hosts accept-new, optional session alias) |
| `ssh_auth_answer` | Complete a pending `ssh_open` that surfaced MFA/keyboard-interactive prompts (`interactive_auth=true`) |
| `ssh_add_server` / `ssh_list_servers` | Add/replace entries in `servers.toml` (validated, preserves other content) and list the registry |
| `ssh_shell` | Run a command in the persistent shell; returns clean output + exit code |
| `ssh_shell_async` / `ssh_task_status` / `ssh_task_cancel` | Background a persistent-shell command; poll or cancel it |
| `ssh_exec` | One-shot stateless exec channel (protocol exit status, split stdout/stderr, isolated from the shell; safest path for multi-line/heredoc) |
| `ssh_ready` | Probe whether the shell is at a prompt |
| `ssh_type` / `ssh_press` / `ssh_signal` | Type text, press named keys (`ctrl+c`, `f5`, `up`...), send signals |
| `ssh_expect` / `ssh_screen` | Wait for a regex on stream/screen; read the rendered screen (full or `tail_lines`) |
| `ssh_read_stream` | Page through raw output by absolute offsets — `ssh_shell` returns only the output tail plus `output_start_offset`; walk forward with `next_offset` to read it all |
| `ssh_resize` | Resize the PTY (cols x rows) so wide TUI programs render fully |
| `ssh_forward_open` / `ssh_forward_close` / `ssh_forward_list` | Port forwards: `local` (-L), `remote` (-R), `dynamic` (SOCKS5 -D) |
| `ssh_known_hosts` | List or remove entries in the local `~/.ssh/known_hosts` (recovery when a host key changes) |
| `file_read` / `file_write` / `file_edit` / `file_mkdir` / `file_list` / `file_stat` | SFTP file ops. `file_write(overwrite)`, overwrites via `ssh_upload`/`ssh_copy`, and `file_edit` require prior read coverage — enforced. All SFTP calls are watchdog-bounded |
| `ssh_upload` / `ssh_download` / `ssh_copy` | SFTP transfers. Overwriting an existing remote file requires a prior full `file_read` (read-before-write guard) |

MFA: pass `interactive_auth=true` to `ssh_open` (with optional preloaded
`mfa_answers`). When the server prompts, `ssh_open` returns `auth_id` +
`prompts` instead of a session; feed the answers to `ssh_auth_answer` to
finish opening. Without the flag, keyboard-interactive prompts are answered
with the password as before.

## Behavior notes

- `ssh_open` reports `auth_method` for direct connections (one handshake
  per candidate method, so the winner is known). Over tunneled ProxyJump
  hops a single SSH handshake must carry the whole credential chain —
  x/crypto/ssh does not say which method won — so `auth_method` reports
  `unknown` whenever `proxy_jump` is used.
- A timed-out `ssh_exec` closes its channel, which makes OpenSSH reap the
  remote child — no leaked processes (the docker e2e asserts this).
- Unknown tool arguments are ignored rather than rejected.

## Audit log

Every command the agent runs is appended to `~/.ssh-pty-mcp/audit.jsonl`
(override with `--audit-log <path>`). Typed text is redacted; passwords are
never logged.

## Named servers & ProxyJump

`~/.ssh-pty-mcp/servers.toml` (override with `SSH_PTY_MCP_SERVERS`):

```toml
[servers.prod]
host = "203.0.113.10"
port = 22
user = "deploy"
private_key = "~/.ssh/id_ed25519"   # or password = "..." (chmod 600!)
proxy_jump = "bastion"               # alias, or user@host[:port]
mode = "readonly"                    # unrestricted|readonly|restricted
allow = ["^df", "^ps"]               # allowlist regexes for restricted

[servers.bastion]
host = "198.51.100.5"
user = "jump"
```

Then: `ssh_open(server="prod")`. Merge order: explicit params > servers.toml >
~/.ssh/config (including its `ProxyJump`). `ssh_list_servers` shows all
configured servers (no secrets) plus `load_error` when the file exists but
is unreadable/unparseable (UTF-8 BOM and UTF-16 files are accepted).

`proxy_jump` resolves in order: (1) name/id of an **existing open session**
(reused as the jump host — no second connection, no extra auth), (2) a
servers.toml / ~/.ssh/config alias, (3) `user@host[:port]`. Comma-separated
chains (`"bastion,jump2"`) tunnel through multiple hops; every hop may be a
session alias. So `ssh_open(name="bastion", ...)` then
`ssh_open(proxy_jump="bastion", ...)` chains through the live bastion session.

## Security modes

Per session, at `ssh_open`:

- `unrestricted` (default): everything allowed.
- `readonly`: mutating tools (`file_write`/`file_edit`/`file_mkdir`/`ssh_upload`/`ssh_copy`)
  blocked; commands matching the built-in dangerous list (`rm`, `dd`, `mkfs`,
  `shutdown`, `systemctl`, `kill`, `chmod`...) refused in `ssh_shell`/`ssh_exec`.
- `restricted`: every command **segment** — the command line split at `;`,
  `&&`, `||` and newlines — must match at least one `allow` regex, and command
  substitution (`` `...` `` / `$(...)` ) is refused outright. The segment rule
  closes the classic prefix bypass (allowlist `^df` must not admit
  `df; reboot`). Pipelines stay a single segment (`top -b | head` matches
  `^top`). Restricted mode is a guard, not a sandbox: write patterns with
  anchors, and assume a determined agent could find regex gaps — the real fix
  for high-assurance scenarios is AST-level policy (see
  `research/ssh-mcp-research.md` §4.7).

`ssh_exec` is the recommended entry for multi-line scripts (heredocs) and
non-UTF-8 targets: it runs on a dedicated channel without readline or shell
state, so nothing is flattened or re-escaped.

## Windows targets

`ssh_shell` is POSIX-only (its sentinel pipeline depends on sh semantics).
Sessions probing as `cmd`/`powershell` get a precise error pointing to
`ssh_exec` — which works on Windows targets today (runs via `cmd /c`,
no readline involved): multi-line commands, clean output, protocol exit code.
For Chinese Windows targets (cmd.exe code page 936), pass `encoding="gbk"`
to `ssh_exec` and the GBK output is decoded to UTF-8.
`ssh_ready` is shell-aware (printf probe on POSIX, PSReadLine CR probe on
PowerShell, `ver` on cmd), so readiness checks work on Windows too.

## Known limitations

- **No relay mode.** The target must be reachable from this machine
  (direct or via `proxy_jump` chains — multi-hop `"a,b,c"` is supported;
  each hop may be a session alias). Targets behind strict egress firewalls
  with no inbound path cannot be reached; a WebSocket relay is not implemented.
- **ssh_type has no exit code.** Interactive keystrokes don't map to a
  process exit status; judge success by the output via `ssh_expect`.
- **ssh_shell_async has no push notification.** MCP has no server-initiated
  events; poll `ssh_task_status`. The task holds the shell — don't issue
  other `ssh_shell` calls until it completes.
- **servers.toml stores passwords in plaintext** (`chmod 600` is applied
  automatically on Unix; keep the file out of git). Prefer `private_key`.
- **Scaffolding lines stay in the raw stream.** `ssh_shell`'s internal
  markers are filtered from `ssh_screen`/`ssh_expect` screen views but
  remain in the raw byte stream.
- **True Windows CRLF + cmd only tested logically.** The PowerShell sandbox
  (alpine + pwsh, `tests/docker/Dockerfile.win`) validates the non-POSIX
  path on LF line endings; real Windows Server hosts are not CI-covered.

## Development

```sh
cd go
go test ./...                                 # unit tests + in-process SSH e2e
SPM_E2E=1 go test -run TestE2EDocker -v .     # full docker e2e (real sshd)
```

The docker e2e drives a real sshd (and a PowerShell container) through 39
scenarios: shell persistence, TUI screen/press, the read-before-write guard,
ProxyJump chains (bastion alias and open-session alias), accept-new host-key
refusal, security modes, session limits, and the audit trail.

## Local sandbox + WAN simulation

A disposable SSH target for agent testing (no real VPS needed):

```sh
docker build -t spm-e2e tests/docker
printf 'FROM spm-e2e\nRUN apk add --no-cache iproute2\n' | docker build -t spm-sandbox -f - .
docker run -d --name ssh-sandbox --cap-add NET_ADMIN -p 2222:22 spm-sandbox
# connect: 127.0.0.1:2222, user test, password testpass
```

Simulate real-world network conditions with `tc netem` (kernel-level,
transparent to SSH):

```sh
# 150ms base ± 40ms jitter (normal distribution)
docker exec ssh-sandbox tc qdisc add dev eth0 root netem delay 150ms 40ms distribution normal
# add 2% packet loss
docker exec ssh-sandbox tc qdisc change dev eth0 root netem delay 150ms 40ms loss 2%
# back to LAN
docker exec ssh-sandbox tc qdisc del dev eth0 root
```
