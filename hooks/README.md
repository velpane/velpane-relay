# Velpane Terminal & Agent Integration Hooks (`OSC 7501` & Local IPC)

All shell and agent integration scripts installed by `velpane hooks install` are published in this open-source Apache-2.0 directory so users and security teams can audit every byte executed inside their local terminal sessions.

---

## Directory Layout

- `hooks/shell/` — Interactive shell hooks for transparent external terminal session attach (`Attached · Ghostty`, `iTerm2`, `Apple Terminal`, `Windows Terminal`, `VS Code`) and `OSC 7501` status beacons:
  - `velpane-hook.zsh` — Zsh (`preexec` / `precmd`)
  - `velpane-hook.bash` — GNU Bash 3.2+ (`PROMPT_COMMAND` / `_velpane_bash_preexec_cmd`)
  - `velpane-hook.fish` — Fish (`fish_preexec` / `fish_postexec`)
  - `velpane-hook.ps1` — PowerShell 7+ (`prompt` wrapper & Windows Named Pipe registration)
- `hooks/agents/` — Coding Agent lifecycle and remote-approval bridges:
  - `claude-code-hooks.json` — Claude Code hook manifest (`PreToolUse`, `PostToolUse`, `Notification`, `Stop`)
  - `velpane-claude-hook.sh` — Claude Code hook handler reading structured JSON from `stdin` (capped at `256 KiB`), forwarding approval/status events to local `velpane-hostd`, and emitting `OSC 7501` status transitions to `/dev/tty` while preserving pure JSON decision output on `stdout`
  - `velpane-acp-attach.sh` — Generic external terminal takeover wrapper for ACP-native and CLI agents (`agy`, `codex`, `kimi`, `zcode`, `pi`, `deepseek`, `acp`)

---

## Security Invariants

1. **Strict `<= 4096`-Byte `OSC 7501` Wire Framing (`\x1b]7501;<payload>\x07`)**:
   - Uses 7-bit `BEL` (`0x07`) termination exclusively—never 8-bit `C1 ST` (`0x9C`), preventing UTF-8 multi-byte continuation collisions.
   - Enforces `MAX_OSC_7501_PAYLOAD_BYTES = 4096` before emitting any beacon.
   - Strips all C0 (`0x00..=0x1F`), `DEL` (`0x7F`), C1 (`0x80..=0x9F`), embedded ANSI CSI/OSC sequences, and Unicode Bidirectional spoofing codepoints (`U+202A..U+202E`, `U+2066..U+2069`, `U+200E`, `U+200F`, `U+061C`), while percent-encoding KV delimiters (`%`, `;`, `=`, quotes, backslashes, spaces).
2. **Zero Command-Argument or Secret Leakage**:
   - Shell hooks skip leading `VAR=VALUE` inline environment assignments and wrapper commands (`env`, `sudo`, `command`, `nohup`, `time`) and report **only the sanitized base executable name** (`tool=cargo`, `tool=vite`). Command arguments (such as `--token` or `--api-key`) are never included in `OSC 7501` beacons.
   - `preview` URLs are restricted strictly to `http://localhost:<1..65535>[/...]` or `http://127.0.0.1:<1..65535>[/...]`; non-loopback hosts and `javascript:`, `file:`, or `data:` URIs are unconditionally discarded.
3. **Zero-Trust Local IPC (`0600` `~/.velpane/agent.sock` + `256-bit` Token File)**:
   - Before reading the token or connecting to `~/.velpane/agent.sock`, every hook verifies via `lstat` and `O_NOFOLLOW` + `fstat` that:
     - Neither the parent directory, socket, nor token file is a symbolic link;
     - All three are owned by the current effective UID (`os.getuid()`);
     - The parent directory is not group- or world-writable (`(mode & 0o022) == 0`);
     - Both `agent.sock` and `agent.token` carry zero group/world permission bits (`(mode & 0o077) == 0`, i.e., `0600` or `0400`).
   - The `256-bit` bearer token is read directly into process memory from the verified file descriptor and written over the local socket—**never passed on CLI `argv` (invisible to `ps aux`) and never exported into child environment variables**.
4. **No Shell Injection**:
   - Zero `eval` or unquoted shell expansions; `velpane-acp-attach.sh` invokes target binaries directly via `"$@"`.
