#!/usr/bin/env bash
# Apache-2.0 Licensed — Velpane Claude Code Local IPC & OSC 7501 Bridge Hook
#
# Bridges Claude Code `PreToolUse`, `PostToolUse`, `Notification`, and `Stop` hook events
# to local `velpane-hostd` (`~/.velpane/agent.sock`, strict `0600` owner/mode check) for
# transparent external terminal takeover (`Attached · Ghostty`) and remote mobile lock-screen
# approval without ever placing the 256-bit bearer token or tool arguments on CLI argv.

set -euo pipefail
umask 077

HOOK_EVENT="${1:-PreToolUse}"
SOCK_PATH="${VELPANE_AGENT_SOCK:-${HOME}/.velpane/agent.sock}"
TOKEN_PATH="${VELPANE_AGENT_TOKEN_FILE:-${HOME}/.velpane/agent.token}"

exec python3 - "${HOOK_EVENT}" "${SOCK_PATH}" "${TOKEN_PATH}" <<'PY'
import json, os, re, socket, stat, sys

MAX_STDIN_BYTES = 262_144
MAX_OSC_PAYLOAD = 4096
BIDI_AND_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]"
)

hook_event, sock_path, token_path = sys.argv[1:4]
if hook_event not in {"PreToolUse", "PostToolUse", "Notification", "Stop"}:
    sys.stderr.write("velpane-claude-hook: unsupported hook event\n")
    sys.exit(64)

def detect_terminal() -> str:
    tp = os.environ.get("TERM_PROGRAM", "")
    if os.environ.get("GHOSTTY_RESOURCES_DIR") or tp == "ghostty":
        return "Ghostty"
    if tp == "iTerm.app" or os.environ.get("ITERM_SESSION_ID"):
        return "iTerm2"
    if tp == "Apple_Terminal":
        return "Apple Terminal"
    if tp == "vscode" or os.environ.get("VSCODE_PID"):
        return "VS Code"
    if os.environ.get("WT_SESSION"):
        return "Windows Terminal"
    return "Terminal"

def sanitize_text(s: str, max_bytes: int) -> str:
    s = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", s)
    s = re.sub(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?", "", s)
    s = BIDI_AND_CTRL_RE.sub("", s)
    return s.encode("utf-8", errors="ignore")[:max_bytes].decode("utf-8", errors="ignore")

raw_in = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
if len(raw_in) > MAX_STDIN_BYTES:
    sys.stderr.write("velpane-claude-hook: hook stdin payload exceeds 256 KiB cap\n")
    sys.exit(65)

try:
    event_data = json.loads(raw_in.decode("utf-8")) if raw_in.strip() else {}
    if not isinstance(event_data, dict):
        event_data = {}
except ValueError:
    sys.stderr.write("velpane-claude-hook: invalid JSON on stdin\n")
    sys.exit(65)

raw_sid = str(event_data.get("session_id") or os.environ.get("VELPANE_SESSION_ID") or f"vp-claude-{os.getppid()}")
sid = re.sub(r"[^A-Za-z0-9._:-]", "", raw_sid)[:64] or "vp-claude"
raw_tool = str(event_data.get("tool_name") or "")
tool_clean = re.sub(r"[^A-Za-z0-9._:/-]", "", sanitize_text(raw_tool, 64))
cwd_clean = sanitize_text(str(event_data.get("cwd") or os.getcwd()), 512)
term_name = detect_terminal()

state_map = {
    "PreToolUse": "working",
    "PostToolUse": "working",
    "Notification": "needs_input",
    "Stop": "ready_for_review",
}
osc_state = state_map[hook_event]
summary_map = {
    "PreToolUse": f"Tool {tool_clean}" if tool_clean else "Executing tool",
    "PostToolUse": f"Completed {tool_clean}" if tool_clean else "Tool completed",
    "Notification": "Awaiting user input",
    "Stop": "Ready for review",
}

# Emit strictly <= 4096B JSON-mode OSC 7501 beacon to VELPANE_OSC_OUT or /dev/tty
# so stdout remains reserved exclusively for Claude Code's structured JSON hook decision.
osc_obj = {
    "v": 1,
    "state": osc_state,
    "agent": "claude-code",
    "sid": sid,
    "summary": summary_map[hook_event],
}
if tool_clean:
    osc_obj["tool"] = tool_clean
if cwd_clean:
    osc_obj["cwd"] = cwd_clean

preview_env = os.environ.get("VELPANE_PREVIEW_URL", "")
if preview_env and re.fullmatch(r"http://(?:localhost|127\.0\.0\.1):[0-9]{1,5}(?:/[^\s]*)?", preview_env):
    pnum = int(preview_env.split("://", 1)[1].split("/", 1)[0].rsplit(":", 1)[1])
    if 1 <= pnum <= 65535:
        osc_obj["preview"] = sanitize_text(preview_env, 256)

osc_json = json.dumps(osc_obj, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
if len(osc_json) > MAX_OSC_PAYLOAD:
    osc_obj.pop("cwd", None)
    osc_json = json.dumps(osc_obj, ensure_ascii=True, separators=(",", ":")).encode("utf-8")

if len(osc_json) <= MAX_OSC_PAYLOAD:
    beacon = b"\x1b]7501;" + osc_json + b"\x07"
    osc_out = os.environ.get("VELPANE_OSC_OUT", "")
    if osc_out:
        with open(osc_out, "ab") as f:
            f.write(beacon)
    else:
        try:
            tty_fd = os.open("/dev/tty", os.O_WRONLY | os.O_NOCTTY)
            try:
                os.write(tty_fd, beacon)
            finally:
                os.close(tty_fd)
        except OSError:
            pass

# Enforce strict 0600 + owner UID check on local IPC socket and 256-bit token file
uid = os.getuid()

def verify_parent(path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    pst = os.lstat(parent)
    if stat.S_ISLNK(pst.st_mode) or pst.st_uid != uid or (pst.st_mode & 0o022) != 0:
        sys.stderr.write("velpane-claude-hook: insecure parent directory permissions\n")
        sys.exit(77)

if not os.path.lexists(sock_path) or not os.path.lexists(token_path):
    sys.stderr.write("velpane-claude-hook: local agent.sock or agent.token missing\n")
    sys.exit(77)

verify_parent(sock_path)
verify_parent(token_path)

sst = os.lstat(sock_path)
if stat.S_ISLNK(sst.st_mode) or sst.st_uid != uid or (sst.st_mode & 0o077) != 0:
    sys.stderr.write("velpane-claude-hook: refusing non-0600 or symlink agent.sock\n")
    sys.exit(77)

if not (stat.S_ISSOCK(sst.st_mode) or stat.S_ISFIFO(sst.st_mode)):
    sys.stderr.write("velpane-claude-hook: invalid agent.sock file type\n")
    sys.exit(77)

open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
try:
    tfd = os.open(token_path, open_flags)
except OSError:
    sys.stderr.write("velpane-claude-hook: failed to open agent.token with O_NOFOLLOW\n")
    sys.exit(77)

try:
    tst = os.fstat(tfd)
    if not stat.S_ISREG(tst.st_mode) or tst.st_uid != uid or (tst.st_mode & 0o077) != 0:
        sys.stderr.write("velpane-claude-hook: refusing non-0600 agent.token\n")
        sys.exit(77)
    bearer_token = os.read(tfd, 512).decode("utf-8", errors="strict").strip()
finally:
    os.close(tfd)

if len(bearer_token) < 32 or any(ord(c) <= 0x20 or ord(c) >= 0x7f for c in bearer_token):
    sys.stderr.write("velpane-claude-hook: malformed 256-bit bearer token\n")
    sys.exit(77)

ipc_msg = (
    json.dumps(
        {
            "jsonrpc": "2.0",
            "id": sid,
            "method": f"claude.{hook_event}",
            "params": {
                "session_id": sid,
                "adapter": "claude-code",
                "terminal": term_name,
                "label": f"Attached · {term_name}",
                "hook_event": hook_event,
                "tool_name": tool_clean,
                "cwd": cwd_clean,
                "bearer_token": bearer_token,
            },
        },
        separators=(",", ":"),
    ).encode("utf-8")
    + b"\n"
)

decision_out = {"continue": True}
if stat.S_ISSOCK(sst.st_mode):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(30.0 if hook_event == "PreToolUse" else 1.0)
    try:
        sock.connect(sock_path)
        sock.sendall(ipc_msg)
        if hook_event == "PreToolUse":
            sock.shutdown(socket.SHUT_WR)
            resp_bytes = sock.recv(16_384)
            if resp_bytes.strip():
                parsed = json.loads(resp_bytes.decode("utf-8"))
                if isinstance(parsed, dict) and isinstance(parsed.get("result"), dict):
                    decision_out = parsed["result"]
    finally:
        sock.close()
else:
    wfd = os.open(sock_path, os.O_WRONLY | os.O_NONBLOCK)
    try:
        os.write(wfd, ipc_msg)
    finally:
        os.close(wfd)

sys.stdout.write(json.dumps(decision_out, separators=(",", ":")) + "\n")
PY
