#!/usr/bin/env bash
# Apache-2.0 Licensed — Generic ACP / Codex / agy / Kimi / ZCode / Pi External Session Attach Wrapper
#
# Usage:
#   velpane-acp-attach.sh [--agent <agy|codex|kimi|zcode|pi|deepseek|acp>] [--preview-port <port>] -- <command> [args...]
#
# Security guarantees:
# - Never uses `eval` or shell string concatenation; executes target binary directly via `"$@"`.
# - Verifies `0600` owner/mode on `~/.velpane/agent.sock` and `~/.velpane/agent.token` (`O_NOFOLLOW`),
#   never placing the 256-bit bearer token on CLI argv or child environment variables.
# - Emits C0/Bidi-sanitized `<= 4096`-byte `OSC 7501` beacons on start and exit without leaking
#   target command arguments.

set -euo pipefail
umask 077

AGENT_NAME="${VELPANE_AGENT_NAME:-acp}"
PREVIEW_PORT="${VELPANE_PREVIEW_PORT:-}"

while [ "$#" -gt 0 ]; do
    case "${1}" in
        --agent)
            if [ "$#" -lt 2 ]; then
                echo "velpane-acp-attach: --agent requires a value" >&2
                exit 64
            fi
            AGENT_NAME="${2}"
            shift 2
            ;;
        --preview-port)
            if [ "$#" -lt 2 ]; then
                echo "velpane-acp-attach: --preview-port requires a port (1..65535)" >&2
                exit 64
            fi
            PREVIEW_PORT="${2}"
            shift 2
            ;;
        --)
            shift
            break
            ;;
        -*)
            echo "velpane-acp-attach: unknown option '${1}' (use '--' before agent command)" >&2
            exit 64
            ;;
        *)
            break
            ;;
    esac
done

if [ "$#" -eq 0 ]; then
    echo "Usage: velpane-acp-attach.sh [--agent <name>] [--preview-port <1..65535>] -- <cmd> [args...]" >&2
    exit 64
fi

: "${VELPANE_SESSION_ID:=vp-acp-$$-${RANDOM:-0}}"
export VELPANE_SESSION_ID

SOCK_PATH="${VELPANE_AGENT_SOCK:-${HOME}/.velpane/agent.sock}"
TOKEN_PATH="${VELPANE_AGENT_TOKEN_FILE:-${HOME}/.velpane/agent.token}"
TARGET_BASE="${1##*/}"

_velpane_acp_ipc_and_osc() {
    local phase="${1}"
    local exit_code="${2}"
    python3 - "${phase}" "${AGENT_NAME}" "${VELPANE_SESSION_ID}" "${TARGET_BASE}" "${exit_code}" "${PREVIEW_PORT}" "${SOCK_PATH}" "${TOKEN_PATH}" "${PWD}" "$$" <<'PY'
import json, os, re, socket, stat, sys

MAX_OSC_PAYLOAD = 4096
BIDI_AND_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]"
)

(
    phase,
    agent_raw,
    sid_raw,
    target_base,
    exit_code_str,
    preview_port,
    sock_path,
    token_path,
    cwd_raw,
    pid_str,
) = sys.argv[1:11]

def clean(s: str, max_bytes: int) -> str:
    s = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", s)
    s = re.sub(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?", "", s)
    s = BIDI_AND_CTRL_RE.sub("", s)
    return s.encode("utf-8", errors="ignore")[:max_bytes].decode("utf-8", errors="ignore")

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

agent = re.sub(r"[^a-z0-9._-]", "", agent_raw.lower())[:32]
if not agent:
    sys.stderr.write("velpane-acp-attach: invalid --agent identifier\n")
    sys.exit(64)

sid = re.sub(r"[^A-Za-z0-9._:-]", "", sid_raw)[:64] or "vp-acp"
tool = re.sub(r"[^A-Za-z0-9._+-]", "", clean(target_base, 64)) or agent
cwd = clean(cwd_raw, 512)
term_name = detect_terminal()

# 1. Local 0600 IPC registration (fail-closed if socket/token exists with insecure mode or VELPANE_REQUIRE_IPC=1)
require_ipc = os.environ.get("VELPANE_REQUIRE_IPC") == "1"
if require_ipc or os.path.lexists(sock_path) or os.path.lexists(token_path):
    uid = os.getuid()
    if not os.path.lexists(sock_path) or not os.path.lexists(token_path):
        if require_ipc:
            sys.stderr.write("velpane-acp-attach: missing agent.sock or agent.token\n")
            sys.exit(77)
    else:
        for p in (sock_path, token_path):
            pst = os.lstat(os.path.dirname(os.path.abspath(p)))
            if stat.S_ISLNK(pst.st_mode) or pst.st_uid != uid or (pst.st_mode & 0o022) != 0:
                sys.stderr.write("velpane-acp-attach: insecure parent directory\n")
                sys.exit(77)
        sst = os.lstat(sock_path)
        if stat.S_ISLNK(sst.st_mode) or sst.st_uid != uid or (sst.st_mode & 0o077) != 0:
            sys.stderr.write("velpane-acp-attach: refusing non-0600 agent.sock\n")
            sys.exit(77)
        if not (stat.S_ISSOCK(sst.st_mode) or stat.S_ISFIFO(sst.st_mode)):
            sys.stderr.write("velpane-acp-attach: invalid agent.sock type\n")
            sys.exit(77)

        tfd = os.open(token_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            tst = os.fstat(tfd)
            if not stat.S_ISREG(tst.st_mode) or tst.st_uid != uid or (tst.st_mode & 0o077) != 0:
                sys.stderr.write("velpane-acp-attach: refusing non-0600 agent.token\n")
                sys.exit(77)
            tok = os.read(tfd, 512).decode("utf-8", errors="strict").strip()
        finally:
            os.close(tfd)

        if len(tok) < 32 or any(ord(c) <= 0x20 or ord(c) >= 0x7f for c in tok):
            sys.stderr.write("velpane-acp-attach: invalid 256-bit bearer token\n")
            sys.exit(77)

        method = "session.attach" if phase == "start" else "session.complete"
        ipc_frame = (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "method": method,
                    "params": {
                        "session_id": sid,
                        "adapter": agent,
                        "terminal": term_name,
                        "label": f"Attached · {term_name}",
                        "tool": tool,
                        "cwd": cwd,
                        "pid": int(pid_str) if pid_str.isdigit() else 0,
                        "exit_code": int(exit_code_str) if exit_code_str.lstrip("-").isdigit() else 0,
                        "bearer_token": tok,
                    },
                },
                separators=(",", ":"),
            ).encode("utf-8")
            + b"\n"
        )
        if stat.S_ISSOCK(sst.st_mode):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(0.5)
            try:
                s.connect(sock_path)
                s.sendall(ipc_frame)
            finally:
                s.close()
        else:
            wfd = os.open(sock_path, os.O_WRONLY | os.O_NONBLOCK)
            try:
                os.write(wfd, ipc_frame)
            finally:
                os.close(wfd)

# 2. Hardened <= 4096-byte JSON-mode OSC 7501 status beacon
rc = int(exit_code_str) if exit_code_str.lstrip("-").isdigit() else 0
state = "working" if phase == "start" else ("ready_for_review" if rc == 0 else "error")
summary = f"Attached {agent}" if phase == "start" else (f"{agent} ready for review" if rc == 0 else f"{agent} exited with {rc}")

osc_obj = {
    "v": 1,
    "state": state,
    "agent": agent,
    "sid": sid,
    "tool": tool,
    "summary": summary,
    "cwd": cwd,
}
if phase != "start" and -32768 <= rc <= 32767:
    osc_obj["code"] = rc
if preview_port and preview_port.isdigit() and 1 <= int(preview_port) <= 65535:
    osc_obj["preview"] = f"http://localhost:{int(preview_port)}"

osc_bytes = json.dumps(osc_obj, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
if len(osc_bytes) > MAX_OSC_PAYLOAD:
    osc_obj.pop("cwd", None)
    osc_bytes = json.dumps(osc_obj, ensure_ascii=True, separators=(",", ":")).encode("utf-8")

if len(osc_bytes) <= MAX_OSC_PAYLOAD:
    beacon = b"\x1b]7501;" + osc_bytes + b"\x07"
    osc_out = os.environ.get("VELPANE_OSC_OUT", "")
    if osc_out:
        with open(osc_out, "ab") as f:
            f.write(beacon)
    else:
        sys.stdout.buffer.write(beacon)
        sys.stdout.buffer.flush()
PY
}

_velpane_acp_ipc_and_osc "start" "0"

set +e
"$@"
CMD_EXIT=$?
set -e

_velpane_acp_ipc_and_osc "stop" "${CMD_EXIT}"
exit "${CMD_EXIT}"
