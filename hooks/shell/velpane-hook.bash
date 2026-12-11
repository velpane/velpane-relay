# Apache-2.0 Licensed — Velpane Bash Shell Integration Hook (`velpane hooks install`)
# Compatible with GNU Bash 3.2+ (macOS default `/bin/bash`) and Bash 4/5 (Linux).
#
# Responsibilities:
# 1. Emits hardened `OSC 7501` terminal status beacons (`\x1b]7501;...\x07`, <= 4096 bytes,
#    C0/C1/0x9C/Bidi/delimiter-sanitized) without ever leaking command arguments or secrets.
# 2. Registers external terminal sessions (Ghostty, iTerm2, Apple Terminal, Windows Terminal,
#    VS Code) with local `0600` `~/.velpane/agent.sock` using a `0600` 256-bit token file
#    read directly via `O_NOFOLLOW` (zero CLI argv leakage).

if [ -n "${__VELPANE_HOOK_BASH_LOADED:-}" ]; then
    # `return` succeeds when the file is sourced; `exit` only runs when it is executed directly.
    # shellcheck disable=SC2317
    return 0 2>/dev/null || exit 0
fi
__VELPANE_HOOK_BASH_LOADED=1

: "${VELPANE_SESSION_ID:=vp-bash-$$-${RANDOM:-0}}"
export VELPANE_SESSION_ID

_velpane_detect_terminal() {
    if [ -n "${GHOSTTY_RESOURCES_DIR:-}" ] || [ "${TERM_PROGRAM:-}" = "ghostty" ]; then
        printf '%s' "Ghostty"
    elif [ "${TERM_PROGRAM:-}" = "iTerm.app" ] || [ -n "${ITERM_SESSION_ID:-}" ]; then
        printf '%s' "iTerm2"
    elif [ "${TERM_PROGRAM:-}" = "Apple_Terminal" ]; then
        printf '%s' "Apple Terminal"
    elif [ "${TERM_PROGRAM:-}" = "vscode" ] || [ -n "${VSCODE_PID:-}" ]; then
        printf '%s' "VS Code"
    elif [ -n "${WT_SESSION:-}" ]; then
        printf '%s' "Windows Terminal"
    else
        printf '%s' "Terminal"
    fi
}

# Extracts ONLY the base executable name, skipping leading `KEY=VALUE` assignments and wrappers.
_velpane_extract_safe_tool() {
    local cmdline="${1:-}"
    local old_ifs="${IFS}"
    IFS=' 	'
    set -f
    # shellcheck disable=SC2086
    set -- ${cmdline}
    set +f
    IFS="${old_ifs}"

    local w prefix base clean
    for w in "$@"; do
        case "${w}" in
            *=*)
                prefix="${w%%=*}"
                case "${prefix}" in
                    ""|[0-9]*|*[!A-Za-z0-9_]*)
                        ;;
                    *)
                        continue
                        ;;
                esac
                ;;
            sudo|env|command|builtin|nohup|time|nice|exec)
                continue
                ;;
            -*)
                continue
                ;;
        esac
        base="${w##*/}"
        clean="$(printf '%s' "${base}" | tr -cd 'A-Za-z0-9._+-' | cut -c1-64)"
        if [ -n "${clean}" ]; then
            printf '%s' "${clean}"
            return 0
        fi
    done
    printf '%s' "shell"
}

velpane_osc7501_emit() {
    local state="${1:-idle}"
    local summary="${2:-}"
    local code="${3:-}"
    local tool="${4:-}"
    local preview_raw="${5:-${VELPANE_PREVIEW_URL:-}}"
    local port_hint="${VELPANE_PREVIEW_PORT:-}"

    case "${state}" in
        idle|working|needs_input|ready_for_review|error) ;;
        *) return 1 ;;
    esac

    if [ -z "${preview_raw}" ] && [ -n "${port_hint}" ]; then
        case "${port_hint}" in
            *[!0-9]*|"") ;;
            *)
                if [ "${port_hint}" -ge 1 ] && [ "${port_hint}" -le 65535 ]; then
                    preview_raw="http://localhost:${port_hint}"
                fi
                ;;
        esac
    fi

    python3 - "${state}" "${VELPANE_AGENT_NAME:-shell}" "${VELPANE_SESSION_ID}" "${tool}" "${code}" "${preview_raw}" "${summary}" "${PWD}" <<'PY'
import re, sys

MAX_PAYLOAD = 4096
BIDI_AND_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]"
)

def strip_ansi_and_ctrl(s: str) -> str:
    s = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", s)
    s = re.sub(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?", "", s)
    return BIDI_AND_CTRL_RE.sub("", s)

def truncate_utf8(s: str, limit: int) -> str:
    raw = s.encode("utf-8", errors="ignore")[:limit]
    return raw.decode("utf-8", errors="ignore")

def pct_encode_kv(s: str) -> str:
    out = []
    for b in s.encode("utf-8"):
        ch = chr(b)
        if b < 0x80 and (ch.isalnum() or ch in "._:/-"):
            out.append(ch)
        else:
            out.append(f"%{b:02X}")
    return "".join(out)

state, agent, sid, tool, code, preview, summary, cwd = sys.argv[1:9]
if state not in {"idle", "working", "needs_input", "ready_for_review", "error"}:
    sys.exit(1)

agent_clean = re.sub(r"[^a-z0-9._-]", "", agent.lower())[:32] or "shell"
sid_clean = re.sub(r"[^A-Za-z0-9._:-]", "", sid)[:64] or "vp-shell"

parts = ["v=1", f"state={state}", f"agent={agent_clean}", f"sid={sid_clean}"]

if tool:
    t = truncate_utf8(strip_ansi_and_ctrl(tool), 64)
    if t:
        parts.append(f"tool={pct_encode_kv(t)}")

if code and re.fullmatch(r"-?[0-9]{1,5}", code):
    ival = int(code)
    if -32768 <= ival <= 32767:
        parts.append(f"code={ival}")

if preview and re.fullmatch(r"http://(?:localhost|127\.0\.0\.1):[0-9]{1,5}(?:/[^\s]*)?", preview):
    host_port = preview.split("://", 1)[1].split("/", 1)[0]
    port_num = int(host_port.rsplit(":", 1)[1])
    if 1 <= port_num <= 65535:
        p_clean = truncate_utf8(strip_ansi_and_ctrl(preview), 256)
        parts.append(f"preview={pct_encode_kv(p_clean)}")

if summary:
    s_clean = truncate_utf8(strip_ansi_and_ctrl(summary), 256)
    if s_clean:
        parts.append(f"summary={pct_encode_kv(s_clean)}")

if cwd:
    c_clean = truncate_utf8(strip_ansi_and_ctrl(cwd), 512)
    if c_clean:
        parts.append(f"cwd={pct_encode_kv(c_clean)}")

payload = ";".join(parts)
while len(payload.encode("utf-8")) > MAX_PAYLOAD and len(parts) > 4:
    parts.pop()
    payload = ";".join(parts)

payload_bytes = payload.encode("utf-8")[:MAX_PAYLOAD]
sys.stdout.buffer.write(b"\x1b]7501;" + payload_bytes + b"\x07")
sys.stdout.buffer.flush()
PY
}

velpane_register_external_session() {
    local event_kind="${1:-session.attach}"
    local sock_path="${VELPANE_AGENT_SOCK:-${HOME}/.velpane/agent.sock}"
    local token_path="${VELPANE_AGENT_TOKEN_FILE:-${HOME}/.velpane/agent.token}"
    local term_name
    term_name="$(_velpane_detect_terminal)"

    python3 - "${sock_path}" "${token_path}" "${event_kind}" "${VELPANE_SESSION_ID}" "${term_name}" "${PWD}" "$$" <<'PY'
import json, os, socket, stat, sys

sock_path, token_path, event_kind, sid, term_name, cwd, pid_str = sys.argv[1:8]
uid = os.getuid()

def check_parent_dir(p: str) -> None:
    parent = os.path.dirname(os.path.abspath(p))
    st = os.lstat(parent)
    if stat.S_ISLNK(st.st_mode) or st.st_uid != uid or (st.st_mode & 0o022) != 0:
        sys.stderr.write("velpane-hook: refusing insecure parent directory permissions\n")
        sys.exit(77)

if not os.path.lexists(sock_path) or not os.path.lexists(token_path):
    sys.exit(77)

check_parent_dir(sock_path)
check_parent_dir(token_path)

sock_st = os.lstat(sock_path)
if stat.S_ISLNK(sock_st.st_mode) or sock_st.st_uid != uid or (sock_st.st_mode & 0o077) != 0:
    sys.stderr.write("velpane-hook: refusing non-0600 or foreign agent.sock\n")
    sys.exit(77)

if not (stat.S_ISSOCK(sock_st.st_mode) or stat.S_ISFIFO(sock_st.st_mode)):
    sys.stderr.write("velpane-hook: agent.sock is neither a Unix socket nor FIFO\n")
    sys.exit(77)

flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
try:
    fd = os.open(token_path, flags)
except OSError:
    sys.stderr.write("velpane-hook: failed to open agent.token safely\n")
    sys.exit(77)

try:
    tok_st = os.fstat(fd)
    if not stat.S_ISREG(tok_st.st_mode) or tok_st.st_uid != uid or (tok_st.st_mode & 0o077) != 0:
        sys.stderr.write("velpane-hook: refusing non-0600 or foreign agent.token\n")
        sys.exit(77)
    token_raw = os.read(fd, 512).decode("utf-8", errors="strict").strip()
finally:
    os.close(fd)

if len(token_raw) < 32 or any(ord(c) <= 0x20 or ord(c) >= 0x7f for c in token_raw):
    sys.stderr.write("velpane-hook: invalid 256-bit bearer token format\n")
    sys.exit(77)

frame = json.dumps(
    {
        "jsonrpc": "2.0",
        "method": event_kind,
        "params": {
            "session_id": sid,
            "terminal": term_name,
            "label": f"Attached · {term_name}",
            "pid": int(pid_str) if pid_str.isdigit() else 0,
            "cwd": cwd,
            "bearer_token": token_raw,
        },
    },
    separators=(",", ":"),
).encode("utf-8") + b"\n"

if stat.S_ISSOCK(sock_st.st_mode):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(0.5)
    try:
        client.connect(sock_path)
        client.sendall(frame)
    finally:
        client.close()
else:
    wfd = os.open(sock_path, os.O_WRONLY | os.O_NONBLOCK)
    try:
        os.write(wfd, frame)
    finally:
        os.close(wfd)
PY
}

_velpane_bash_preexec_cmd() {
    local cmd="${1:-${BASH_COMMAND:-}}"
    case "${cmd}" in
        _velpane_bash_prompt_cmd*|velpane_osc7501_emit*) return 0 ;;
    esac
    local safe_tool
    safe_tool="$(_velpane_extract_safe_tool "${cmd}")"
    __VELPANE_IN_CMD=1
    __VELPANE_LAST_TOOL="${safe_tool}"
    velpane_osc7501_emit "working" "Running ${safe_tool}" "" "${safe_tool}" ""
}

_velpane_bash_prompt_cmd() {
    local last_exit=$?
    local tool="${__VELPANE_LAST_TOOL:-}"
    if [ -n "${__VELPANE_IN_CMD:-}" ]; then
        unset __VELPANE_IN_CMD
        if [ "${last_exit}" -eq 0 ]; then
            velpane_osc7501_emit "idle" "" "${last_exit}" "${tool}" ""
        else
            velpane_osc7501_emit "error" "Command exited with ${last_exit}" "${last_exit}" "${tool}" ""
        fi
    else
        velpane_osc7501_emit "idle" "" "0" "" ""
    fi
}

case "${PROMPT_COMMAND:-}" in
    *_velpane_bash_prompt_cmd*) ;;
    "") PROMPT_COMMAND="_velpane_bash_prompt_cmd" ;;
    *) PROMPT_COMMAND="_velpane_bash_prompt_cmd; ${PROMPT_COMMAND}" ;;
esac

if [ -S "${VELPANE_AGENT_SOCK:-${HOME}/.velpane/agent.sock}" ] || [ -p "${VELPANE_AGENT_SOCK:-${HOME}/.velpane/agent.sock}" ]; then
    velpane_register_external_session "session.attach" >/dev/null 2>&1 || true
fi
