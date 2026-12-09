# Apache-2.0 Licensed — Velpane Fish Shell Integration Hook (`velpane hooks install`)
#
# Emits hardened `OSC 7501` status beacons (`<= 4096` bytes, C0/C1/0x9C/Bidi-sanitized,
# base-command-only without leaking secret arguments) and registers external sessions
# (Ghostty, iTerm2, Apple Terminal, Windows Terminal, VS Code) over `0600` `~/.velpane/agent.sock`.

if set -q __VELPANE_HOOK_FISH_LOADED
    exit 0
end
set -g __VELPANE_HOOK_FISH_LOADED 1

if not set -q VELPANE_SESSION_ID
    set -gx VELPANE_SESSION_ID "vp-fish-$fish_pid-"(random)
end

function _velpane_detect_terminal
    if set -q GHOSTTY_RESOURCES_DIR; or test "$TERM_PROGRAM" = "ghostty"
        printf '%s' "Ghostty"
    else if test "$TERM_PROGRAM" = "iTerm.app"; or set -q ITERM_SESSION_ID
        printf '%s' "iTerm2"
    else if test "$TERM_PROGRAM" = "Apple_Terminal"
        printf '%s' "Apple Terminal"
    else if test "$TERM_PROGRAM" = "vscode"; or set -q VSCODE_PID
        printf '%s' "VS Code"
    else if set -q WT_SESSION
        printf '%s' "Windows Terminal"
    else
        printf '%s' "Terminal"
    end
end

function _velpane_extract_safe_tool
    set -l tokens (string split -n ' ' -- $argv[1])
    for tok in $tokens
        if string match -qr '^[A-Za-z_][A-Za-z0-9_]*=' -- $tok
            continue
        end
        if contains -- $tok sudo env command builtin nohup time nice exec
            continue
        end
        if string match -q -- '-*' $tok
            continue
        end
        set -l base (path basename -- $tok)
        set -l clean (string replace -ra '[^A-Za-z0-9._+-]' '' -- $base)
        if test -n "$clean"
            string sub -l 64 -- $clean
            return 0
        end
    end
    printf '%s' "shell"
end

function velpane_osc7501_emit
    set -l state $argv[1]
    set -l summary $argv[2]
    set -l code $argv[3]
    set -l tool $argv[4]
    set -l preview_raw $argv[5]
    if test -z "$preview_raw"; and set -q VELPANE_PREVIEW_URL
        set preview_raw "$VELPANE_PREVIEW_URL"
    end
    if test -z "$preview_raw"; and set -q VELPANE_PREVIEW_PORT
        if string match -qr '^[0-9]+$' -- "$VELPANE_PREVIEW_PORT"
            if test "$VELPANE_PREVIEW_PORT" -ge 1 -a "$VELPANE_PREVIEW_PORT" -le 65535
                set preview_raw "http://localhost:$VELPANE_PREVIEW_PORT"
            end
        end
    end

    set -l agent_name "shell"
    if set -q VELPANE_AGENT_NAME
        set agent_name "$VELPANE_AGENT_NAME"
    end

    python3 -c '
import re, sys
MAX_PAYLOAD = 4096
CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
def clean(s, lim):
    s = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", s)
    s = re.sub(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\\\)?", "", s)
    return CTRL_RE.sub("", s).encode("utf-8", "ignore")[:lim].decode("utf-8", "ignore")
def enc(s):
    return "".join(chr(b) if b < 0x80 and (chr(b).isalnum() or chr(b) in "._:/-") else f"%{b:02X}" for b in s.encode("utf-8"))
state, agent, sid, tool, code, preview, summary, cwd = sys.argv[1:9]
if state not in {"idle", "working", "needs_input", "ready_for_review", "error"}:
    sys.exit(1)
agent_clean = re.sub(r"[^a-z0-9._-]", "", agent.lower())[:32] or "shell"
sid_clean = re.sub(r"[^A-Za-z0-9._:-]", "", sid)[:64] or "vp-shell"
parts = [
    "v=1",
    f"state={state}",
    f"agent={agent_clean}",
    f"sid={sid_clean}",
]
if tool:
    t = clean(tool, 64)
    if t: parts.append(f"tool={enc(t)}")
if code and re.fullmatch(r"-?[0-9]{1,5}", code) and -32768 <= int(code) <= 32767:
    parts.append(f"code={int(code)}")
if preview and re.fullmatch(r"http://(?:localhost|127\.0\.0\.1):[0-9]{1,5}(?:/[^\s]*)?", preview):
    pnum = int(preview.split("://", 1)[1].split("/", 1)[0].rsplit(":", 1)[1])
    if 1 <= pnum <= 65535:
        parts.append(f"preview={enc(clean(preview, 256))}")
if summary:
    s = clean(summary, 256)
    if s: parts.append(f"summary={enc(s)}")
if cwd:
    c = clean(cwd, 512)
    if c: parts.append(f"cwd={enc(c)}")
payload = ";".join(parts).encode("utf-8")[:MAX_PAYLOAD]
sys.stdout.buffer.write(b"\x1b]7501;" + payload + b"\x07")
' "$state" "$agent_name" "$VELPANE_SESSION_ID" "$tool" "$code" "$preview_raw" "$summary" "$PWD"
end

function velpane_register_external_session
    set -l event_kind $argv[1]
    if test -z "$event_kind"
        set event_kind "session.attach"
    end
    set -l sock_path "$HOME/.velpane/agent.sock"
    if set -q VELPANE_AGENT_SOCK
        set sock_path "$VELPANE_AGENT_SOCK"
    end
    set -l token_path "$HOME/.velpane/agent.token"
    if set -q VELPANE_AGENT_TOKEN_FILE
        set token_path "$VELPANE_AGENT_TOKEN_FILE"
    end
    set -l term_name (_velpane_detect_terminal)

    python3 -c '
import json, os, socket, stat, sys
sock_path, token_path, event_kind, sid, term_name, cwd, pid_str = sys.argv[1:8]
uid = os.getuid()
for p in (sock_path, token_path):
    if not os.path.lexists(p): sys.exit(77)
    pst = os.lstat(os.path.dirname(os.path.abspath(p)))
    if stat.S_ISLNK(pst.st_mode) or pst.st_uid != uid or (pst.st_mode & 0o022) != 0: sys.exit(77)
sst = os.lstat(sock_path)
if stat.S_ISLNK(sst.st_mode) or sst.st_uid != uid or (sst.st_mode & 0o077) != 0: sys.exit(77)
if not (stat.S_ISSOCK(sst.st_mode) or stat.S_ISFIFO(sst.st_mode)): sys.exit(77)
fd = os.open(token_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    tst = os.fstat(fd)
    if not stat.S_ISREG(tst.st_mode) or tst.st_uid != uid or (tst.st_mode & 0o077) != 0: sys.exit(77)
    tok = os.read(fd, 512).decode("utf-8").strip()
finally:
    os.close(fd)
if len(tok) < 32 or any(ord(c) <= 0x20 or ord(c) >= 0x7f for c in tok): sys.exit(77)
frame = (json.dumps({"jsonrpc":"2.0","method":event_kind,"params":{"session_id":sid,"terminal":term_name,"label":f"Attached · {term_name}","pid":int(pid_str),"cwd":cwd,"bearer_token":tok}}, separators=(",",":")) + "\n").encode("utf-8")
if stat.S_ISSOCK(sst.st_mode):
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.settimeout(0.5); c.connect(sock_path); c.sendall(frame); c.close()
else:
    w = os.open(sock_path, os.O_WRONLY | os.O_NONBLOCK); os.write(w, frame); os.close(w)
' "$sock_path" "$token_path" "$event_kind" "$VELPANE_SESSION_ID" "$term_name" "$PWD" "$fish_pid"
end

function _velpane_fish_preexec --on-event fish_preexec
    set -l safe_tool (_velpane_extract_safe_tool "$argv[1]")
    set -g __VELPANE_LAST_TOOL "$safe_tool"
    velpane_osc7501_emit "working" "Running $safe_tool" "" "$safe_tool" ""
end

function _velpane_fish_postexec --on-event fish_postexec
    set -l last_exit $status
    if test $last_exit -eq 0
        velpane_osc7501_emit "idle" "" "$last_exit" "$__VELPANE_LAST_TOOL" ""
    else
        velpane_osc7501_emit "error" "Command exited with $last_exit" "$last_exit" "$__VELPANE_LAST_TOOL" ""
    end
end

# Automatically register external terminal session if local `0600` Velpane host daemon socket is active
set -l __velpane_init_sock "$HOME/.velpane/agent.sock"
if set -q VELPANE_AGENT_SOCK
    set __velpane_init_sock "$VELPANE_AGENT_SOCK"
end
if test -S "$__velpane_init_sock"; or test -p "$__velpane_init_sock"
    velpane_register_external_session "session.attach" >/dev/null 2>&1; or true
end
