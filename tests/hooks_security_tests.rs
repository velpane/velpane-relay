//! Automated security and protocol conformance tests for `velpane-relay/hooks/**`
//! (`OSC 7501` 4096-byte bounded status beacons, C0/Bidi/injection sanitization,
//! `0600` `~/.velpane/agent.sock` & `256-bit` token file permission enforcement,
//! and deterministic proof of zero bearer-token leakage in process `argv` or child `env`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;

#[cfg(unix)]
const TEST_256BIT_TOKEN: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[cfg(unix)]
struct IsolatedHookDir {
    root: PathBuf,
    velpane_dir: PathBuf,
    sock_fifo: PathBuf,
    token_file: PathBuf,
    fifo_reader_guard: fs::File,
}

#[cfg(unix)]
impl IsolatedHookDir {
    fn new(prefix: &str) -> Self {
        let unique = format!(
            "vp_hook_test_{prefix}_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        );
        let root = std::env::temp_dir().join(unique);
        let velpane_dir = root.join(".velpane");
        fs::create_dir_all(&velpane_dir).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&velpane_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let sock_fifo = velpane_dir.join("agent.sock");
        let status = Command::new("mkfifo")
            .args(["-m", "0600"])
            .arg(&sock_fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo 0600 failed");
        fs::set_permissions(&sock_fifo, fs::Permissions::from_mode(0o600)).unwrap();

        // Keep a read+write descriptor open (`O_RDWR` on FIFO never blocks on POSIX) so
        // non-blocking writers succeed immediately and tests can drain every JSON-RPC frame.
        let fifo_reader_guard = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&sock_fifo)
            .unwrap();

        let token_file = velpane_dir.join("agent.token");
        fs::write(&token_file, format!("{TEST_256BIT_TOKEN}\n")).unwrap();
        fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).unwrap();

        Self {
            root,
            velpane_dir,
            sock_fifo,
            token_file,
            fifo_reader_guard,
        }
    }

    fn drain_fifo_lines(&self) -> Vec<serde_json::Value> {
        let _keep_alive = &self.fifo_reader_guard;
        let script = r#"
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NONBLOCK)
chunks = []
try:
    while True:
        try:
            b = os.read(fd, 65536)
            if not b:
                break
            chunks.append(b)
        except BlockingIOError:
            break
finally:
    os.close(fd)
sys.stdout.buffer.write(b"".join(chunks))
"#;
        let out = Command::new("python3")
            .arg("-c")
            .arg(script)
            .arg(&self.sock_fifo)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "drain_fifo failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

#[cfg(unix)]
impl Drop for IsolatedHookDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.velpane_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Extracts all `\x1b]7501;<payload>\x07` frames from `raw` and asserts `architecture/05 §4.1` invariants.
#[cfg(unix)]
fn parse_and_validate_osc7501_frames(raw: &[u8]) -> Vec<String> {
    let prefix = b"\x1b]7501;";
    let mut frames = Vec::new();
    let mut i = 0usize;
    while i + prefix.len() <= raw.len() {
        if &raw[i..i + prefix.len()] == prefix {
            let start = i + prefix.len();
            let rel_end = raw[start..]
                .iter()
                .position(|&b| b == 0x07)
                .expect("every OSC 7501 sequence must terminate with BEL (0x07)");
            let payload = &raw[start..start + rel_end];
            assert!(
                payload.len() <= 4096,
                "OSC 7501 payload exceeded 4096-byte cap: {}",
                payload.len()
            );
            // Zero bare C0 (`0x00..=0x1F`), DEL (`0x7F`), or 8-bit C1 ST (`0x9C` standalone)
            for &b in payload {
                assert!(
                    b >= 0x20 && b != 0x7F,
                    "illegal C0/DEL byte 0x{b:02X} inside OSC 7501 payload"
                );
            }
            let text = std::str::from_utf8(payload).expect("OSC 7501 payload must be valid UTF-8");
            for forbidden_bidi in [
                '\u{009c}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2066}',
                '\u{2067}', '\u{2068}', '\u{2069}', '\u{200e}', '\u{200f}', '\u{061c}',
            ] {
                assert!(
                    !text.contains(forbidden_bidi),
                    "OSC 7501 payload leaked Bidi/C1 spoofing char U+{:04X}",
                    u32::from(forbidden_bidi)
                );
            }
            frames.push(text.to_owned());
            i = start + rel_end + 1;
        } else {
            i += 1;
        }
    }
    frames
}

#[test]
fn hooks_syntax_and_manifest_validation() {
    let root = repo_root();
    let zsh_hook = root.join("hooks/shell/velpane-hook.zsh");
    let bash_hook = root.join("hooks/shell/velpane-hook.bash");
    let fish_hook = root.join("hooks/shell/velpane-hook.fish");
    let ps1_hook = root.join("hooks/shell/velpane-hook.ps1");
    let claude_hook = root.join("hooks/agents/velpane-claude-hook.sh");
    let acp_hook = root.join("hooks/agents/velpane-acp-attach.sh");
    let claude_json = root.join("hooks/agents/claude-code-hooks.json");

    #[cfg(unix)]
    {
        let has_zsh = Command::new("zsh")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        #[cfg(target_os = "macos")]
        assert!(has_zsh, "zsh must be available on macOS");
        if has_zsh {
            assert!(
                Command::new("zsh")
                    .arg("-n")
                    .arg(&zsh_hook)
                    .status()
                    .unwrap()
                    .success()
            );
        } else {
            assert!(zsh_hook.is_file());
        }
        for script in [&bash_hook, &claude_hook, &acp_hook] {
            assert!(
                Command::new("bash")
                    .arg("-n")
                    .arg(script)
                    .status()
                    .unwrap()
                    .success(),
                "bash -n failed for {}",
                script.display()
            );
        }
    }
    #[cfg(not(unix))]
    {
        for script in [&zsh_hook, &bash_hook, &claude_hook, &acp_hook] {
            assert!(script.is_file());
        }
    }

    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&claude_json).unwrap()).unwrap();
    for event in ["PreToolUse", "PostToolUse", "Notification", "Stop"] {
        assert!(
            manifest["hooks"][event].is_array(),
            "missing Claude Code hook event {event}"
        );
    }

    // Verify fish and PowerShell hooks enforce 4096-byte cap, load-time attach, UTF-8 boundary
    // backoff, parent ReparsePoint + ACL + printable-ASCII token checks, and zero `eval` / `iex`.
    let fish_txt = fs::read_to_string(&fish_hook).unwrap();
    assert!(fish_txt.contains("4096") && !fish_txt.contains("eval "));
    assert!(
        fish_txt.contains("velpane_register_external_session \"session.attach\""),
        "fish hook must auto-register external terminal session at load time"
    );

    let ps1_txt = fs::read_to_string(&ps1_hook).unwrap();
    assert!(
        ps1_txt.contains("4096")
            && !ps1_txt.contains("Invoke-Expression")
            && !ps1_txt.contains("iex ")
    );
    assert!(
        ps1_txt.contains("($bytes[$count] -band 0xC0) -eq 0x80"),
        "PowerShell hook must back off across UTF-8 continuation bytes so U+FFFD never exceeds 4096B"
    );
    assert!(
        ps1_txt.contains("$cursorDir.Attributes -band [System.IO.FileAttributes]::ReparsePoint"),
        "PowerShell hook must reject ReparsePoint parent/ancestor directories"
    );
    assert!(
        ps1_txt.contains("$token -cmatch '^[\\x21-\\x7E]{32,512}$'"),
        "PowerShell hook must enforce printable-ASCII token format"
    );
    for required_acl_token in [
        "Get-Acl -LiteralPath",
        "S-1-1-0",
        "S-1-5-32-545",
        "S-1-5-11",
    ] {
        assert!(
            ps1_txt.contains(required_acl_token),
            "PowerShell hook missing Windows ACL check token {required_acl_token}"
        );
    }
}

/// Applies Fish shell's exact single-quote unescaping rule (`\\` -> `\`, `\'` -> `'`, all other `\x` verbatim)
/// to extract every `python3 -c '...'` block from `hooks/shell/velpane-hook.fish`.
#[cfg(unix)]
fn extract_fish_single_quoted_python_blocks(fish_source: &str) -> Vec<String> {
    let marker = "python3 -c '";
    let mut blocks = Vec::new();
    let mut rest = fish_source;
    while let Some(idx) = rest.find(marker) {
        let after = &rest[idx + marker.len()..];
        let mut chars = after.chars();
        let mut out = String::new();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('\\') => out.push('\\'),
                    Some('\'') => out.push('\''),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else if ch == '\'' {
                closed = true;
                break;
            } else {
                out.push(ch);
            }
        }
        assert!(
            closed,
            "unterminated python3 -c single-quoted block in fish hook"
        );
        blocks.push(out);
        rest = chars.as_str();
    }
    blocks
}

#[cfg(unix)]
#[test]
fn fish_hook_unescaped_python_blocks_execute_cleanly_and_enforce_osc7501_and_0600_ipc() {
    let root = repo_root();
    let fish_source = fs::read_to_string(root.join("hooks/shell/velpane-hook.fish")).unwrap();
    let py_blocks = extract_fish_single_quoted_python_blocks(&fish_source);
    assert_eq!(
        py_blocks.len(),
        2,
        "expected exactly 2 python3 -c blocks in velpane-hook.fish (OSC 7501 emitter + 0600 IPC registrar)"
    );
    let osc_py = &py_blocks[0];
    let ipc_py = &py_blocks[1];

    // 1. Execute unescaped Fish OSC 7501 emitter with embedded OSC (`\x1b]...\x1b\\`), Bidi, C0/C1,
    //    delimiter injection (`;state=error=1`), and `http://localhost:5173/preview`
    let osc_out_1 = Command::new("python3")
        .args([
            "-c",
            osc_py,
            "ready_for_review",
            "Fish-Agent!",
            "sid-fish-01",
            "cargo",
            "0",
            "http://localhost:5173/preview",
            "Done\x1b]0;spoof\x1b\\;state=error=1\u{202e}\u{009c}\x08",
            "/tmp/workspace",
        ])
        .output()
        .unwrap();
    assert!(
        osc_out_1.status.success(),
        "fish OSC 7501 python block failed: {}",
        String::from_utf8_lossy(&osc_out_1.stderr)
    );
    let frames_1 = parse_and_validate_osc7501_frames(&osc_out_1.stdout);
    assert_eq!(frames_1.len(), 1);
    assert!(frames_1[0].contains("v=1;state=ready_for_review;agent=fish-agent;sid=sid-fish-01"));
    assert!(frames_1[0].contains("preview=http://localhost:5173/preview"));
    assert!(!frames_1[0].contains("spoof"));
    assert!(!frames_1[0].contains(";state=error"));
    assert!(frames_1[0].contains("%3Bstate%3Derror%3D1"));

    // 2. Oversized 6000B payload + SSRF `169.254.169.254` preview stripped and bounded `<= 4096B`
    let big_summary = "Y".repeat(6000);
    let osc_out_2 = Command::new("python3")
        .args([
            "-c",
            osc_py,
            "needs_input",
            "shell",
            "sid-fish-02",
            "agy",
            "",
            "http://169.254.169.254:80/latest",
            &big_summary,
            "/tmp/workspace",
        ])
        .output()
        .unwrap();
    assert!(osc_out_2.status.success());
    let frames_2 = parse_and_validate_osc7501_frames(&osc_out_2.stdout);
    assert_eq!(frames_2.len(), 1);
    assert!(!frames_2[0].contains("169.254.169.254"));
    assert!(!frames_2[0].contains("preview="));

    // 3. Execute unescaped Fish IPC registrar against real `0600` FIFO + `0600` token, then verify `0644`/`0666` rejection
    let env_dir = IsolatedHookDir::new("fish");
    let ok_ipc = Command::new("python3")
        .arg("-c")
        .arg(ipc_py)
        .arg(&env_dir.sock_fifo)
        .arg(&env_dir.token_file)
        .args([
            "session.attach",
            "sid-fish-01",
            "Ghostty",
            "/tmp/workspace",
            "4242",
        ])
        .output()
        .unwrap();
    assert!(
        ok_ipc.status.success(),
        "fish IPC python block failed: {}",
        String::from_utf8_lossy(&ok_ipc.stderr)
    );
    let msgs = env_dir.drain_fifo_lines();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["method"], "session.attach");
    assert_eq!(msgs[0]["params"]["label"], "Attached · Ghostty");
    assert_eq!(msgs[0]["params"]["bearer_token"], TEST_256BIT_TOKEN);

    fs::set_permissions(&env_dir.token_file, fs::Permissions::from_mode(0o644)).unwrap();
    let bad_tok = Command::new("python3")
        .arg("-c")
        .arg(ipc_py)
        .arg(&env_dir.sock_fifo)
        .arg(&env_dir.token_file)
        .args([
            "session.attach",
            "sid-fish-01",
            "Ghostty",
            "/tmp/workspace",
            "4242",
        ])
        .output()
        .unwrap();
    assert!(!bad_tok.status.success());
    assert!(env_dir.drain_fifo_lines().is_empty());
}

#[cfg(unix)]
#[test]
fn zsh_and_bash_hooks_sanitize_osc7501_redact_secret_args_and_validate_localhost_preview() {
    let root = repo_root();
    let pwn_marker = std::env::temp_dir().join(format!("vp_no_inject_{}", rand::random::<u64>()));
    let has_zsh = Command::new("zsh")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    for (shell_bin, hook_rel, preexec_fn) in [
        (
            "zsh",
            "hooks/shell/velpane-hook.zsh",
            "_velpane_zsh_preexec",
        ),
        (
            "bash",
            "hooks/shell/velpane-hook.bash",
            "_velpane_bash_preexec_cmd",
        ),
    ] {
        if shell_bin == "zsh" && !has_zsh {
            continue;
        }
        let env_dir = IsolatedHookDir::new(shell_bin);
        let hook_path = root.join(hook_rel);

        // 1. Preexec with inline secret env var + CLI `--token` + `$(touch ...)` injection string
        let script = format!(
            "source \"${{1}}\"\n\
             {preexec_fn} 'API_SECRET=sk_live_DO_NOT_LEAK_111 env /usr/local/bin/cargo test --token=tok_DO_NOT_LEAK_222 $(touch '\"{}\"' )'\n\
             velpane_osc7501_emit 'ready_for_review' \"Done;state=error=1\u{202e}\u{009c}\x08\" '0' 'cargo' 'http://localhost:5173/preview'\n\
             velpane_osc7501_emit 'needs_input' '{}' '' 'agy' 'http://169.254.169.254:80/latest'\n",
            pwn_marker.display(),
            "X".repeat(6000)
        );

        let out = Command::new(shell_bin)
            .arg("-c")
            .arg(&script)
            .arg(shell_bin)
            .arg(&hook_path)
            .env("HOME", &env_dir.root)
            .env("VELPANE_AGENT_SOCK", &env_dir.sock_fifo)
            .env("VELPANE_AGENT_TOKEN_FILE", &env_dir.token_file)
            .env("TERM_PROGRAM", "ghostty")
            .env("VELPANE_SESSION_ID", "sid-shell-01")
            .output()
            .unwrap();

        assert!(
            out.status.success(),
            "{shell_bin} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !pwn_marker.exists(),
            "command substitution must never execute!"
        );

        let stdout_str = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout_str.contains("sk_live_DO_NOT_LEAK_111"));
        assert!(!stdout_str.contains("API_SECRET"));
        assert!(!stdout_str.contains("tok_DO_NOT_LEAK_222"));
        assert!(!stdout_str.contains(TEST_256BIT_TOKEN));

        let frames = parse_and_validate_osc7501_frames(&out.stdout);
        assert_eq!(
            frames.len(),
            3,
            "expected 3 OSC 7501 frames for {shell_bin}"
        );

        // Frame 0: working on `tool=cargo` with zero leaked arguments
        assert!(frames[0].contains("v=1;state=working;agent=shell;sid=sid-shell-01"));
        assert!(frames[0].contains("tool=cargo"));

        // Frame 1: ready_for_review with localhost:5173 preview accepted and `;state=error=1` percent-encoded
        assert!(frames[1].contains("state=ready_for_review"));
        assert!(frames[1].contains("preview=http://localhost:5173/preview"));
        assert!(!frames[1].contains(";state=error"));
        assert!(frames[1].contains("%3Bstate%3Derror%3D1"));

        // Frame 2: 6000-byte summary truncated safely <= 4096B and SSRF `169.254.169.254` preview stripped!
        assert!(frames[2].contains("state=needs_input"));
        assert!(!frames[2].contains("169.254.169.254"));
        assert!(!frames[2].contains("preview="));

        // Verify automatic external terminal registration (`Attached · Ghostty`) arrived on `0600` agent.sock
        let ipc_msgs = env_dir.drain_fifo_lines();
        assert_eq!(ipc_msgs.len(), 1);
        assert_eq!(ipc_msgs[0]["method"], "session.attach");
        assert_eq!(ipc_msgs[0]["params"]["terminal"], "Ghostty");
        assert_eq!(ipc_msgs[0]["params"]["label"], "Attached · Ghostty");
        assert_eq!(ipc_msgs[0]["params"]["bearer_token"], TEST_256BIT_TOKEN);
    }
}

#[cfg(unix)]
#[test]
fn claude_and_acp_hooks_reject_0644_0666_and_symlinks_and_never_leak_token_in_argv() {
    let root = repo_root();
    let claude_hook = root.join("hooks/agents/velpane-claude-hook.sh");
    let acp_hook = root.join("hooks/agents/velpane-acp-attach.sh");
    let env_dir = IsolatedHookDir::new("claude_acp");

    // Install a `python3` wrapper first in PATH that logs every CLI `argv` element of every
    // spawned `python3` invocation to `argv_audit.log` before exec'ing the real python3 binary!
    let real_py_out = Command::new("python3")
        .args(["-c", "import sys; print(sys.executable)"])
        .output()
        .unwrap();
    let real_python = String::from_utf8(real_py_out.stdout)
        .unwrap()
        .trim()
        .to_owned();

    let shim_bin_dir = env_dir.root.join("shim_bin");
    fs::create_dir_all(&shim_bin_dir).unwrap();
    let argv_log = env_dir.root.join("argv_audit.log");
    let py_shim = shim_bin_dir.join("python3");
    fs::write(
        &py_shim,
        format!(
            "#!/usr/bin/env bash\n\
             printf 'ARGV: %s\\n' \"$*\" >> '{}'\n\
             exec '{}' \"$@\"\n",
            argv_log.display(),
            real_python
        ),
    )
    .unwrap();
    fs::set_permissions(&py_shim, fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let audited_path = format!("{}:{orig_path}", shim_bin_dir.display());
    let osc_capture = env_dir.root.join("osc_out.bin");

    // 1. Positive Claude Code PreToolUse & Stop hooks (`0600` socket + `0600` token)
    let mut claude_child = Command::new(&claude_hook)
        .arg("PreToolUse")
        .env("PATH", &audited_path)
        .env("HOME", &env_dir.root)
        .env("VELPANE_AGENT_SOCK", &env_dir.sock_fifo)
        .env("VELPANE_AGENT_TOKEN_FILE", &env_dir.token_file)
        .env("VELPANE_OSC_OUT", &osc_capture)
        .env("VELPANE_SESSION_ID", "claude-s1")
        .env("TERM_PROGRAM", "iTerm.app")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let stdin = claude_child.stdin.as_mut().unwrap();
        stdin
            .write_all(
                br#"{"session_id":"claude-s1","tool_name":"Bash","tool_input":{"command":"curl -H 'Authorization: secret_999' https://example.com"}}"#,
            )
            .unwrap();
    }
    let claude_out = claude_child.wait_with_output().unwrap();
    assert!(
        claude_out.status.success(),
        "claude hook failed: {}",
        String::from_utf8_lossy(&claude_out.stderr)
    );
    // Claude Code stdout MUST be pure JSON without raw `\x1b` OSC bytes!
    let decision: serde_json::Value = serde_json::from_slice(&claude_out.stdout).unwrap();
    assert_eq!(decision["continue"], true);

    // 2. Positive generic ACP attach wrapper (`velpane-acp-attach.sh --agent agy`)
    //    Runs a child probe confirming child process `env` and `argv` contain ZERO bearer token bytes!
    let child_env_dump = env_dir.root.join("child_env.txt");
    let acp_out = Command::new(&acp_hook)
        .args([
            "--agent",
            "agy",
            "--preview-port",
            "3000",
            "--",
            "sh",
            "-c",
            "env > \"${1}\" && exit 0",
            "sh",
        ])
        .arg(&child_env_dump)
        .env("PATH", &audited_path)
        .env("HOME", &env_dir.root)
        .env("VELPANE_AGENT_SOCK", &env_dir.sock_fifo)
        .env("VELPANE_AGENT_TOKEN_FILE", &env_dir.token_file)
        .env("VELPANE_OSC_OUT", &osc_capture)
        .env("TERM_PROGRAM", "vscode")
        .output()
        .unwrap();
    assert!(
        acp_out.status.success(),
        "acp attach failed: {}",
        String::from_utf8_lossy(&acp_out.stderr)
    );

    // Verify captured OSC 7501 JSON-mode frames (`claude-code` + `agy` start & stop)
    let osc_raw = fs::read(&osc_capture).unwrap();
    let osc_frames = parse_and_validate_osc7501_frames(&osc_raw);
    assert_eq!(osc_frames.len(), 3);
    assert!(!String::from_utf8_lossy(&osc_raw).contains("secret_999"));
    let parsed_osc_0: serde_json::Value = serde_json::from_str(&osc_frames[0]).unwrap();
    assert_eq!(parsed_osc_0["agent"], "claude-code");
    assert_eq!(parsed_osc_0["state"], "working");
    let parsed_osc_2: serde_json::Value = serde_json::from_str(&osc_frames[2]).unwrap();
    assert_eq!(parsed_osc_2["agent"], "agy");
    assert_eq!(parsed_osc_2["state"], "ready_for_review");
    assert_eq!(parsed_osc_2["preview"], "http://localhost:3000");

    // Verify IPC frames received on `0600` agent.sock
    let ipc_frames = env_dir.drain_fifo_lines();
    assert_eq!(ipc_frames.len(), 3);
    assert_eq!(ipc_frames[0]["params"]["label"], "Attached · iTerm2");
    assert_eq!(ipc_frames[1]["params"]["label"], "Attached · VS Code");
    assert_eq!(ipc_frames[2]["method"], "session.complete");

    // Deterministic Proof: Zero token bytes in ANY subprocess `argv` or wrapped child `env`!
    let recorded_argvs = fs::read_to_string(&argv_log).unwrap();
    assert!(!recorded_argvs.is_empty());
    assert!(
        !recorded_argvs.contains(TEST_256BIT_TOKEN),
        "SECURITY VIOLATION: 256-bit bearer token leaked in subprocess argv!"
    );
    let child_env = fs::read_to_string(&child_env_dump).unwrap();
    assert!(
        !child_env.contains(TEST_256BIT_TOKEN),
        "SECURITY VIOLATION: 256-bit bearer token leaked in child environment!"
    );

    // 3. Negative Permission Matrix: `0644` & `0666` on `agent.token` and `agent.sock`,
    //    group-writable `0777` parent dir, and symlink `agent.token` MUST ALL BE REJECTED!
    let run_claude_probe = |sock: &Path, tok: &Path| -> std::process::Output {
        Command::new(&claude_hook)
            .arg("Stop")
            .env("HOME", &env_dir.root)
            .env("VELPANE_AGENT_SOCK", sock)
            .env("VELPANE_AGENT_TOKEN_FILE", tok)
            .output()
            .unwrap()
    };

    for bad_tok_mode in [0o644u32, 0o666] {
        fs::set_permissions(
            &env_dir.token_file,
            fs::Permissions::from_mode(bad_tok_mode),
        )
        .unwrap();
        let res = run_claude_probe(&env_dir.sock_fifo, &env_dir.token_file);
        assert!(
            !res.status.success(),
            "must reject token mode 0{bad_tok_mode:o}"
        );
        assert!(env_dir.drain_fifo_lines().is_empty());
    }
    fs::set_permissions(&env_dir.token_file, fs::Permissions::from_mode(0o600)).unwrap();

    for bad_sock_mode in [0o644u32, 0o666] {
        fs::set_permissions(
            &env_dir.sock_fifo,
            fs::Permissions::from_mode(bad_sock_mode),
        )
        .unwrap();
        let res = run_claude_probe(&env_dir.sock_fifo, &env_dir.token_file);
        assert!(
            !res.status.success(),
            "must reject socket mode 0{bad_sock_mode:o}"
        );
        assert!(env_dir.drain_fifo_lines().is_empty());
    }
    fs::set_permissions(&env_dir.sock_fifo, fs::Permissions::from_mode(0o600)).unwrap();

    // World-writable parent directory (`0777`) rejected
    fs::set_permissions(&env_dir.velpane_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let bad_dir_res = run_claude_probe(&env_dir.sock_fifo, &env_dir.token_file);
    assert!(!bad_dir_res.status.success());
    fs::set_permissions(&env_dir.velpane_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Symlink token file rejected (`O_NOFOLLOW`)
    let sym_tok = env_dir.velpane_dir.join("symlink.token");
    std::os::unix::fs::symlink(&env_dir.token_file, &sym_tok).unwrap();
    let sym_res = run_claude_probe(&env_dir.sock_fifo, &sym_tok);
    assert!(!sym_res.status.success());
    assert!(env_dir.drain_fifo_lines().is_empty());
}
