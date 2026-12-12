#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

cmd="${1:-all}"

run_hygiene_and_license_audit() {
    python3 - <<'PY'
import json, os, re, subprocess, sys

root = os.getcwd()

# 1. Verify 100% English (zero CJK), zero private keys, zero dollar pricing tiers,
#    and zero non-public internal hostnames across all repository files.
forbidden_patterns = [
    (re.compile(r"\$[0-9]+(?:\.[0-9]{1,2})?\b"), "commercial dollar pricing literal"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----"), "private key material"),
    (re.compile(r"[\u4e00-\u9fff]"), "non-English CJK character in OSS repo"),
]

url_host_re = re.compile(r"https?://([A-Za-z0-9.-]+)")
allowed_doc_hosts = {
    "www.apache.org",
    "www.contributor-covenant.org",
    "github.com",
    "keepachangelog.com",
    "semver.org",
    "img.shields.io",
    "raw.githubusercontent.com",
    "get.docker.com",
    "127.0.0.1",
    "localhost",
    "169.254.169.254",
}

skip_dirs = {".git", "target", "coverage"}
for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = [d for d in dirnames if d not in skip_dirs]
    for fn in filenames:
        if fn in {"Cargo.lock", "dev.sh"}:
            continue
        p = os.path.join(dirpath, fn)
        rel = os.path.relpath(p, root)
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f, 1):
                for pat, desc in forbidden_patterns:
                    if pat.search(line):
                        print(f"HYGIENE VIOLATION in {rel}:{idx} ({desc}): {line.strip()}", file=sys.stderr)
                        sys.exit(1)
                for m in url_host_re.finditer(line):
                    host = m.group(1).lower().rstrip(".")
                    if host not in allowed_doc_hosts and "example." not in host:
                        print(f"DOMAIN VIOLATION in {rel}:{idx}: unexpected URL host '{host}'", file=sys.stderr)
                        sys.exit(1)

# 2. Verify zero copyleft (GPL/AGPL/SSPL/MPL) dependencies in resolved Cargo graph
meta_raw = subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1"])
meta = json.loads(meta_raw)
allowed_tokens = {
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "Unlicense",
    "Zlib",
}
for pkg in meta["packages"]:
    lic = pkg.get("license") or ""
    if not any(tok in lic for tok in allowed_tokens):
        print(f"LICENSE VIOLATION: {pkg['name']} {pkg['version']} has disallowed license '{lic}'", file=sys.stderr)
        sys.exit(1)
    if any(
        bad in lic.upper() and "MIT" not in lic.upper() and "APACHE-2.0" not in lic.upper()
        for bad in ["GPL", "AGPL", "SSPL", "MPL"]
    ):
        print(f"COPYLEFT VIOLATION: {pkg['name']} {pkg['version']} ({lic})", file=sys.stderr)
        sys.exit(1)

print("Hygiene, English-only, secret scan, and permissive-license checks passed.")
PY
}

run_check() {
    cargo fmt --all -- --check
    cargo clippy --locked --all-targets --all-features -- -D warnings
    if command -v cargo-deny >/dev/null 2>&1; then
        cargo deny check licenses bans sources
    fi
    bash -n hooks/shell/velpane-hook.bash hooks/agents/velpane-claude-hook.sh hooks/agents/velpane-acp-attach.sh deploy/install.sh
    if command -v zsh >/dev/null 2>&1; then
        zsh -n hooks/shell/velpane-hook.zsh
    fi
    if command -v shellcheck >/dev/null 2>&1; then
        shellcheck hooks/shell/velpane-hook.bash hooks/agents/velpane-claude-hook.sh hooks/agents/velpane-acp-attach.sh deploy/install.sh
    fi
    ./scripts/installer-render-test.sh
    run_hygiene_and_license_audit
}

run_test() {
    cargo test --locked --lib --bins --tests
}

run_e2e() {
    cargo test --locked --test e2e_relay -- --nocapture
}

case "${cmd}" in
    check)
        run_check
        ;;
    test)
        run_test
        ;;
    e2e)
        run_e2e
        ;;
    all)
        run_check
        run_test
        run_e2e
        ;;
    *)
        echo "Usage: $0 {check|test|e2e|all}" >&2
        exit 2
        ;;
esac
