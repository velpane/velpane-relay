#!/usr/bin/env bash
# Renders the node stack with deploy/install.sh in both modes and checks the result without
# starting anything. Usage: installer-render-test.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

token="vpj1.$(printf 'api=https://api.example.com\nturn=%s\nctl=%s\n' \
    0123456789abcdef0123456789abcdef fedcba9876543210fedcba9876543210 | base64 | tr -d '\n')"

fail() {
    echo "installer render test failed: $*" >&2
    exit 1
}

check_common() {
    local dir="${1}"
    for file in docker-compose.yml relay.env edge/traefik.yml edge/dynamic/relay.yml; do
        [ -s "${dir}/${file}" ] || fail "${file} missing in ${dir}"
    done
    [ "$(stat -c %a "${dir}/relay.env")" = "600" ] || fail "relay.env must be mode 600"
    grep -q 'max-size: "10m"' "${dir}/docker-compose.yml" || fail "log cap missing from compose file"
    grep -q 'version: 2' "${dir}/edge/dynamic/relay.yml" || fail "PROXY protocol v2 missing"
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        docker compose --project-directory "${dir}" -f "${dir}/docker-compose.yml" config -q ||
            fail "docker compose rejected the rendered file"
    fi
}

# Joined mode on the default ports.
bash "${root}/deploy/install.sh" --render-only --dir "${work}/joined" \
    --domain relay-test.example.com --region test-1 --public-ip 203.0.113.10 --join "${token}" >/dev/null
check_common "${work}/joined"
grep -q '^VELPANE_TURN_REST_SECRET=0123456789abcdef0123456789abcdef$' "${work}/joined/relay.env" ||
    fail "join token secrets were not written"
grep -q '^VELPANE_USAGE_REPORT_URL=http://127.0.0.1:9191/internal/v1/usage-batch$' "${work}/joined/relay.env" ||
    fail "usage report address missing"
grep -q 'url: "https://api.example.com"' "${work}/joined/edge/dynamic/uplink.yml" || fail "uplink target missing"
grep -q 'Accept-Encoding: identity' "${work}/joined/edge/dynamic/uplink.yml" || fail "uplink must ask for an uncompressed body"
grep -q 'address: ":80"' "${work}/joined/edge/traefik.yml" || fail "HTTP entry point missing"
if grep -q 'VELPANE_RELAY_SECRET' "${work}/joined/relay.env"; then
    fail "a joined node must not carry a static secret"
fi

# A re-run without a token keeps the node joined to the same control plane with the same secrets.
before="$(sha256sum "${work}/joined/relay.env" | cut -d ' ' -f 1)"
bash "${root}/deploy/install.sh" --render-only --dir "${work}/joined" \
    --domain relay-test.example.com --region test-1 --public-ip 203.0.113.10 >/dev/null
after="$(sha256sum "${work}/joined/relay.env" | cut -d ' ' -f 1)"
[ "${before}" = "${after}" ] || fail "a re-run without a token changed relay.env of a joined node"
grep -q 'url: "https://api.example.com"' "${work}/joined/edge/dynamic/uplink.yml" ||
    fail "a re-run without a token dropped the uplink of a joined node"

# Standalone mode behind an SNI gateway; the generated secret must survive a re-run.
render_standalone() {
    bash "${root}/deploy/install.sh" --render-only --dir "${work}/standalone" \
        --domain relay-test.example.com --region test-2 --public-ip 203.0.113.11 \
        --https-port 8443 --behind-sni-proxy 172.18.0.0/16 >/dev/null
}
render_standalone
check_common "${work}/standalone"
first="$(grep '^VELPANE_RELAY_SECRET=' "${work}/standalone/relay.env")"
[ "${#first}" -ge 40 ] || fail "standalone secret missing or too short"
render_standalone
[ "$(grep '^VELPANE_RELAY_SECRET=' "${work}/standalone/relay.env")" = "${first}" ] ||
    fail "standalone secret changed on re-run"
[ ! -e "${work}/standalone/edge/dynamic/uplink.yml" ] || fail "standalone node must not have an uplink"
grep -q '172.18.0.0/16' "${work}/standalone/edge/traefik.yml" || fail "trusted gateway range missing"
if grep -q 'address: ":80"' "${work}/standalone/edge/traefik.yml"; then
    fail "port 80 must be off behind an SNI gateway"
fi

# Bad input is refused.
if bash "${root}/deploy/install.sh" --render-only --dir "${work}/bad" --domain 'bad domain' --region x >/dev/null 2>&1; then
    fail "an invalid domain was accepted"
fi
if bash "${root}/deploy/install.sh" --render-only --dir "${work}/bad" --domain relay-test.example.com --region x --join nonsense >/dev/null 2>&1; then
    fail "a malformed join token was accepted"
fi

echo "Installer render test passed."
