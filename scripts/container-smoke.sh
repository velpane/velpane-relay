#!/usr/bin/env bash
# Starts a relay image the way the README quick start does and checks that it binds, reports
# healthy, and prints a pasteable connection string. Usage: container-smoke.sh <image>
set -euo pipefail

image="${1:?usage: container-smoke.sh <image>}"
name="velpane-relay-smoke-$$"
secret="smoke-test-secret-$(date +%s)-0123456789abcdef"

cleanup() {
    docker rm -f "${name}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run -d --name "${name}" --network host \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -e VELPANE_PUBLIC_DOMAIN=relay.example.com \
    -e VELPANE_RELAY_SECRET="${secret}" \
    -e VELPANE_UDP_BIND=127.0.0.1:13478 \
    -e VELPANE_TCP_BIND=127.0.0.1:13478 \
    -e VELPANE_INTERNAL_BIND=127.0.0.1:19090 \
    "${image}" >/dev/null

healthy=""
for _ in $(seq 1 30); do
    if body="$(curl -fsS --max-time 2 http://127.0.0.1:19090/healthz 2>/dev/null)"; then
        healthy="${body}"
        break
    fi
    if [ "$(docker inspect -f '{{.State.Running}}' "${name}" 2>/dev/null)" != "true" ]; then
        break
    fi
    sleep 0.5
done

if [ -z "${healthy}" ]; then
    echo "relay container did not become healthy" >&2
    docker logs "${name}" >&2 || true
    exit 1
fi
echo "healthz: ${healthy}"

case "${healthy}" in
    *'"ok"'*) ;;
    *)
        echo "unexpected /healthz body" >&2
        exit 1
        ;;
esac

if ! docker logs "${name}" 2>&1 | grep -q "velpane-relay://relay.example.com:13478?secret="; then
    echo "startup connection string was not printed" >&2
    docker logs "${name}" >&2 || true
    exit 1
fi

if [ "$(docker inspect -f '{{.Config.User}}' "${name}")" = "" ]; then
    echo "image must declare a non-root user" >&2
    exit 1
fi

echo "container smoke test passed for ${image}"
