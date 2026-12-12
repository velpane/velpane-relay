#!/usr/bin/env bash
# One-command relay node installer.
#
# Run it once on each new server. It installs Docker when missing, caps container log size,
# raises the kernel UDP buffers, writes a Docker Compose stack to /opt/velpane-relay, starts it,
# and prints the region entry to register with the control plane.
#
# The node runs two containers, both on the host network:
#   relay  the TURN relay (UDP 3478 plus the UDP allocation range, plain TCP on loopback)
#   edge   a TLS terminator on port 443 that obtains and renews the certificate by itself,
#          forwards TURN-over-TLS to the relay with PROXY protocol v2, relays the usage reports
#          to the control plane over HTTPS, and can serve other HTTPS sites on the same port
#
# Usage:
#   sudo ./install.sh --domain relay-xx.example.com --region xx [--join TOKEN] [options]
#
# See deploy/README.md for every option and for running behind an existing SNI gateway.

set -euo pipefail

SCRIPT_VERSION="1"

DOMAIN=""
REGION=""
JOIN_TOKEN="${VELPANE_JOIN_TOKEN:-}"
INSTALL_DIR="/opt/velpane-relay"
RELAY_IMAGE="${VELPANE_RELAY_IMAGE:-ghcr.io/velpane/relay:latest}"
EDGE_IMAGE="${VELPANE_EDGE_IMAGE:-traefik:v3.8}"
PUBLIC_IP=""
ACME_EMAIL=""
HTTPS_PORT="443"
HTTP_PORT="80"
PUBLIC_HTTPS_PORT="443"
SNI_PROXY_CIDR=""
PORT_MIN="49152"
PORT_MAX="65535"
RELAY_TCP_PORT="3479"
INTERNAL_PORT="9090"
UPLINK_PORT="9191"
LOG_MAX_SIZE="10m"
LOG_MAX_FILE="5"
SKIP_DOCKER_INSTALL="false"
SKIP_DAEMON_JSON="false"
SKIP_SYSCTL="false"
SKIP_FIREWALL="false"
RESTART_DOCKER="false"
RENDER_ONLY="false"
NO_PULL="false"

log() { printf '==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'USAGE'
Usage: install.sh --domain HOST --region NAME [options]

Required:
  --domain HOST            Public hostname of this relay (its DNS record must point at this server)
  --region NAME            Region label reported to the control plane, for example us-west

Joining a control plane:
  --join TOKEN             Join token created on the control-plane host. Also read from the
                           VELPANE_JOIN_TOKEN environment variable, or prompted for when omitted
                           on a terminal. Without a token the node runs as a standalone
                           self-hosted relay with a generated static secret.

Network:
  --public-ip ADDR         Public IPv4 address of this server (default: the address the domain
                           resolves to, else the address of the default route)
  --https-port PORT        Port the edge listens on for TLS (default 443)
  --public-https-port PORT Port clients connect to (default 443; differs from --https-port only
                           behind an SNI gateway)
  --http-port PORT         Port for the HTTP to HTTPS redirect, 0 to disable (default 80)
  --behind-sni-proxy CIDR  An existing SNI gateway on this host owns port 443 and forwards this
                           domain to --https-port with the PROXY protocol; CIDR is the source
                           range of that gateway. Implies --http-port 0 unless set explicitly.
  --port-min N / --port-max N
                           UDP allocation range (default 49152-65535)
  --acme-email ADDR        Contact address for the certificate authority (optional)

Images:
  --image REF              Relay image (default ghcr.io/velpane/relay:latest)
  --edge-image REF         Edge image (default traefik:v3.8)
  --no-pull                Use images already present on the host

Host setup:
  --dir PATH               Install directory (default /opt/velpane-relay)
  --log-max-size SIZE      Per-container log file size cap (default 10m)
  --log-max-file N         Rotated log files kept per container (default 5)
  --skip-docker-install    Fail instead of installing Docker when it is missing
  --skip-daemon-json       Do not write host-wide log limits to /etc/docker/daemon.json
  --restart-docker         Restart Docker after changing daemon.json even if containers run
  --skip-sysctl            Do not touch kernel network parameters
  --skip-firewall          Do not open ports in ufw or firewalld
  --render-only            Write the files and stop; start nothing and change nothing else
  -h, --help               Show this help
USAGE
}

need_value() {
    if [ "$#" -lt 2 ] || [ -z "${2}" ]; then
        die "option ${1} needs a value"
    fi
}

HTTP_PORT_SET="false"
while [ "$#" -gt 0 ]; do
    case "${1}" in
        --domain) need_value "$@"; DOMAIN="${2}"; shift 2 ;;
        --region) need_value "$@"; REGION="${2}"; shift 2 ;;
        --join) need_value "$@"; JOIN_TOKEN="${2}"; shift 2 ;;
        --public-ip) need_value "$@"; PUBLIC_IP="${2}"; shift 2 ;;
        --https-port) need_value "$@"; HTTPS_PORT="${2}"; shift 2 ;;
        --public-https-port) need_value "$@"; PUBLIC_HTTPS_PORT="${2}"; shift 2 ;;
        --http-port) need_value "$@"; HTTP_PORT="${2}"; HTTP_PORT_SET="true"; shift 2 ;;
        --behind-sni-proxy) need_value "$@"; SNI_PROXY_CIDR="${2}"; shift 2 ;;
        --port-min) need_value "$@"; PORT_MIN="${2}"; shift 2 ;;
        --port-max) need_value "$@"; PORT_MAX="${2}"; shift 2 ;;
        --acme-email) need_value "$@"; ACME_EMAIL="${2}"; shift 2 ;;
        --image) need_value "$@"; RELAY_IMAGE="${2}"; shift 2 ;;
        --edge-image) need_value "$@"; EDGE_IMAGE="${2}"; shift 2 ;;
        --no-pull) NO_PULL="true"; shift ;;
        --dir) need_value "$@"; INSTALL_DIR="${2}"; shift 2 ;;
        --log-max-size) need_value "$@"; LOG_MAX_SIZE="${2}"; shift 2 ;;
        --log-max-file) need_value "$@"; LOG_MAX_FILE="${2}"; shift 2 ;;
        --skip-docker-install) SKIP_DOCKER_INSTALL="true"; shift ;;
        --skip-daemon-json) SKIP_DAEMON_JSON="true"; shift ;;
        --restart-docker) RESTART_DOCKER="true"; shift ;;
        --skip-sysctl) SKIP_SYSCTL="true"; shift ;;
        --skip-firewall) SKIP_FIREWALL="true"; shift ;;
        --render-only) RENDER_ONLY="true"; shift ;;
        -h | --help) usage; exit 0 ;;
        *) die "unknown option: ${1} (see --help)" ;;
    esac
done

# ---------------------------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------------------------

is_port() {
    case "${1}" in
        '' | *[!0-9]*) return 1 ;;
    esac
    [ "${1}" -ge 0 ] && [ "${1}" -le 65535 ]
}

[ -n "${DOMAIN}" ] || die "--domain is required (see --help)"
[ -n "${REGION}" ] || die "--region is required (see --help)"
case "${DOMAIN}" in
    *[!A-Za-z0-9.-]* | .* | *. | -*) die "--domain must be a plain hostname" ;;
    *.*) ;;
    *) die "--domain must be a fully qualified hostname" ;;
esac
case "${REGION}" in
    *[!A-Za-z0-9_-]*) die "--region may only contain letters, digits, '-' and '_'" ;;
esac
for port_value in "${HTTPS_PORT}" "${PUBLIC_HTTPS_PORT}" "${HTTP_PORT}" "${PORT_MIN}" "${PORT_MAX}"; do
    is_port "${port_value}" || die "invalid port number: ${port_value}"
done
if [ "${PORT_MIN}" -lt 1024 ] || [ "${PORT_MIN}" -gt "${PORT_MAX}" ]; then
    die "--port-min must be >= 1024 and <= --port-max"
fi
case "${LOG_MAX_SIZE}" in
    *[!0-9kmg]* | '') die "--log-max-size must look like 10m" ;;
esac
case "${LOG_MAX_FILE}" in
    *[!0-9]* | '' | 0) die "--log-max-file must be a positive integer" ;;
esac
case "${ACME_EMAIL}" in
    *[!A-Za-z0-9@._+-]*) die "--acme-email contains unsupported characters" ;;
esac
if [ -n "${SNI_PROXY_CIDR}" ]; then
    case "${SNI_PROXY_CIDR}" in
        *[!0-9a-fA-F.:/]*) die "--behind-sni-proxy must be an address range such as 172.18.0.0/16" ;;
    esac
    if [ "${HTTP_PORT_SET}" = "false" ]; then
        HTTP_PORT="0"
    fi
    if [ "${HTTPS_PORT}" = "443" ]; then
        die "--behind-sni-proxy needs --https-port set to the port the gateway forwards to (for example 8443)"
    fi
fi
case "${INSTALL_DIR}" in
    /*) ;;
    *) die "--dir must be an absolute path" ;;
esac

if [ "${RENDER_ONLY}" = "false" ] && [ "$(id -u)" != "0" ]; then
    die "run this script as root (sudo)"
fi

# ---------------------------------------------------------------------------------------------
# Join token: "vpj1." followed by base64 of three "key=value" lines (api, turn, ctl)
# ---------------------------------------------------------------------------------------------

CONTROL_PLANE_URL=""
TURN_REST_SECRET=""
CONTROL_TOKEN=""
STATIC_SECRET=""

# A node that already joined a control plane keeps that link on a re-run without a token.
KEEP_JOIN="false"
if [ -z "${JOIN_TOKEN}" ] && [ -f "${INSTALL_DIR}/relay.env" ] &&
    [ -f "${INSTALL_DIR}/edge/dynamic/uplink.yml" ]; then
    CONTROL_PLANE_URL="$(sed -n 's/^ *- url: "\(https:[^"]*\)"$/\1/p' "${INSTALL_DIR}/edge/dynamic/uplink.yml" | head -n 1)"
    TURN_REST_SECRET="$(sed -n 's/^VELPANE_TURN_REST_SECRET=//p' "${INSTALL_DIR}/relay.env" | head -n 1)"
    CONTROL_TOKEN="$(sed -n 's/^VELPANE_CONTROL_TOKEN=//p' "${INSTALL_DIR}/relay.env" | head -n 1)"
    if [ -n "${CONTROL_PLANE_URL}" ] && [ -n "${TURN_REST_SECRET}" ] && [ -n "${CONTROL_TOKEN}" ]; then
        KEEP_JOIN="true"
    else
        CONTROL_PLANE_URL=""
        TURN_REST_SECRET=""
        CONTROL_TOKEN=""
    fi
fi

if [ -z "${JOIN_TOKEN}" ] && [ "${KEEP_JOIN}" = "false" ] && [ "${RENDER_ONLY}" = "false" ] && [ -t 0 ]; then
    printf 'Join token (leave empty for a standalone self-hosted relay): ' >&2
    IFS= read -r -s JOIN_TOKEN || true
    printf '\n' >&2
fi

random_hex() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex "${1}"
    else
        head -c "${1}" /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

if [ -n "${JOIN_TOKEN}" ]; then
    case "${JOIN_TOKEN}" in
        vpj1.*) ;;
        *) die "the join token is not in the expected format" ;;
    esac
    decoded="$(printf '%s' "${JOIN_TOKEN#vpj1.}" | base64 -d 2>/dev/null)" ||
        die "the join token could not be decoded"
    while IFS='=' read -r key value; do
        case "${key}" in
            api) CONTROL_PLANE_URL="${value}" ;;
            turn) TURN_REST_SECRET="${value}" ;;
            ctl) CONTROL_TOKEN="${value}" ;;
            *) ;;
        esac
    done <<EOF
${decoded}
EOF
    unset decoded
fi

if [ -n "${JOIN_TOKEN}" ] || [ "${KEEP_JOIN}" = "true" ]; then
    case "${CONTROL_PLANE_URL}" in
        https://*) ;;
        *) die "the join token does not carry an https control-plane address" ;;
    esac
    case "${CONTROL_PLANE_URL#https://}" in
        *[!A-Za-z0-9.:-]* | '') die "the control-plane address in the join token must be a bare origin" ;;
    esac
    [ "${#TURN_REST_SECRET}" -ge 16 ] || die "the join token carries no usable relay secret"
    [ "${#CONTROL_TOKEN}" -ge 16 ] || die "the join token carries no usable control token"
    case "${TURN_REST_SECRET}${CONTROL_TOKEN}" in
        *[!A-Za-z0-9._~+/=-]*) die "the join token carries secrets with unsupported characters" ;;
    esac
    MODE="joined"
    if [ "${KEEP_JOIN}" = "true" ]; then
        log "No join token given: keeping this node's existing link to ${CONTROL_PLANE_URL}"
    fi
else
    MODE="standalone"
fi

# ---------------------------------------------------------------------------------------------
# Host preparation
# ---------------------------------------------------------------------------------------------

detect_public_ip() {
    local resolved=""
    if command -v getent >/dev/null 2>&1; then
        resolved="$(getent ahostsv4 "${DOMAIN}" 2>/dev/null | head -n 1 | cut -d ' ' -f 1 || true)"
    fi
    local routed=""
    if command -v ip >/dev/null 2>&1; then
        routed="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1 || true)"
    fi
    if [ -n "${resolved}" ]; then
        if [ -n "${routed}" ] && [ "${resolved}" != "${routed}" ]; then
            warn "${DOMAIN} resolves to ${resolved} but this server's default route uses ${routed}; using ${resolved}. Pass --public-ip to override."
        fi
        PUBLIC_IP="${resolved}"
    elif [ -n "${routed}" ]; then
        warn "${DOMAIN} does not resolve yet; create its DNS record pointing at ${routed}. The certificate is obtained once it resolves."
        PUBLIC_IP="${routed}"
    else
        die "could not determine the public address; pass --public-ip"
    fi
}

if [ -z "${PUBLIC_IP}" ]; then
    detect_public_ip
fi
case "${PUBLIC_IP}" in
    *[!0-9a-fA-F.:]* | '') die "--public-ip must be an IP address" ;;
    10.* | 192.168.* | 127.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].*)
        warn "${PUBLIC_IP} is a private address. If this server sits behind NAT, pass its public address with --public-ip."
        ;;
esac

install_docker() {
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        return 0
    fi
    if [ "${SKIP_DOCKER_INSTALL}" = "true" ]; then
        die "Docker with the compose plugin is required"
    fi
    command -v curl >/dev/null 2>&1 || die "curl is required to install Docker"
    log "Installing Docker"
    curl -fsSL https://get.docker.com | sh
    if command -v systemctl >/dev/null 2>&1; then
        systemctl enable --now docker
    fi
    docker compose version >/dev/null 2>&1 || die "Docker was installed but the compose plugin is missing"
}

# Host-wide default so that every container created later, not only this stack, is capped.
configure_daemon_json() {
    local file="/etc/docker/daemon.json"
    local changed="false"
    if [ ! -s "${file}" ]; then
        mkdir -p /etc/docker
        cat >"${file}" <<EOF
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "${LOG_MAX_SIZE}",
    "max-file": "${LOG_MAX_FILE}",
    "compress": "true"
  }
}
EOF
        changed="true"
    elif grep -q '"log-opts"' "${file}"; then
        log "Docker already has host-wide log limits in ${file}; left unchanged"
    elif command -v python3 >/dev/null 2>&1; then
        cp -p "${file}" "${file}.bak-velpane"
        LOG_MAX_SIZE="${LOG_MAX_SIZE}" LOG_MAX_FILE="${LOG_MAX_FILE}" python3 - "${file}" <<'PY'
import json, os, sys

path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    data = json.load(handle)
data.setdefault("log-driver", "json-file")
if data["log-driver"] == "json-file":
    data["log-opts"] = {
        "max-size": os.environ["LOG_MAX_SIZE"],
        "max-file": os.environ["LOG_MAX_FILE"],
        "compress": "true",
    }
with open(path, "w", encoding="utf-8") as handle:
    json.dump(data, handle, indent=2)
    handle.write("\n")
PY
        changed="true"
    else
        warn "${file} exists and could not be merged automatically; add log-opts max-size and max-file by hand"
    fi

    if [ "${changed}" = "true" ]; then
        local running
        running="$(docker ps -q 2>/dev/null | wc -l | tr -d ' ')"
        if [ "${running}" = "0" ] || [ "${RESTART_DOCKER}" = "true" ]; then
            log "Restarting Docker to apply host-wide log limits"
            systemctl restart docker
        else
            warn "Host-wide log limits were written to ${file} but Docker was not restarted because ${running} container(s) are running. They apply to containers created after the next Docker restart (or pass --restart-docker). This stack is capped by its own compose settings either way."
        fi
    fi
}

# Larger socket buffers for high bit rate UDP forwarding; never lowers an existing value.
# The file name sorts after other "99-" files so that a later file cannot undo it at boot.
configure_sysctl() {
    local file="/etc/sysctl.d/99-zz-velpane-relay.conf"
    local legacy="/etc/sysctl.d/99-velpane-relay.conf"
    local lines=""
    local spec key want current
    for spec in \
        "net.core.rmem_max 33554432" \
        "net.core.wmem_max 33554432" \
        "net.core.rmem_default 4194304" \
        "net.core.wmem_default 4194304" \
        "net.core.netdev_max_backlog 16384"; do
        key="${spec% *}"
        want="${spec#* }"
        current="$(sysctl -n "${key}" 2>/dev/null || echo 0)"
        # An equal value is kept in the file: on a re-run it is most likely our own earlier setting.
        if [ "${current}" -le "${want}" ]; then
            lines="${lines}${key} = ${want}
"
        fi
    done
    # Keep the kernel's outgoing port range clear of the relay allocation range.
    local range low high previous=""
    range="$(sysctl -n net.ipv4.ip_local_port_range 2>/dev/null || echo "")"
    low="$(printf '%s' "${range}" | tr '\t' ' ' | cut -d ' ' -f 1)"
    high="$(printf '%s' "${range}" | tr '\t' ' ' | tr -s ' ' | cut -d ' ' -f 2)"
    if [ -n "${low}" ] && [ -n "${high}" ] && [ "${high}" -ge "${PORT_MIN}" ] && [ "${low}" -le "${PORT_MAX}" ] && [ "${PORT_MIN}" -gt 20000 ]; then
        lines="${lines}net.ipv4.ip_local_port_range = 10240 $((PORT_MIN - 1))
"
    else
        # No overlap now; if an earlier run moved the range, keep that line so it survives a reboot.
        previous="$(cat "${file}" "${legacy}" 2>/dev/null | grep '^net\.ipv4\.ip_local_port_range = [0-9]* [0-9]*$' | tail -n 1 || true)"
        if [ -n "${previous}" ]; then
            lines="${lines}${previous}
"
        fi
    fi
    if [ -z "${lines}" ]; then
        rm -f "${legacy}"
        log "Kernel network parameters already sufficient"
        return 0
    fi
    printf '# Written by the velpane-relay installer\n%s' "${lines}" >"${file}"
    rm -f "${legacy}"
    sysctl -q -p "${file}" || warn "could not apply ${file}; it takes effect at the next boot"
    log "Kernel network parameters written to ${file}"
}

open_firewall() {
    local tcp_ports=""
    if [ -z "${SNI_PROXY_CIDR}" ]; then
        tcp_ports="${HTTPS_PORT}"
        if [ "${HTTP_PORT}" != "0" ]; then
            tcp_ports="${tcp_ports} ${HTTP_PORT}"
        fi
    fi
    local port
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
        log "Opening relay ports in ufw"
        ufw allow 3478/udp >/dev/null
        ufw allow "${PORT_MIN}:${PORT_MAX}/udp" >/dev/null
        for port in ${tcp_ports}; do
            ufw allow "${port}/tcp" >/dev/null
        done
        if [ -n "${SNI_PROXY_CIDR}" ]; then
            ufw allow from "${SNI_PROXY_CIDR}" to any port "${HTTPS_PORT}" proto tcp >/dev/null
        fi
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        log "Opening relay ports in firewalld"
        firewall-cmd --quiet --permanent --add-port=3478/udp
        firewall-cmd --quiet --permanent --add-port="${PORT_MIN}-${PORT_MAX}/udp"
        for port in ${tcp_ports}; do
            firewall-cmd --quiet --permanent --add-port="${port}/tcp"
        done
        firewall-cmd --quiet --reload
    else
        log "No active ufw or firewalld found; if a cloud firewall protects this server, open 3478/udp, ${PORT_MIN}-${PORT_MAX}/udp and ${PUBLIC_HTTPS_PORT}/tcp there"
    fi
}

# ---------------------------------------------------------------------------------------------
# Render the stack
# ---------------------------------------------------------------------------------------------

render_files() {
    umask 077
    mkdir -p "${INSTALL_DIR}/edge/dynamic/sites" "${INSTALL_DIR}/edge/acme"
    chmod 755 "${INSTALL_DIR}" "${INSTALL_DIR}/edge" "${INSTALL_DIR}/edge/dynamic" "${INSTALL_DIR}/edge/dynamic/sites"
    chmod 700 "${INSTALL_DIR}/edge/acme"

    # Keep the static secret of a standalone node across re-runs so paired clients stay valid.
    if [ "${MODE}" = "standalone" ]; then
        if [ -f "${INSTALL_DIR}/relay.env" ]; then
            STATIC_SECRET="$(sed -n 's/^VELPANE_RELAY_SECRET=//p' "${INSTALL_DIR}/relay.env" | head -n 1)"
        fi
        if [ -z "${STATIC_SECRET}" ]; then
            STATIC_SECRET="$(random_hex 24)"
        fi
    fi

    {
        printf '# Written by the velpane-relay installer (version %s). Holds secrets: keep mode 0600.\n' "${SCRIPT_VERSION}"
        printf 'VELPANE_PUBLIC_DOMAIN=%s\n' "${DOMAIN}"
        printf 'VELPANE_PUBLIC_PORT=%s\n' "${PUBLIC_HTTPS_PORT}"
        printf 'VELPANE_RELAY_PUBLIC_IP=%s\n' "${PUBLIC_IP}"
        printf 'VELPANE_REGION=%s\n' "${REGION}"
        printf 'VELPANE_UDP_BIND=0.0.0.0:3478\n'
        printf 'VELPANE_TCP_BIND=127.0.0.1:%s\n' "${RELAY_TCP_PORT}"
        printf 'VELPANE_INTERNAL_BIND=127.0.0.1:%s\n' "${INTERNAL_PORT}"
        printf 'VELPANE_RELAY_PORT_MIN=%s\n' "${PORT_MIN}"
        printf 'VELPANE_RELAY_PORT_MAX=%s\n' "${PORT_MAX}"
        # TLS is terminated by the edge, which hands over the client address with PROXY protocol v2.
        printf 'VELPANE_AUTO_TLS=true\n'
        printf 'VELPANE_ACCEPT_PROXY_V2=true\n'
        printf 'VELPANE_TRUSTED_PROXY_IPS=127.0.0.1\n'
        if [ "${MODE}" = "joined" ]; then
            printf 'VELPANE_PRODUCTION_MODE=true\n'
            printf 'VELPANE_TURN_REST_SECRET=%s\n' "${TURN_REST_SECRET}"
            printf 'VELPANE_CONTROL_TOKEN=%s\n' "${CONTROL_TOKEN}"
            printf 'VELPANE_USAGE_REPORT_URL=http://127.0.0.1:%s/internal/v1/usage-batch\n' "${UPLINK_PORT}"
        else
            printf 'VELPANE_RELAY_SECRET=%s\n' "${STATIC_SECRET}"
        fi
    } >"${INSTALL_DIR}/relay.env"
    chmod 600 "${INSTALL_DIR}/relay.env"

    umask 022
    cat >"${INSTALL_DIR}/docker-compose.yml" <<EOF
# Written by the velpane-relay installer (version ${SCRIPT_VERSION}). Re-run the installer to change it.
name: velpane-relay

x-logging: &default-logging
  driver: json-file
  options:
    max-size: "${LOG_MAX_SIZE}"
    max-file: "${LOG_MAX_FILE}"
    compress: "true"

services:
  relay:
    image: ${RELAY_IMAGE}
    container_name: velpane-relay
    restart: unless-stopped
    network_mode: host
    env_file:
      - ./relay.env
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ulimits:
      nofile:
        soft: 1048576
        hard: 1048576
    stop_grace_period: 30s
    logging: *default-logging

  edge:
    image: ${EDGE_IMAGE}
    container_name: velpane-relay-edge
    restart: unless-stopped
    network_mode: host
    volumes:
      - ./edge/traefik.yml:/etc/traefik/traefik.yml:ro
      - ./edge/dynamic:/etc/traefik/dynamic:ro
      - ./edge/acme:/acme
    read_only: true
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    security_opt:
      - no-new-privileges:true
    logging: *default-logging
EOF

    {
        printf '# Written by the velpane-relay installer (version %s).\n' "${SCRIPT_VERSION}"
        printf 'global:\n  checkNewVersion: false\n  sendAnonymousUsage: false\n\n'
        printf 'log:\n  level: INFO\n\n'
        printf 'entryPoints:\n'
        if [ "${HTTP_PORT}" != "0" ]; then
            printf '  web:\n    address: ":%s"\n' "${HTTP_PORT}"
            printf '    http:\n      redirections:\n        entryPoint:\n          to: ":%s"\n          scheme: https\n' "${PUBLIC_HTTPS_PORT}"
        fi
        printf '  websecure:\n    address: ":%s"\n' "${HTTPS_PORT}"
        if [ -n "${SNI_PROXY_CIDR}" ]; then
            printf '    proxyProtocol:\n      trustedIPs:\n        - "%s"\n' "${SNI_PROXY_CIDR}"
        fi
        if [ "${MODE}" = "joined" ]; then
            printf '  uplink:\n    address: "127.0.0.1:%s"\n' "${UPLINK_PORT}"
        fi
        printf '\nproviders:\n  file:\n    directory: /etc/traefik/dynamic\n    watch: true\n\n'
        printf 'certificatesResolvers:\n  le:\n    acme:\n'
        if [ -n "${ACME_EMAIL}" ]; then
            printf '      email: "%s"\n' "${ACME_EMAIL}"
        fi
        printf '      storage: /acme/acme.json\n      tlsChallenge: {}\n'
    } >"${INSTALL_DIR}/edge/traefik.yml"

    cat >"${INSTALL_DIR}/edge/dynamic/relay.yml" <<EOF
# TURN over TLS: terminate TLS for the relay hostname and hand the stream to the relay.
tcp:
  routers:
    velpane-relay:
      entryPoints:
        - websecure
      rule: "HostSNI(\`${DOMAIN}\`)"
      service: velpane-relay
      tls:
        certResolver: le
  services:
    velpane-relay:
      loadBalancer:
        serversTransport: velpane-relay-proxy-v2
        servers:
          - address: "127.0.0.1:${RELAY_TCP_PORT}"
  serversTransports:
    velpane-relay-proxy-v2:
      proxyProtocol:
        version: 2
EOF

    if [ "${MODE}" = "joined" ]; then
        cat >"${INSTALL_DIR}/edge/dynamic/uplink.yml" <<EOF
# Usage reports: the relay posts to this loopback listener, the edge forwards them over HTTPS.
http:
  routers:
    velpane-uplink:
      entryPoints:
        - uplink
      rule: "Path(\`/internal/v1/usage-batch\`)"
      middlewares:
        - velpane-uplink-plain-body
      service: velpane-control-plane
  middlewares:
    # Ask the control plane for an uncompressed body. Otherwise the edge negotiates gzip with the
    # upstream, decompresses it and has to answer with chunked framing.
    velpane-uplink-plain-body:
      headers:
        customRequestHeaders:
          Accept-Encoding: identity
  services:
    velpane-control-plane:
      loadBalancer:
        passHostHeader: false
        servers:
          - url: "${CONTROL_PLANE_URL}"
EOF
    else
        rm -f "${INSTALL_DIR}/edge/dynamic/uplink.yml"
    fi

    if [ ! -f "${INSTALL_DIR}/edge/dynamic/sites/README.txt" ]; then
        cat >"${INSTALL_DIR}/edge/dynamic/sites/README.txt" <<'EOF'
Drop extra routing files (*.yml) here to serve other HTTPS sites from the same port as the relay.
They are picked up without a restart and survive re-running the installer. Example:

http:
  routers:
    media:
      entryPoints: [websecure]
      rule: "Host(`media.example.com`)"
      service: media
      tls:
        certResolver: le
  services:
    media:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:8096"
EOF
    fi
}

compose() {
    docker compose --project-directory "${INSTALL_DIR}" -f "${INSTALL_DIR}/docker-compose.yml" "$@"
}

http_get() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsS --max-time 5 "${1}"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 5 -O - "${1}"
    else
        return 1
    fi
}

wait_for_health() {
    local attempt=0
    while [ "${attempt}" -lt 30 ]; do
        if http_get "http://127.0.0.1:${INTERNAL_PORT}/healthz" >/dev/null 2>&1; then
            return 0
        fi
        attempt=$((attempt + 1))
        sleep 1
    done
    return 1
}

print_summary() {
    printf '\n'
    log "Relay node is up"
    printf '  domain   %s (%s)\n' "${DOMAIN}" "${PUBLIC_IP}"
    printf '  region   %s\n' "${REGION}"
    printf '  files    %s\n' "${INSTALL_DIR}"
    printf '  logs     docker logs velpane-relay   |   docker logs velpane-relay-edge\n'
    printf '  health   http://127.0.0.1:%s/healthz (loopback only)\n' "${INTERNAL_PORT}"
    printf '\n'
    if [ "${MODE}" = "joined" ]; then
        printf 'Register this region with the control plane (one line):\n\n'
        printf '  {"region":"%s","udp_uri":"turn:%s:3478?transport=udp","turns_tcp443_uri":"turns:%s:%s?transport=tcp"}\n\n' \
            "${REGION}" "${DOMAIN}" "${DOMAIN}" "${PUBLIC_HTTPS_PORT}"
    else
        printf 'Standalone mode. Paste this connection string into the client and host settings:\n\n'
        printf '  velpane-relay://%s:%s?secret=%s\n\n' "${DOMAIN}" "${PUBLIC_HTTPS_PORT}" "${STATIC_SECRET}"
    fi
    if [ -n "${SNI_PROXY_CIDR}" ]; then
        printf 'This node sits behind an SNI gateway. Route TLS for %s to port %s on this host\n' "${DOMAIN}" "${HTTPS_PORT}"
        printf 'with the PROXY protocol enabled; see deploy/README.md for an nginx stream example.\n'
        printf 'The certificate is requested when the edge starts. If the gateway rule was added after\n'
        printf 'this script ran, request it again with:\n\n'
        printf '  docker compose -f %s/docker-compose.yml restart edge\n\n' "${INSTALL_DIR}"
    else
        printf 'The certificate for %s is requested automatically once the DNS record points here.\n' "${DOMAIN}"
    fi
}

# ---------------------------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------------------------

if [ "${RENDER_ONLY}" = "true" ]; then
    render_files
    log "Files rendered to ${INSTALL_DIR}; nothing was started"
    exit 0
fi

install_docker
if [ "${SKIP_DAEMON_JSON}" = "false" ]; then
    configure_daemon_json
fi
if [ "${SKIP_SYSCTL}" = "false" ]; then
    configure_sysctl
fi
render_files
if [ "${SKIP_FIREWALL}" = "false" ]; then
    open_firewall
fi

if [ "${NO_PULL}" = "false" ]; then
    log "Pulling images"
    compose pull
fi
log "Starting the stack"
compose up -d --remove-orphans

if wait_for_health; then
    print_summary
else
    warn "the relay did not report healthy within 30 seconds"
    compose ps || true
    docker logs --tail 40 velpane-relay || true
    exit 1
fi
