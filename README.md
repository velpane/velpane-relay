# `velpane-relay`

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)

**`velpane-relay`** is a zero-knowledge, sub-millisecond STUN and RFC 8656 TURN encrypted ciphertext relay written in 100% safe Rust (`#![forbid(unsafe_code)]`).

Self-hosted personal deployments, air-gapped enterprise clusters, and multi-region cloud relay nodes all run the exact same open-source binary built from this repository (`ghcr.io/velpane/relay`).

---

## Core Architecture & Guarantees

- **Zero-Knowledge Untrusted Transport**: Forwards opaque end-to-end encrypted frames (Noise XX + RFC 9605 SFrame) without ever holding session keys, device identity private keys, or inspecting application payloads.
- **Wait-Free Sub-Millisecond Fast Path (`< 1 ms` P99)**:
  `recv -> wait-free sharded allocation lookup -> atomic byte counter -> lock-free token-bucket soft-throttle -> send`. Zero heap allocations, zero blocking locks, zero payload inspection, and zero logging on the packet forwarding path.
- **RFC 8656 TURN + Dual UDP & TCP 443 Fallback**:
  Supports STUN `Binding`, `Allocate`, `Refresh`, `CreatePermission`, `ChannelBind`, `Send`/`Data` indications, and fast-path `ChannelData` (`0x4000..=0x7FFF`) over both UDP (`3478/udp`) and stream-framed TCP fallback (`443/tcp`).
- **Dual Authentication Modes**:
  - **Self-Hosted Static Token Mode**: Authenticate with a single static `VELPANE_RELAY_SECRET` printed as a one-line pasteable URI at startup (`velpane-relay://<host>:<port>?secret=<token>`).
  - **Stateless `draft-uberti-behave-turn-rest` Mode**: Locally verifies temporary 12-hour HMAC-SHA256 credentials (`username = "<expiry_unix>:<billing_entity_id>"`) in constant time with zero database lookups.
- **Selective 2 Mbps Video Soft-Throttling**: When an entity is flagged over quota via the control API or usage reporter sync, video channels are smoothly shaped to `2 Mbps` via a lock-free atomic token bucket without dropping the connection, while interactive channels (audio, terminal PTY, input, and approvals) remain completely unthrottled. A client that cannot tag its channels, such as a browser, carries everything on one untagged channel; it gets 150 % of the video limit and a one-second burst, so sound and input still fit next to video that its sender already shapes.
- **Low-Overhead RTT Probe Responder**: Responds to STUN Binding and comprehension-optional `VELPANE-RTT-PROBE` (`0x8056`) probes with microsecond server receive/transmit timestamps and node drain/load telemetry so dual peers can pick the region minimizing `RTT_host + RTT_client`.
- **Instant Entity Revocation (`< 100 ms`) & Graceful Drain (`SIGUSR1`)**:
  Internal authenticated control endpoint (`POST /internal/v1/revoke`) atomically trips the entity kill-switch and closes all active UDP and TCP allocations in under `100 ms`. Sending `SIGUSR1` enters drain mode, rejecting new allocations while preserving active sessions.
- **Auditable Terminal & Agent Hooks (`./hooks/`)**:
  Includes the open-source shell (`zsh`, `bash`, `fish`, `ps1`) and Coding Agent (`Claude Code`, `ACP`, `Codex`, `agy`, `Kimi`, `Pi`) hook scripts installed by `velpane hooks install`, enforcing `<= 4096`-byte C0/Bidi-sanitized `OSC 7501` beacons and `0600` local IPC authentication with zero `argv` token leakage. See [`hooks/README.md`](./hooks/README.md).

---

## 30-Second Self-Hosted Quick Start

Start a private zero-knowledge relay with a single container command. The image runs as an unprivileged user, so the quick start keeps both listeners on the unprivileged TURN port `3478`:

```bash
docker run -d --name velpane-relay --restart unless-stopped --network host \
  -e VELPANE_PUBLIC_DOMAIN=relay.example.com \
  -e VELPANE_RELAY_SECRET="replace-with-32-char-random-secret" \
  -e VELPANE_TCP_BIND=0.0.0.0:3478 \
  ghcr.io/velpane/relay:latest
```

Open `3478/udp`, `3478/tcp`, and the UDP ports used for relay allocations in your firewall. Allocations use the operating system's ephemeral port range unless you pin a range with `VELPANE_RELAY_PORT_MIN` and `VELPANE_RELAY_PORT_MAX`.

On startup, `velpane-relay` prints a single pasteable connection string to standard output (`docker logs velpane-relay`):

```text
velpane-relay://relay.example.com:3478?secret=replace-with-32-char-random-secret
```

Paste this string into **Settings -> Network & Self-Hosted Relay** in your client and host. The client splits out the TURN endpoint and secret, verifies round-trip latency, and enables zero-knowledge relay fallback.

### One-command node install

For a server that should run the relay with TLS on port 443, automatic certificates and capped container logs, use the installer instead of the manual steps below: see [`deploy/README.md`](./deploy/README.md).

### TLS on port 443 (`turns://`)

Networks that only allow outbound HTTPS need the TCP fallback on port 443 wrapped in TLS. Relayed payloads are already end-to-end encrypted; TLS here only makes the connection look like ordinary HTTPS to firewalls. There are two supported ways to get it.

**1. Let the relay terminate TLS.** Mount a certificate chain and private key for your domain. The key file must be a regular file with mode `0600`.

```bash
docker run -d --name velpane-relay --restart unless-stopped --network host \
  --user 0:0 --cap-drop ALL --cap-add NET_BIND_SERVICE \
  -v /etc/letsencrypt/live/relay.example.com/fullchain.pem:/tls/fullchain.pem:ro \
  -v /etc/letsencrypt/live/relay.example.com/privkey.pem:/tls/privkey.pem:ro \
  -e VELPANE_PUBLIC_DOMAIN=relay.example.com \
  -e VELPANE_RELAY_SECRET="replace-with-32-char-random-secret" \
  -e VELPANE_TLS_CERT_PEM=/tls/fullchain.pem \
  -e VELPANE_TLS_KEY_PEM=/tls/privkey.pem \
  ghcr.io/velpane/relay:latest
```

Binding port 443 on the host network needs the `NET_BIND_SERVICE` capability, which is why this variant runs as UID 0 with every other capability dropped. To stay on the default unprivileged user instead, set `VELPANE_TCP_BIND=0.0.0.0:8443` and `VELPANE_PUBLIC_PORT=443`, then redirect host port 443 to 8443 with your firewall. The relay reads the certificate at startup, so restart the container after each renewal. The relay does not obtain or renew certificates itself.

The startup connection string then reads `velpane-relay://relay.example.com:443?secret=...`, and clients connect with `turns://relay.example.com:443`.

**2. Terminate TLS in front of the relay.** Put an L4 load balancer or reverse proxy (for example HAProxy or a cloud network load balancer) on port 443, forward the decrypted TCP stream to the relay, and set `VELPANE_AUTO_TLS=true` so the connection string advertises TLS. To keep real client addresses, enable PROXY protocol v2 on the proxy and set `VELPANE_ACCEPT_PROXY_V2=true` plus `VELPANE_TRUSTED_PROXY_IPS`.

`VELPANE_AUTO_TLS` only changes what the relay advertises. It does not make the relay speak TLS; without a certificate or an upstream terminator, leave it unset.

---

## Configuration Reference

All settings can be supplied via CLI flags, environment variables, or an optional TOML configuration file (`--config /etc/velpane/relay.toml`).

| Environment Variable | Default | Description |
| --- | --- | --- |
| `VELPANE_UDP_BIND` | `0.0.0.0:3478` | UDP listener socket address for STUN/TURN |
| `VELPANE_TCP_BIND` | `0.0.0.0:443` | TCP fallback listener socket address for STUN/TURN |
| `VELPANE_INTERNAL_BIND` | `127.0.0.1:9090` | Internal-only HTTP listener for `/healthz`, `/metrics`, and `/internal/v1/*` |
| `VELPANE_PUBLIC_DOMAIN` | `127.0.0.1` | Public hostname or IP advertised in the startup connection string |
| `VELPANE_PUBLIC_PORT` | `443` when TLS is in use, else the UDP port | Public port advertised in the startup connection string |
| `VELPANE_RELAY_PUBLIC_IP` | Listener IP (`127.0.0.1` if unspecified) | Public IPv4/IPv6 address returned in `XOR-RELAYED-ADDRESS` |
| `VELPANE_RELAY_PORT_MIN` / `VELPANE_RELAY_PORT_MAX` | OS ephemeral range | UDP port range used for relay allocations (set both) |
| `VELPANE_ALLOW_PRIVATE_PEERS` | `false` | Allow RFC1918/ULA private peer IPs on enterprise LAN relays (loopback/IMDS/broadcast/multicast stay blocked) |
| `VELPANE_RELAY_SECRET` | — | Static shared secret for self-hosted mode (`>= 16` bytes) |
| `VELPANE_TURN_REST_SECRET` | — | HMAC-SHA256 shared secret for stateless 12-hour `turn-rest` credentials |
| `VELPANE_CONTROL_TOKEN` | — | Bearer token protecting `POST /internal/v1/revoke` and `POST /internal/v1/quota` |
| `VELPANE_REALM` | `velpane-relay` | STUN/TURN authentication realm |
| `VELPANE_REGION` | `self-hosted` | Region tag reported in RTT probes, Prometheus metrics, and usage batches |
| `VELPANE_TLS_CERT_PEM` | — | Certificate chain PEM file. Together with `VELPANE_TLS_KEY_PEM`, the relay terminates TLS on the TCP listener |
| `VELPANE_TLS_KEY_PEM` | — | Private key PEM file (PKCS#8, PKCS#1, or SEC1; mode `0600`, not a symlink) matching the certificate |
| `VELPANE_AUTO_TLS` | `false` | Declare that an upstream L4 proxy terminates TLS, so the connection string advertises `turns://`. Does not enable TLS in the relay |
| `VELPANE_ACCEPT_PROXY_V2` | `false` | Accept PROXY protocol v2 preambles on the TCP listener from trusted upstream proxies |
| `VELPANE_TRUSTED_PROXY_IPS` | — | Comma-separated upstream proxy IPs allowed to send PROXY protocol v2 preambles |
| `VELPANE_USAGE_REPORT_URL` | — | Optional internal HTTP endpoint receiving 10-second usage delta batches |
| `VELPANE_VIDEO_THROTTLE_BPS` | `2000000` | Soft-throttle bit rate (`2 Mbps`) applied to over-quota video channels; untagged channels get 150 % of it |

---

## Internal Observability & Control Endpoints

Bound exclusively to `VELPANE_INTERNAL_BIND` (`127.0.0.1:9090` by default):

- `GET /healthz`: Returns JSON health status (`ok` or `draining`), active allocation count, uptime, and semantic version metadata.
- `GET /metrics`: Exposes Prometheus metrics:
  - `velpane_relay_forward_ms` (histogram of per-packet relay forwarding latency)
  - `velpane_relay_active_allocations` (gauge)
  - `velpane_relay_relayed_bytes_total{direction="ingress|egress"}` (counter)
  - `velpane_relay_relayed_packets_total` (counter)
  - `velpane_relay_dropped_packets_total{reason="throttle|unpermitted|malformed|revoked|auth_failed|unexpected_tls_on_plain_tcp|proxy_protocol_rejected|allocate_rate_limited|tls_handshake_failed"}` (counter)
  - `velpane_relay_revocations_total` & `velpane_relay_revocation_duration_ms`
  - `velpane_relay_rtt_probes_total`
  - `velpane_relay_draining`
- `POST /internal/v1/revoke` (`Authorization: Bearer <VELPANE_CONTROL_TOKEN>`):
  ```json
  { "billing_entity_id": "ent_01JEXAMPLE", "reason": "member_revoked", "credentials_through_unix": 1800043200 }
  ```
  Closes all active allocations for `billing_entity_id` in `< 100 ms`. With `credentials_through_unix`, only credentials that expire at or before that time are refused, so an entity that is entitled again keeps working with newly issued ones. Without it, every credential of the entity is refused until the relay restarts.
- `POST /internal/v1/quota` (`Authorization: Bearer <VELPANE_CONTROL_TOKEN>`):
  ```json
  { "billing_entity_id": "ent_01JEXAMPLE", "over_quota": true }
  ```
  Enables or clears the `2 Mbps` token-bucket soft-throttle for `billing_entity_id`.

---

## Linux Kernel UDP Tuning (High-Throughput 4K120)

For production Linux hosts forwarding high-frame-rate media streams, increase kernel socket buffers in `/etc/sysctl.d/99-velpane-relay.conf`:

```ini
net.core.rmem_max = 26214400
net.core.wmem_max = 26214400
net.core.rmem_default = 4194304
net.core.wmem_default = 4194304
net.core.netdev_max_backlog = 16384
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
```

---

## Building & Testing from Source

The toolchain is pinned in `rust-toolchain.toml`; `rustup` installs it on first use.

```bash
./scripts/dev.sh check   # format, Clippy, hook syntax, hygiene and license audit
./scripts/dev.sh test    # unit, property and integration tests
./scripts/dev.sh e2e     # loopback end-to-end relay flow
```

## Releases

Pushing a `vX.Y.Z` tag that matches the version in `Cargo.toml` runs `.github/workflows/release.yml`. It re-runs the checks and tests, builds the image for `linux/amd64` and `linux/arm64`, pushes `ghcr.io/velpane/relay:X.Y.Z`, `:X.Y`, and `:latest`, and publishes a GitHub release with the matching `CHANGELOG.md` section.

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
