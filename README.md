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
- **Selective 2 Mbps Video Soft-Throttling**: When an entity is flagged over quota via the control API or usage reporter sync, video channels are smoothly shaped to `2 Mbps` via a lock-free atomic token bucket without dropping the connection, while interactive channels (audio, terminal PTY, input, and approvals) remain completely unthrottled.
- **Low-Overhead RTT Probe Responder**: Responds to STUN Binding and comprehension-optional `VELPANE-RTT-PROBE` (`0x8056`) probes with microsecond server receive/transmit timestamps and node drain/load telemetry so dual peers can pick the region minimizing `RTT_host + RTT_client`.
- **Instant Entity Revocation (`< 100 ms`) & Graceful Drain (`SIGUSR1`)**:
  Internal authenticated control endpoint (`POST /internal/v1/revoke`) atomically trips the entity kill-switch and closes all active UDP and TCP allocations in under `100 ms`. Sending `SIGUSR1` enters drain mode, rejecting new allocations while preserving active sessions.
- **Auditable Terminal & Agent Hooks (`./hooks/`)**:
  Includes the open-source shell (`zsh`, `bash`, `fish`, `ps1`) and Coding Agent (`Claude Code`, `ACP`, `Codex`, `agy`, `Kimi`, `Pi`) hook scripts installed by `velpane hooks install`, enforcing `<= 4096`-byte C0/Bidi-sanitized `OSC 7501` beacons and `0600` local IPC authentication with zero `argv` token leakage. See [`hooks/README.md`](./hooks/README.md).

---

## 30-Second Self-Hosted Quick Start

Start a private zero-knowledge relay with a single container command:

```bash
docker run -d --name velpane-relay --restart unless-stopped --network host \
  -e VELPANE_PUBLIC_DOMAIN=relay.example.com \
  -e VELPANE_RELAY_SECRET="replace-with-32-char-random-secret" \
  -e VELPANE_AUTO_TLS=true \
  ghcr.io/velpane/relay:latest
```

On startup, `velpane-relay` prints a single pasteable connection string to standard output:

```text
velpane-relay://relay.example.com:443?secret=replace-with-32-char-random-secret
```

Paste this string into **Settings -> Network & Self-Hosted Relay** in your client and host. The client automatically splits out the TURN endpoint (`turns://relay.example.com:443` or `turn://relay.example.com:3478`) and secret, verifies round-trip latency, and enables zero-knowledge relay fallback.

---

## Configuration Reference

All settings can be supplied via CLI flags, environment variables, or an optional TOML configuration file (`--config /etc/velpane/relay.toml`).

| Environment Variable | Default | Description |
| --- | --- | --- |
| `VELPANE_UDP_BIND` | `0.0.0.0:3478` | UDP listener socket address for STUN/TURN |
| `VELPANE_TCP_BIND` | `0.0.0.0:443` | TCP fallback listener socket address for STUN/TURN |
| `VELPANE_INTERNAL_BIND` | `127.0.0.1:9090` | Internal-only HTTP listener for `/healthz`, `/metrics`, and `/internal/v1/*` |
| `VELPANE_PUBLIC_DOMAIN` | `127.0.0.1` | Public hostname or IP advertised in the startup connection string |
| `VELPANE_PUBLIC_PORT` | `443` (if `AUTO_TLS`) else UDP port | Public port advertised in the startup connection string |
| `VELPANE_RELAY_PUBLIC_IP` | Listener IP (`127.0.0.1` if unspecified) | Public IPv4/IPv6 address returned in `XOR-RELAYED-ADDRESS` |
| `VELPANE_ALLOW_PRIVATE_PEERS` | `false` | Allow RFC1918/ULA private peer IPs on enterprise LAN relays (loopback/IMDS/broadcast/multicast stay blocked) |
| `VELPANE_RELAY_SECRET` | — | Static shared secret for self-hosted mode (`>= 16` bytes) |
| `VELPANE_TURN_REST_SECRET` | — | HMAC-SHA256 shared secret for stateless 12-hour `turn-rest` credentials |
| `VELPANE_CONTROL_TOKEN` | — | Bearer token protecting `POST /internal/v1/revoke` and `POST /internal/v1/quota` |
| `VELPANE_REALM` | `velpane-relay` | STUN/TURN authentication realm |
| `VELPANE_REGION` | `self-hosted` | Region tag reported in RTT probes, Prometheus metrics, and usage batches |
| `VELPANE_AUTO_TLS` | `false` | Advertise `turns://` TLS port 443 in the generated connection string |
| `VELPANE_USAGE_REPORT_URL` | — | Optional internal HTTP endpoint receiving 10-second usage delta batches |
| `VELPANE_VIDEO_THROTTLE_BPS` | `2000000` | Soft-throttle bit rate (`2 Mbps`) applied to over-quota video channels |

---

## Internal Observability & Control Endpoints

Bound exclusively to `VELPANE_INTERNAL_BIND` (`127.0.0.1:9090` by default):

- `GET /healthz`: Returns JSON health status (`ok` or `draining`), active allocation count, uptime, and semantic version metadata.
- `GET /metrics`: Exposes Prometheus metrics:
  - `velpane_relay_forward_ms` (histogram of per-packet relay forwarding latency)
  - `velpane_relay_active_allocations` (gauge)
  - `velpane_relay_relayed_bytes_total{direction="ingress|egress"}` (counter)
  - `velpane_relay_relayed_packets_total` (counter)
  - `velpane_relay_dropped_packets_total{reason="throttle|unpermitted|malformed|revoked|auth_failed"}` (counter)
  - `velpane_relay_revocations_total` & `velpane_relay_revocation_duration_ms`
  - `velpane_relay_rtt_probes_total`
  - `velpane_relay_draining`
- `POST /internal/v1/revoke` (`Authorization: Bearer <VELPANE_CONTROL_TOKEN>`):
  ```json
  { "billing_entity_id": "ent_01JEXAMPLE", "reason": "member_revoked" }
  ```
  Closes all active allocations for `billing_entity_id` in `< 100 ms`.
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

```bash
./scripts/dev.sh check
```

```bash
./scripts/dev.sh test
```

```bash
./scripts/dev.sh e2e
```

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
