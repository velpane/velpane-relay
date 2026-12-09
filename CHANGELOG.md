# Changelog

All notable changes to `velpane-relay` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-09

### Added

- Apache-2.0 open-source zero-knowledge STUN and RFC 8656 TURN relay server (`velpane-relay`).
- Dual-listener transport supporting UDP (`3478/udp`) and TCP 443 (`443/tcp`) stream-framed fallback.
- Full STUN Binding, comprehension-optional low-overhead RTT probe responder, and RFC 8656 TURN methods (`Allocate`, `Refresh`, `CreatePermission`, `ChannelBind`, `Send`/`Data` indications, and fast-path `ChannelData` `0x4000..=0x7FFF`).
- Stateless `draft-uberti-behave-turn-rest` 12-hour temporary credential verification (`<expiry_unix>:<billing_entity_id>`, HMAC-SHA256) alongside self-hosted static secret token mode.
- Wait-free sharded fast-path forwarding table (`ArcSwap`), atomic byte metering, and lock-free single-word atomic token-bucket `2 Mbps` video soft-throttling that leaves interactive traffic unthrottled.
- Authenticated internal control API (`POST /internal/v1/revoke` tearing down entity allocations in `< 100 ms`, `POST /internal/v1/quota`), `/healthz`, Prometheus `/metrics`, `SIGUSR1` graceful drain mode, and 10-second asynchronous usage batch reporting hook.
- Pasteable one-line startup connection string (`velpane-relay://<host>:<port>?secret=<token>`) and strict validator/splitter.
- Multi-stage distroless `Dockerfile`, `docker-compose.yml`, `cargo-deny` policy, and CI pipeline.
