# Changelog

All notable changes to `velpane-relay` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `POST /internal/v1/revoke` accepts `credentials_through_unix`, and the usage batch response accepts `revoked_credentials_through_unix`. They limit a revocation to the credentials issued so far.

### Changed

- Over quota, a channel bound without `VELPANE-TRAFFIC-CLASS` is no longer treated as pure video. It carries sound, input and terminals too, so it is limited to 150 % of the video rate with a one-second burst.

### Fixed

- An entity that was revoked and later entitled again could not allocate until the relay restarted.

## [0.1.0] - 2026-12-12

First public release.

### Added

- Apache-2.0 open-source zero-knowledge STUN and RFC 8656 TURN relay server (`velpane-relay`).
- Dual-listener transport supporting UDP (`3478/udp`) and TCP 443 (`443/tcp`) stream-framed fallback.
- Full STUN Binding, comprehension-optional low-overhead RTT probe responder, and RFC 8656 TURN methods (`Allocate`, `Refresh`, `CreatePermission`, `ChannelBind`, `Send`/`Data` indications, and fast-path `ChannelData` `0x4000..=0x7FFF`).
- Stateless `draft-uberti-behave-turn-rest` 12-hour temporary credential verification (`<expiry_unix>:<billing_entity_id>`, HMAC-SHA256) alongside self-hosted static secret token mode.
- Wait-free sharded fast-path forwarding table (`ArcSwap`), atomic byte metering, and lock-free single-word atomic token-bucket `2 Mbps` video soft-throttling that leaves interactive traffic unthrottled.
- Authenticated internal control API (`POST /internal/v1/revoke` tearing down entity allocations in `< 100 ms`, `POST /internal/v1/quota`), `/healthz`, Prometheus `/metrics`, `SIGUSR1` graceful drain mode, and 10-second asynchronous usage batch reporting hook.
- Pasteable one-line startup connection string (`velpane-relay://<host>:<port>?secret=<token>`) and strict validator/splitter.
- Multi-stage distroless `Dockerfile`, `docker-compose.yml`, `cargo-deny` policy, and CI pipeline.
- TLS termination on the TCP listener. With `VELPANE_TLS_CERT_PEM` and `VELPANE_TLS_KEY_PEM` set, the relay completes a TLS 1.2/1.3 handshake and serves stream-framed TURN inside it (`turns://`). A trusted PROXY protocol v2 preamble is read before the handshake. Failed handshakes are counted as `velpane_relay_dropped_packets_total{reason="tls_handshake_failed"}`.
- Release workflow that publishes `ghcr.io/velpane/relay` for `linux/amd64` and `linux/arm64` and a GitHub release when a `vX.Y.Z` tag is pushed.
- Container smoke test (`scripts/container-smoke.sh`) that starts the image the way the README quick start does; it runs in CI and after each release.
- `rust-toolchain.toml` pinning the toolchain used by CI and local builds.
- One-command node installer (`deploy/install.sh`, documented in `deploy/README.md`). It installs Docker when missing, caps container logs, starts the relay together with a TLS edge that obtains its own certificate and passes client addresses on with PROXY protocol v2, and can join a control plane with a single token. It also runs behind an existing SNI gateway.

### Changed

Compared with the initial source import of 2026-12-09:

- The startup connection string advertises TLS only when the relay terminates TLS itself or `VELPANE_AUTO_TLS` declares an upstream terminator. A plaintext listener on port 443 is no longer advertised as `turns://`.
- `VELPANE_AUTO_TLS` is documented as what it is: a declaration that an upstream proxy terminates TLS. It never made the relay speak TLS.
- The container image is now a statically linked binary on `distroless/static`, which brings it under the 25 MB budget.
- The README quick start and `docker-compose.yml` use the unprivileged port `3478` for TCP. The previous defaults asked a non-root container to bind port 443 on the host network, which fails with `Permission denied`.
- `scripts/dev.sh` resolves dependencies with `--locked` instead of `--offline`, so it works on a fresh checkout.

### Fixed

- Build failure on current stable toolchains caused by the deprecated `AtomicU64::fetch_update`, and unused-import errors on Windows.
- Flaky negative tests that treated a connection reset as a failure when the relay closed a socket with unread bytes.
- Usage reports sent through a proxy lost the quota and revocation directives in the response. The reporter now asks for an uncompressed body, reads `Transfer-Encoding: chunked` responses, and logs a warning when a response body cannot be read instead of treating it as empty.
