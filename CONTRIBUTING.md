# Contributing to `velpane-relay`

Thank you for contributing to `velpane-relay`! Every deployment—whether self-hosted on a personal server, deployed inside an air-gapped enterprise network, or operated in multi-region cloud clusters—runs the exact same Apache-2.0 open-source binary from this repository.

By participating in this project, you agree to abide by our [Code of Conduct](./CODE_OF_CONDUCT.md).

## Engineering Principles & Red Lines

1. **Zero-Knowledge Invariant**: Never inspect, log, persist, or branch on relayed user payload contents.
2. **Memory Safety**: `#![forbid(unsafe_code)]` is enforced across the entire crate. No `unsafe` blocks are permitted.
3. **No Panics in Library Code**: `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic` are denied across all library modules. Use typed `thiserror` error enums and handle every network input defensively.
4. **Secret Hygiene**: All secrets and tokens must use `Zeroize` / `ZeroizeOnDrop`, redact `Debug` and `Display` implementations, and compare MACs or bearer tokens in constant time (`subtle::ConstantTimeEq`).
5. **Fast-Path Discipline**: Packet forwarding (`recv -> wait-free sharded lookup -> atomic byte counter -> lock-free token bucket -> send`) must perform zero heap allocations, acquire zero blocking locks, and emit zero logs.
6. **Permissive Dependencies Only**: Dependencies must pass `cargo deny check`. Copyleft or source-available licenses (`GPL`, `AGPL`, `LGPL`, `SSPL`) are strictly forbidden.
7. **Repository Hygiene**: All documentation, comments, commit messages, and test fixtures must be written in English. Never commit real credentials, internal infrastructure hostnames, or proprietary commercial data. Use RFC 2606 / RFC 5737 reserved examples (`relay.example.com`, `198.51.100.10`, `127.0.0.1`).

## Local Verification Workflow

Before opening a Pull Request, run the verification suite locally:

```bash
./scripts/dev.sh check
```

```bash
./scripts/dev.sh test
```

```bash
./scripts/dev.sh e2e
```

Or invoke Cargo directly:

```bash
cargo fmt --check
```

```bash
cargo clippy --all-targets -- -D warnings
```

```bash
cargo test
```

## Testing Standards

- Time-dependent logic (credential expiration, allocation lifetimes, permissions, token-bucket refill, and 10-second usage batches) must accept a `Clock` implementation and be tested deterministically with `TestClock`—never rely on wall-clock sleeps in unit tests.
- Security-critical parsers (`auth`, `uri`, `stun`) must have at least as many negative test cases as positive test cases.
- Every bug fix must begin with a failing regression test that reproduces the issue.

## Commit Message Format

Use Conventional Commits in English:

```text
feat(turn): enforce constant-time MAC check on ChannelBind refresh

Explain why the change was made and note any protocol or performance impact.
```

## License

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `velpane-relay` shall be licensed under the [Apache License, Version 2.0](./LICENSE), without any additional terms or conditions.
