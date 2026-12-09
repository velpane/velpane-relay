## Summary

## Verification Evidence
- [ ] `cargo fmt --check` passed
- [ ] `cargo clippy --all-targets -- -D warnings` passed
- [ ] `cargo test` passed (negative tests >= positive tests for auth/parsers)
- [ ] `cargo deny check` passed (zero copyleft dependencies)
- [ ] Zero `unsafe` code, zero `unwrap()`/`expect()`/`panic!()` in library code
- [ ] Zero payload inspection, heap allocation, or blocking lock on the forwarding fast path
- [ ] 100% English docs/comments and zero internal domains, secrets, or commercial data
