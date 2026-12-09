# Security Policy

## Zero-Knowledge Security Model

`velpane-relay` operates strictly inside the **Untrusted Transport Boundary**:

- **Zero plaintext exposure**: The relay forwards opaque, end-to-end encrypted ciphertext (Noise XX + RFC 9605 SFrame over RFC 8656 TURN). It never holds session keys, device identity private keys, or decryption material.
- **Zero payload inspection**: The fast-path forwarding loop never parses, logs, or inspects relayed application payloads.
- **Memory safety & secret hygiene**: `#![forbid(unsafe_code)]` is enforced crate-wide. All HMAC secrets and control tokens implement `Zeroize` / `ZeroizeOnDrop`, redact `Debug` and `Display` output, and verify authentication tags in constant time.
- **Stateless authentication & instant revocation**: Temporary credentials follow `draft-uberti-behave-turn-rest` with bounded lifetimes (up to 12 hours) and HMAC verification, supplemented by an authenticated internal revocation control endpoint that closes active allocations for a revoked entity in `< 100 ms`.

## Supported Versions

Security fixes are released for the latest stable minor release series:

| Version | Supported |
| --- | --- |
| `0.1.x` / latest `main` | Yes |
| Older pre-release snapshots | No |

## Reporting a Vulnerability

**Do NOT report security vulnerabilities in public GitHub Issues, Discussions, or Pull Requests.**

Please report suspected vulnerabilities privately through **GitHub Private Vulnerability Reporting**:

1. Navigate to <https://github.com/velpane/velpane-relay/security/advisories/new>.
2. Provide:
   - Affected version or commit SHA
   - Detailed reproduction steps or proof-of-concept test case
   - Potential impact assessment (for example: authentication bypass, denial of service, amplification, or information disclosure)

### Disclosure Timeline

- **Acknowledgement**: Within 48 hours of receipt.
- **Triage & remediation plan**: Within 5 business days.
- **Coordinated release**: Once a patch and regression test are verified, a signed release and container image are published prior to public advisory disclosure.
