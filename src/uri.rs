//! `SPEC-20` pasteable relay connection string parser, validator, and startup banner formatter (`F6-05`).
//!
//! Canonical one-line connection string printed on relay startup:
//! `velpane-relay://<host>:<port>?secret=<token>`
//!
//! Also supports the `SPEC-20` two-field split representation:
//! `turns://<host>:443` (or `turn://<host>:3478`) + `<secret>`.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::UriError;
use crate::secret::SecretToken;

/// Canonical URI scheme for pasteable relay connection strings.
pub const VELPANE_RELAY_SCHEME: &str = "velpane-relay://";

/// Maximum permitted length of a connection URI in bytes.
pub const MAX_CONNECTION_URI_LEN: usize = 512;

/// Validated self-hosted relay endpoint and shared secret matching `SPEC-20`.
#[derive(Clone, PartialEq, Eq)]
pub struct RelayConnectionUri {
    host: String,
    is_ipv6: bool,
    port: u16,
    tls: bool,
    secret: SecretToken,
}

impl RelayConnectionUri {
    /// Constructs a validated relay connection URI from components.
    pub fn new(host: &str, port: u16, tls: bool, secret: SecretToken) -> Result<Self, UriError> {
        if port == 0 {
            return Err(UriError::InvalidPort);
        }
        let (canonical_host, is_ipv6) = validate_and_normalize_host(host)?;
        Ok(Self {
            host: canonical_host,
            is_ipv6,
            port,
            tls,
            secret,
        })
    }

    /// Parses and strictly validates a `velpane-relay://<host>:<port>?secret=<token>` URI.
    pub fn parse(input: &str) -> Result<Self, UriError> {
        Self::parse_with_mode(input, false)
    }

    /// Parses a `SPEC-20` connection string while optionally rejecting `dev-` prefixed secrets.
    pub fn parse_with_mode(input: &str, reject_dev_prefix: bool) -> Result<Self, UriError> {
        if input.is_empty() {
            return Err(UriError::Empty);
        }
        if input.len() > MAX_CONNECTION_URI_LEN {
            return Err(UriError::TooLong {
                max: MAX_CONNECTION_URI_LEN,
            });
        }
        if input
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || !b.is_ascii())
        {
            return Err(UriError::WhitespaceOrControl);
        }
        if input.contains('#') {
            return Err(UriError::FragmentNotAllowed);
        }

        let (rest, scheme_implies_tls) = if let Some(r) = input.strip_prefix(VELPANE_RELAY_SCHEME) {
            (r, false)
        } else if let Some(r) = input.strip_prefix("velpane-relays://") {
            (r, true)
        } else {
            return Err(UriError::UnsupportedScheme);
        };

        let (authority_and_path, query) = rest.split_once('?').ok_or(UriError::MissingSecret)?;

        if authority_and_path.contains('@') {
            return Err(UriError::UserInfoNotAllowed);
        }

        let authority = if let Some((auth, path)) = authority_and_path.split_once('/') {
            if !path.is_empty() {
                return Err(UriError::UnexpectedPath);
            }
            auth
        } else {
            authority_and_path
        };

        let (raw_host, port) = split_host_and_port(authority)?;
        let (canonical_host, is_ipv6) = validate_and_normalize_host(raw_host)?;

        let mut secret_raw: Option<String> = None;
        let mut tls_override: Option<bool> = None;

        if query.is_empty() {
            return Err(UriError::MissingSecret);
        }

        for pair in query.split('&') {
            if pair.is_empty() {
                return Err(UriError::UnknownQueryParam);
            }
            let (key, val) = pair.split_once('=').ok_or(UriError::UnknownQueryParam)?;
            match key {
                "secret" => {
                    if secret_raw.is_some() {
                        return Err(UriError::DuplicateQueryParam { param: "secret" });
                    }
                    let decoded = percent_decode_ascii(val)?;
                    secret_raw = Some(decoded);
                }
                "tls" => {
                    if tls_override.is_some() {
                        return Err(UriError::DuplicateQueryParam { param: "tls" });
                    }
                    let flag = match val {
                        "true" | "1" => true,
                        "false" | "0" => false,
                        _ => return Err(UriError::InvalidTlsFlag),
                    };
                    tls_override = Some(flag);
                }
                _ => return Err(UriError::UnknownQueryParam),
            }
        }

        let secret_str = secret_raw.ok_or(UriError::MissingSecret)?;
        let secret = SecretToken::from_str_checked(&secret_str, reject_dev_prefix)?;
        let tls = tls_override.unwrap_or(scheme_implies_tls || port == 443);

        Ok(Self {
            host: canonical_host,
            is_ipv6,
            port,
            tls,
            secret,
        })
    }

    /// Convenience helper for clipboard input that trims outer ASCII whitespace/newlines
    /// before invoking strict `SPEC-20` validation.
    pub fn parse_clipboard(clipboard_text: &str) -> Result<Self, UriError> {
        let trimmed = clipboard_text.trim_matches(|c: char| c.is_ascii_whitespace());
        Self::parse(trimmed)
    }

    /// Parses the two-field manual input form (`turns://host:443` or `turn://host:3478` + `secret`)
    /// supported by `SPEC-20` State A.
    pub fn from_split_fields(
        address: &str,
        secret_raw: &str,
        reject_dev_prefix: bool,
    ) -> Result<Self, UriError> {
        if address.is_empty() {
            return Err(UriError::Empty);
        }
        if address.len() > MAX_CONNECTION_URI_LEN {
            return Err(UriError::TooLong {
                max: MAX_CONNECTION_URI_LEN,
            });
        }
        if address
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || !b.is_ascii())
        {
            return Err(UriError::WhitespaceOrControl);
        }
        if address.contains('?') || address.contains('#') {
            return Err(UriError::UnexpectedPath);
        }

        let (authority_and_path, explicit_tls) = if let Some(r) = address.strip_prefix("turns://") {
            (r, Some(true))
        } else if let Some(r) = address.strip_prefix("turn://") {
            (r, Some(false))
        } else if let Some(r) = address.strip_prefix("turns:") {
            (r, Some(true))
        } else if let Some(r) = address.strip_prefix("turn:") {
            (r, Some(false))
        } else if address.contains("://") {
            return Err(UriError::UnsupportedScheme);
        } else {
            (address, None)
        };

        if authority_and_path.contains('@') {
            return Err(UriError::UserInfoNotAllowed);
        }
        let authority = if let Some((auth, path)) = authority_and_path.split_once('/') {
            if !path.is_empty() {
                return Err(UriError::UnexpectedPath);
            }
            auth
        } else {
            authority_and_path
        };

        let (raw_host, port) = split_host_and_port(authority)?;
        let (canonical_host, is_ipv6) = validate_and_normalize_host(raw_host)?;
        let secret = SecretToken::from_str_checked(secret_raw, reject_dev_prefix)?;
        let tls = explicit_tls.unwrap_or(port == 443);

        Ok(Self {
            host: canonical_host,
            is_ipv6,
            port,
            tls,
            secret,
        })
    }

    /// Normalized hostname or IP address without IPv6 brackets.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Validated TCP/UDP port (`1..=65535`).
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether `turns://` TLS transport is advertised for this endpoint.
    #[must_use]
    pub fn tls(&self) -> bool {
        self.tls
    }

    /// Reference to the validated zeroizing secret token.
    #[must_use]
    pub fn secret(&self) -> &SecretToken {
        &self.secret
    }

    /// Formats the split TURN address (`turns://<host>:<port>` or `turn://<host>:<port>`)
    /// displayed in `SPEC-20` Step 2 (`Address` field).
    #[must_use]
    pub fn turn_address(&self) -> String {
        let scheme = if self.tls { "turns" } else { "turn" };
        if self.is_ipv6 {
            format!("{scheme}://[{}]:{}", self.host, self.port)
        } else {
            format!("{scheme}://{}:{}", self.host, self.port)
        }
    }

    /// Formats the masked secret hint (`••••••••••••k9Qz`) displayed in `SPEC-20` Step 2.
    #[must_use]
    pub fn masked_secret_hint(&self) -> String {
        self.secret.masked_tail_hint()
    }

    /// Formats a log-safe redacted URI (`velpane-relay://<host>:<port>?secret=[REDACTED]`).
    #[must_use]
    pub fn to_redacted_uri(&self) -> String {
        let host_fmt = if self.is_ipv6 {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!(
            "{VELPANE_RELAY_SCHEME}{host_fmt}:{}?secret=[REDACTED]",
            self.port
        )
    }

    /// Explicitly formats the one-line pasteable URI containing the secret token.
    ///
    /// Call ONLY when printing the intentional startup console banner or in parser tests.
    #[must_use]
    pub fn to_pasteable_uri(&self) -> String {
        let host_fmt = if self.is_ipv6 {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let encoded_secret = percent_encode_secret(self.secret.expose_bytes());
        let tls_suffix = if self.tls && self.port != 443 {
            "&tls=true"
        } else if !self.tls && self.port == 443 {
            "&tls=false"
        } else {
            ""
        };
        format!(
            "{VELPANE_RELAY_SCHEME}{host_fmt}:{}?secret={encoded_secret}{tls_suffix}",
            self.port
        )
    }

    /// Formats the startup banner printed to stdout when a self-hosted relay starts.
    #[must_use]
    pub fn format_startup_banner(&self, version: &str, region: &str) -> String {
        format!(
            "velpane-relay v{version} ({region}) ready — Zero-Knowledge SFrame/TURN Relay\n\
             Paste this 1-line connection string into Velpane Settings -> Network & Self-Hosted Relay:\n\
             {}",
            self.to_pasteable_uri()
        )
    }
}

impl fmt::Debug for RelayConnectionUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayConnectionUri")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Display for RelayConnectionUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_redacted_uri())
    }
}

fn split_host_and_port(authority: &str) -> Result<(&str, u16), UriError> {
    if authority.is_empty() {
        return Err(UriError::InvalidHost);
    }
    let (host_part, port_part) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ipv6_str, remainder) = after_bracket.split_once(']').ok_or(UriError::InvalidHost)?;
        let port_str = remainder.strip_prefix(':').ok_or(UriError::InvalidPort)?;
        // Pass bracketed slice so validate_and_normalize_host knows it was bracketed IPv6.
        let bracketed_len = ipv6_str.len() + 2;
        (&authority[..bracketed_len], port_str)
    } else {
        let (h, p) = authority.rsplit_once(':').ok_or(UriError::InvalidPort)?;
        if h.contains(':') {
            // Unbracketed IPv6 literal in URI authority is invalid RFC 3986.
            return Err(UriError::InvalidHost);
        }
        (h, p)
    };

    if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UriError::InvalidPort);
    }
    let port: u16 = port_part.parse().map_err(|_| UriError::InvalidPort)?;
    if port == 0 {
        return Err(UriError::InvalidPort);
    }
    Ok((host_part, port))
}

fn validate_and_normalize_host(raw_host: &str) -> Result<(String, bool), UriError> {
    if raw_host.is_empty() {
        return Err(UriError::InvalidHost);
    }

    // Bracketed IPv6 literal (`[2001:db8::1]`) or bare IPv6 passed to `RelayConnectionUri::new`.
    if let Some(inner) = raw_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let addr: Ipv6Addr = inner.parse().map_err(|_| UriError::InvalidHost)?;
        if addr.is_unspecified() {
            return Err(UriError::UnspecifiedHostAddress);
        }
        return Ok((addr.to_string(), true));
    }

    if raw_host.contains(':') {
        let addr: Ipv6Addr = raw_host.parse().map_err(|_| UriError::InvalidHost)?;
        if addr.is_unspecified() {
            return Err(UriError::UnspecifiedHostAddress);
        }
        return Ok((addr.to_string(), true));
    }

    // If every label character is a digit or dot, it MUST be a valid IPv4 address.
    if raw_host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let addr: Ipv4Addr = raw_host.parse().map_err(|_| UriError::InvalidHost)?;
        if addr.is_unspecified() {
            return Err(UriError::UnspecifiedHostAddress);
        }
        return Ok((addr.to_string(), false));
    }

    // RFC 1123 domain validation.
    let trimmed = raw_host.strip_suffix('.').unwrap_or(raw_host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(UriError::InvalidHost);
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(UriError::InvalidHost);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(UriError::InvalidHost);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(UriError::InvalidHost);
        }
    }
    // Reject single-label all-numeric TLDs or malformed trailing numeric TLD.
    if let Some(last_label) = trimmed.rsplit('.').next()
        && last_label.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(UriError::InvalidHost);
    }

    Ok((trimmed.to_ascii_lowercase(), false))
}

fn percent_decode_ascii(encoded: &str) -> Result<String, UriError> {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(UriError::MalformedPercentEncoding);
            }
            let hi = hex_nibble(bytes[idx + 1]).ok_or(UriError::MalformedPercentEncoding)?;
            let lo = hex_nibble(bytes[idx + 2]).ok_or(UriError::MalformedPercentEncoding)?;
            out.push((hi << 4) | lo);
            idx += 3;
        } else {
            out.push(b);
            idx += 1;
        }
    }
    String::from_utf8(out).map_err(|_| UriError::MalformedPercentEncoding)
}

fn percent_encode_secret(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
