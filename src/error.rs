//! Typed error definitions for `velpane-relay`.
//!
//! No error variant ever stores or formats secret tokens, HMAC keys, or user payload bytes.

use std::io;

/// Top-level library error returned by `velpane-relay`.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    /// Secret or token validation failed.
    #[error("secret error: {0}")]
    Secret(#[from] SecretError),

    /// Connection URI parsing or validation failed.
    #[error("connection uri error: {0}")]
    Uri(#[from] UriError),

    /// Authentication or credential verification failed.
    #[error("authentication error: {0}")]
    Auth(#[from] AuthError),

    /// STUN or RFC 8656 TURN wire framing error.
    #[error("wire framing error: {0}")]
    Frame(#[from] FrameError),

    /// Configuration validation or parsing failed.
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),

    /// Internal control plane operation failed.
    #[error("control endpoint error: {0}")]
    Control(#[from] ControlError),

    /// HAProxy PROXY Protocol v2 header parsing or upstream trust check failed.
    #[error("proxy protocol v2 error: {0}")]
    ProxyV2(#[from] ProxyV2Error),

    /// Underlying network or OS I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
}

/// Errors raised when constructing or validating secret material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    /// Secret is shorter than the minimum 16-byte security floor.
    #[error("secret must be at least {min} bytes (got {actual})")]
    TooShort {
        /// Minimum required byte length.
        min: usize,
        /// Provided byte length.
        actual: usize,
    },

    /// Secret exceeds the maximum bounded buffer length.
    #[error("secret must not exceed {max} bytes (got {actual})")]
    TooLong {
        /// Maximum allowed byte length.
        max: usize,
        /// Provided byte length.
        actual: usize,
    },

    /// Secret contains ASCII whitespace or control characters.
    #[error("secret contains disallowed whitespace or control characters")]
    InvalidCharacters,

    /// Development-prefixed secret (`dev-`) was rejected in production mode.
    #[error("development-prefixed secret ('dev-') is rejected in production mode")]
    DevSecretRejectedInProduction,
}

/// Errors raised when parsing or validating a `SPEC-20` relay connection string.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UriError {
    /// Input string is empty.
    #[error("connection string cannot be empty")]
    Empty,

    /// Input string exceeds the 512-byte safety cap.
    #[error("connection string exceeds maximum length of {max} bytes")]
    TooLong {
        /// Maximum permitted URI byte length.
        max: usize,
    },

    /// Input contains whitespace or ASCII control characters.
    #[error("connection string contains whitespace or control characters")]
    WhitespaceOrControl,

    /// URI scheme is missing or unsupported.
    #[error("unsupported or missing URI scheme")]
    UnsupportedScheme,

    /// Embedded `user:pass@` userinfo is forbidden in `SPEC-20` URIs.
    #[error("embedded userinfo ('user@host') is not permitted")]
    UserInfoNotAllowed,

    /// Unexpected URL path segment was present.
    #[error("unexpected URL path segment")]
    UnexpectedPath,

    /// URL fragment (`#...`) is not permitted.
    #[error("URL fragments ('#...') are not permitted")]
    FragmentNotAllowed,

    /// Hostname or IP literal is missing or invalid.
    #[error("invalid or missing host in relay address")]
    InvalidHost,

    /// Unspecified wildcard bind addresses (`0.0.0.0` or `::`) cannot be client targets.
    #[error("unspecified wildcard address cannot be used as a client relay endpoint")]
    UnspecifiedHostAddress,

    /// Port number is missing, zero, or out of `1..=65535`.
    #[error("missing or invalid TCP/UDP port (must be 1..=65535)")]
    InvalidPort,

    /// Query parameter `secret` is missing.
    #[error("missing required 'secret' query parameter")]
    MissingSecret,

    /// Query parameter appeared more than once.
    #[error("duplicate query parameter '{param}'")]
    DuplicateQueryParam {
        /// Parameter key that was duplicated.
        param: &'static str,
    },

    /// Unknown query parameter key was supplied.
    #[error("unsupported query parameter")]
    UnknownQueryParam,

    /// Malformed percent-encoding or non-UTF-8 byte sequence in query parameter.
    #[error("malformed percent-encoding in query parameter")]
    MalformedPercentEncoding,

    /// Invalid boolean value for `tls` query parameter.
    #[error("invalid 'tls' query value (expected 'true' or 'false')")]
    InvalidTlsFlag,

    /// Secret value inside the URI failed validation.
    #[error("invalid relay secret: {0}")]
    InvalidSecret(#[from] SecretError),
}

/// Errors raised during TURN/STUN authentication and credential verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// Required authentication attributes (`USERNAME`, `REALM`, `NONCE`, `MESSAGE-INTEGRITY`) are absent.
    #[error("missing authentication attributes")]
    MissingCredentials,

    /// Supplied `REALM` does not match this relay node's configured realm.
    #[error("realm mismatch")]
    RealmMismatch,

    /// Supplied `NONCE` is malformed or failed constant-time signature verification.
    #[error("invalid nonce")]
    InvalidNonce,

    /// Supplied `NONCE` has rotated outside the active freshness window (`438 Stale Nonce`).
    #[error("stale nonce")]
    StaleNonce,

    /// `USERNAME` does not conform to `<expiry_unix>:<billing_entity_id>` syntax.
    #[error("malformed username format")]
    MalformedUsername,

    /// Free tier accounts are never permitted to allocate official relay sessions.
    #[error("free tier credentials are not eligible for relay allocation")]
    FreeTierNotPermitted,

    /// Temporary credential timestamp has expired.
    #[error("temporary credential expired")]
    CredentialExpired,

    /// Temporary credential expiry exceeds the maximum 12-hour TTL policy.
    #[error("temporary credential exceeds maximum allowed 12-hour lifetime")]
    CredentialTtlExceeded,

    /// Billing entity has been administratively revoked.
    #[error("billing entity has been revoked")]
    EntityRevoked,

    /// Constant-time HMAC / `MESSAGE-INTEGRITY` verification failed.
    #[error("credential signature verification failed")]
    SignatureMismatch,
}

/// Errors raised when decoding or encoding STUN / RFC 8656 TURN wire packets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// Packet is shorter than the minimum header requirement.
    #[error("packet truncated (need at least {needed} bytes, got {actual})")]
    Truncated {
        /// Minimum required bytes.
        needed: usize,
        /// Actual buffer length.
        actual: usize,
    },

    /// Packet exceeds the maximum allowed wire frame size.
    #[error("frame length {length} exceeds maximum allowed {max}")]
    Oversized {
        /// Declared or actual frame length.
        length: usize,
        /// Maximum permitted length.
        max: usize,
    },

    /// First two bits do not match STUN (`0b00`) or ChannelData (`0b01`).
    #[error("invalid multiplexer header bits: 0x{first_byte:02x}")]
    InvalidMuxBits {
        /// Leading byte of the packet.
        first_byte: u8,
    },

    /// STUN body length is not padded to a 4-byte boundary.
    #[error("STUN message length {length} is not a multiple of 4")]
    UnalignedStunLength {
        /// Declared STUN body length.
        length: usize,
    },

    /// STUN magic cookie does not equal `0x2112A442`.
    #[error("invalid STUN magic cookie")]
    InvalidMagicCookie,

    /// STUN attribute header or value overflows the declared message body.
    #[error("malformed STUN attribute bounds")]
    MalformedAttribute,

    /// `FINGERPRINT` CRC-32 validation failed.
    #[error("STUN FINGERPRINT CRC-32 mismatch")]
    InvalidFingerprint,

    /// Unsupported address family in `XOR-*-ADDRESS` attribute.
    #[error("unsupported address family 0x{family:02x}")]
    UnsupportedAddressFamily {
        /// Raw STUN address family byte.
        family: u8,
    },

    /// Channel number is outside the valid `0x4000..=0x7FFF` TURN ChannelData range.
    #[error("channel number 0x{channel:04x} outside valid range 0x4000..=0x7FFF")]
    InvalidChannelNumber {
        /// Decoded channel number.
        channel: u16,
    },

    /// Required TURN attribute was missing from request.
    #[error("missing required TURN attribute 0x{attr_type:04x}")]
    MissingAttribute {
        /// STUN/TURN attribute type code.
        attr_type: u16,
    },

    /// Output scratch buffer was too small for encoding.
    #[error("output buffer capacity insufficient")]
    BufferTooSmall,
}

/// Errors raised when validating server configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// Neither a static secret nor a `turn-rest` secret was configured.
    #[error("at least one of VELPANE_RELAY_SECRET or VELPANE_TURN_REST_SECRET must be configured")]
    MissingAuthSecret,

    /// Internal observability/control bind address is exposed to a non-local interface without explicit opt-in.
    #[error(
        "internal bind address '{bind}' must be loopback/private unless allow_nonlocal_internal is enabled"
    )]
    ExposedInternalBind {
        /// Configured bind socket string.
        bind: String,
    },

    /// Invalid port pool or throttle parameter.
    #[error("invalid configuration parameter: {reason}")]
    InvalidParameter {
        /// Human-readable validation failure description.
        reason: &'static str,
    },

    /// TOML file parsing failed.
    #[error("failed to parse configuration TOML: {message}")]
    TomlParse {
        /// Parser error message without secret values.
        message: String,
    },

    /// Invalid TLS certificate or private key file configuration.
    #[error("invalid TLS PEM configuration: {reason}")]
    InvalidTlsConfig {
        /// Human-readable TLS file or permission validation failure description.
        reason: &'static str,
    },

    /// Secret validation failed.
    #[error("secret configuration invalid: {0}")]
    Secret(#[from] SecretError),

    /// URI generation failed due to invalid public domain or port.
    #[error("invalid public relay advertisement: {0}")]
    Uri(#[from] UriError),
}

/// Errors raised by internal control operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ControlError {
    /// Control endpoint token is not configured on this node.
    #[error("control API is disabled (no control token configured)")]
    ControlDisabled,

    /// Bearer token missing or failed constant-time verification.
    #[error("unauthorized control request")]
    Unauthorized,

    /// Supplied `billing_entity_id` is empty or contains invalid characters.
    #[error("invalid billing_entity_id")]
    InvalidEntityId,
}

/// Errors raised when parsing or verifying an HAProxy PROXY Protocol v2 header.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyV2Error {
    /// Upstream TCP peer IP is not a trusted private/loopback or allowlisted L4 proxy.
    #[error("untrusted PROXY protocol v2 upstream IP {upstream_ip}")]
    UntrustedUpstream {
        /// Direct TCP peer IP that attempted to send a PROXY v2 header.
        upstream_ip: std::net::IpAddr,
    },

    /// Raw TLS Handshake / `ClientHello` record (`0x16 0x03 ...`) arrived on an unencrypted TCP listener.
    #[error("unexpected raw TLS record received on plain TCP listener")]
    UnexpectedTlsRecord,

    /// Header or payload was truncated before the declared byte count.
    #[error("truncated PROXY protocol v2 header (need {needed} bytes, got {actual})")]
    Truncated {
        /// Expected byte count.
        needed: usize,
        /// Actual bytes received.
        actual: usize,
    },

    /// 12-byte magic signature did not match `\r\n\r\n\0\r\nQUIT\n`.
    #[error("invalid PROXY protocol v2 binary signature")]
    InvalidSignature,

    /// Protocol version nibble was not `0x2`.
    #[error("unsupported PROXY protocol version {version}")]
    UnsupportedVersion {
        /// Parsed 4-bit version nibble.
        version: u8,
    },

    /// Command nibble was neither `0x0` (`LOCAL`) nor `0x1` (`PROXY`).
    #[error("unsupported PROXY protocol v2 command 0x{command:x}")]
    UnsupportedCommand {
        /// Parsed 4-bit command nibble.
        command: u8,
    },

    /// Declared payload length exceeded `MAX_PROXY_V2_PAYLOAD_LEN`.
    #[error("PROXY protocol v2 payload length {length} exceeds maximum {max}")]
    PayloadTooLarge {
        /// Declared payload length.
        length: usize,
        /// Maximum permitted payload length.
        max: usize,
    },

    /// Unsupported address family or transport protocol combination.
    #[error("unsupported PROXY protocol v2 family/protocol byte 0x{fam_proto:02x}")]
    UnsupportedFamilyOrProtocol {
        /// Raw `fam_proto` header byte.
        fam_proto: u8,
    },

    /// Payload length was shorter than required for the address family.
    #[error("invalid PROXY protocol v2 address block length {length} for 0x{fam_proto:02x}")]
    InvalidAddressLength {
        /// Raw `fam_proto` header byte.
        fam_proto: u8,
        /// Declared payload length.
        length: usize,
    },

    /// Relayed client IP or port was unspecified, multicast, broadcast, or zero.
    #[error("invalid relayed client address in PROXY protocol v2 header")]
    InvalidClientAddress,

    /// Trailing Type-Length-Value extension block was truncated or overflowed the header length.
    #[error("malformed TLV vector in PROXY protocol v2 header")]
    MalformedTlv,
}
