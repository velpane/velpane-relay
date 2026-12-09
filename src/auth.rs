//! Stateless `draft-uberti-behave-turn-rest` 12-hour temporary credential verification
//! and self-hosted static token authentication (`M1-D01`, `F6-04`, `F6-05`).
//!
//! All secret buffers implement `Zeroize`, never appear in `Debug`/`Display` or logs,
//! and verify MAC digests in constant time (`subtle::ConstantTimeEq`).

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hmac::{Hmac, Mac};
use md5::{Digest as _, Md5};
use sha1::Sha1;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::error::AuthError;
use crate::secret::SecretToken;

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

/// Default maximum allowed lifetime for `draft-uberti-behave-turn-rest` temporary credentials (12 hours).
pub const DEFAULT_MAX_CREDENTIAL_TTL_SECS: u64 = 12 * 3600;

/// Small clock-skew grace window (60 seconds) when checking upper TTL bounds.
pub const MAX_CLOCK_SKEW_SECS: u64 = 60;

/// Maximum permitted length of a `billing_entity_id` or static username.
pub const MAX_ENTITY_ID_LEN: usize = 128;

/// Stateless nonce rotation bucket duration in seconds (5 minutes).
const NONCE_BUCKET_SECS: u64 = 300;

/// Number of past nonce buckets accepted as fresh (30 minutes total).
const NONCE_FRESH_BUCKETS: u64 = 6;

/// Number of past nonce buckets recognized as stale (`438 Stale Nonce`) rather than forged.
const NONCE_RECOGNIZED_STALE_BUCKETS: u64 = 48;

/// Billing entity identifier applied to self-hosted static-token sessions.
pub const SELF_HOSTED_ENTITY_ID: &str = "self-hosted";

/// Parsed claims extracted from a `draft-uberti-behave-turn-rest` `USERNAME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnRestClaims {
    /// Unix epoch timestamp after which the temporary credential expires.
    pub expiry_unix: u64,
    /// Stable billing entity identifier (`user_id` or `org_id`) used for metering and revocation.
    pub billing_entity_id: String,
    /// Optional subscription tier suffix (`pro`, `team`, `enterprise`); `free` is always rejected.
    pub tier: Option<String>,
}

/// Configured authentication mode for a `velpane-relay` node.
#[derive(Debug, Clone)]
pub enum AuthMode {
    /// Official / enterprise stateless `draft-uberti-behave-turn-rest` HMAC-SHA256 temporary credentials.
    TurnRest {
        /// Shared HMAC-SHA256 secret synchronized with the control plane.
        secret: SecretToken,
        /// Maximum permitted credential TTL in seconds (default `43_200` = 12 hours).
        max_ttl_secs: u64,
    },
    /// Self-hosted static secret token mode (`VELPANE_RELAY_SECRET`).
    StaticToken {
        /// Static shared secret printed in the `velpane-relay://` startup URI.
        secret: SecretToken,
    },
    /// Dual mode accepting either 12-hour `turn-rest` credentials or a static self-hosted token.
    Dual {
        /// Shared HMAC-SHA256 secret for `turn-rest` credentials.
        turn_rest_secret: SecretToken,
        /// Static shared secret token.
        static_secret: SecretToken,
        /// Maximum permitted `turn-rest` credential TTL in seconds.
        max_ttl_secs: u64,
    },
}

/// Verified principal returned upon successful TURN request authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPrincipal {
    /// Billing entity identifier (`billing_entity_id` or `self-hosted`).
    pub billing_entity_id: String,
    /// Absolute Unix expiry timestamp if authenticated via `turn-rest` temporary credentials.
    pub credential_expiry_unix: Option<u64>,
}

/// Derived STUN long-term credential keys (zeroized on drop) used to sign TURN responses.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct StunIntegrityKeys {
    md5_key: [u8; 16],
    sha256_key: [u8; 32],
}

impl std::fmt::Debug for StunIntegrityKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StunIntegrityKeys([REDACTED])")
    }
}

impl StunIntegrityKeys {
    /// Derives both RFC 5389 (`MD5(username:realm:password)`) and RFC 8489
    /// (`SHA256(username:realm:password)`) long-term integrity keys.
    #[must_use]
    pub fn derive(username: &str, realm: &str, password: &[u8]) -> Self {
        let mut md5 = Md5::new();
        md5.update(username.as_bytes());
        md5.update(b":");
        md5.update(realm.as_bytes());
        md5.update(b":");
        md5.update(password);
        let md5_digest = md5.finalize();
        let mut md5_key = [0u8; 16];
        md5_key.copy_from_slice(&md5_digest);

        let mut sha = Sha256::new();
        sha.update(username.as_bytes());
        sha.update(b":");
        sha.update(realm.as_bytes());
        sha.update(b":");
        sha.update(password);
        let sha_digest = sha.finalize();
        let mut sha256_key = [0u8; 32];
        sha256_key.copy_from_slice(&sha_digest);

        Self {
            md5_key,
            sha256_key,
        }
    }

    /// Computes the 20-byte RFC 5389 `MESSAGE-INTEGRITY` HMAC-SHA1 tag over `message_prefix`.
    #[must_use]
    pub fn compute_hmac_sha1(&self, message_prefix: &[u8]) -> [u8; 20] {
        // Key length 16 is always valid for HMAC-SHA1.
        let mut mac = match HmacSha1::new_from_slice(&self.md5_key) {
            Ok(m) => m,
            Err(_) => return [0u8; 20],
        };
        mac.update(message_prefix);
        let result = mac.finalize().into_bytes();
        let mut out = [0u8; 20];
        out.copy_from_slice(&result);
        out
    }

    /// Verifies a 20-byte RFC 5389 `MESSAGE-INTEGRITY` tag in constant time.
    #[must_use]
    pub fn verify_hmac_sha1(&self, message_prefix: &[u8], candidate_tag: &[u8]) -> bool {
        if candidate_tag.len() != 20 {
            return false;
        }
        let expected = Zeroizing::new(self.compute_hmac_sha1(message_prefix));
        bool::from(expected.as_slice().ct_eq(candidate_tag))
    }

    /// Computes the 32-byte RFC 8489 `MESSAGE-INTEGRITY-SHA256` HMAC-SHA256 tag over `message_prefix`.
    #[must_use]
    pub fn compute_hmac_sha256(&self, message_prefix: &[u8]) -> [u8; 32] {
        let mut mac = match HmacSha256::new_from_slice(&self.sha256_key) {
            Ok(m) => m,
            Err(_) => return [0u8; 32],
        };
        mac.update(message_prefix);
        let result = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        out
    }

    /// Verifies a 32-byte RFC 8489 `MESSAGE-INTEGRITY-SHA256` tag in constant time.
    #[must_use]
    pub fn verify_hmac_sha256(&self, message_prefix: &[u8], candidate_tag: &[u8]) -> bool {
        if candidate_tag.len() != 32 {
            return false;
        }
        let expected = Zeroizing::new(self.compute_hmac_sha256(message_prefix));
        bool::from(expected.as_slice().ct_eq(candidate_tag))
    }
}

/// Derives the `draft-uberti-behave-turn-rest` temporary password
/// `Base64(HMAC-SHA256(shared_secret, username))` inside a zeroizing string buffer.
#[must_use]
pub fn derive_turn_rest_password(shared_secret: &SecretToken, username: &str) -> Zeroizing<String> {
    let tag = hmac_sha256_bytes(shared_secret.expose_bytes(), username.as_bytes());
    Zeroizing::new(BASE64_STANDARD.encode(tag.as_slice()))
}

/// Parses and validates the syntax of a `draft-uberti-behave-turn-rest` `USERNAME`
/// (`<expiry_unix>:<billing_entity_id>` or `<expiry_unix>:<billing_entity_id>:<tier>`).
pub fn parse_turn_rest_username(username: &str) -> Result<TurnRestClaims, AuthError> {
    if username.is_empty() || username.len() > 192 {
        return Err(AuthError::MalformedUsername);
    }

    let mut parts = username.split(':');
    let expiry_part = parts.next().ok_or(AuthError::MalformedUsername)?;
    let entity_part = parts.next().ok_or(AuthError::MalformedUsername)?;
    let tier_part = parts.next();
    if parts.next().is_some() {
        return Err(AuthError::MalformedUsername);
    }

    if expiry_part.is_empty()
        || (expiry_part.len() > 1 && expiry_part.starts_with('0'))
        || !expiry_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(AuthError::MalformedUsername);
    }
    let expiry_unix: u64 = expiry_part
        .parse()
        .map_err(|_| AuthError::MalformedUsername)?;

    if !is_valid_entity_id(entity_part) {
        return Err(AuthError::MalformedUsername);
    }

    let tier = if let Some(t) = tier_part {
        if t.is_empty()
            || t.len() > 32
            || !t
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(AuthError::MalformedUsername);
        }
        if t.eq_ignore_ascii_case("free") {
            return Err(AuthError::FreeTierNotPermitted);
        }
        Some(t.to_ascii_lowercase())
    } else {
        None
    };

    Ok(TurnRestClaims {
        expiry_unix,
        billing_entity_id: entity_part.to_owned(),
        tier,
    })
}

/// Validates whether `entity_id` is a safe, bounded billing entity identifier (`1..=128` chars).
#[must_use]
pub fn is_valid_entity_id(entity_id: &str) -> bool {
    !entity_id.is_empty()
        && entity_id.len() <= MAX_ENTITY_ID_LEN
        && entity_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Stateless TURN authenticator handling `turn-rest` 12-hour HMAC-SHA256 credentials,
/// static self-hosted tokens, and HMAC-signed stateless nonces.
#[derive(Debug, Clone)]
pub struct RelayAuthenticator {
    realm: String,
    mode: AuthMode,
    nonce_key: SecretToken,
    clock: Arc<dyn Clock>,
}

impl RelayAuthenticator {
    /// Creates a new stateless TURN authenticator.
    #[must_use]
    pub fn new(realm: impl Into<String>, mode: AuthMode, clock: Arc<dyn Clock>) -> Self {
        let seed_bytes = match &mode {
            AuthMode::TurnRest { secret, .. } => secret.expose_bytes(),
            AuthMode::StaticToken { secret } => secret.expose_bytes(),
            AuthMode::Dual {
                turn_rest_secret, ..
            } => turn_rest_secret.expose_bytes(),
        };
        let derived_nonce = hmac_sha256_bytes(seed_bytes, b"velpane-relay-stateless-nonce-v1");
        let nonce_key = SecretToken::from_fixed_32(&derived_nonce);

        Self {
            realm: realm.into(),
            mode,
            nonce_key,
            clock,
        }
    }

    /// Configured STUN/TURN `REALM`.
    #[must_use]
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// Issues a stateless time-bucketed, HMAC-signed STUN `NONCE`.
    #[must_use]
    pub fn issue_nonce(&self) -> String {
        let bucket = self.clock.now_unix_secs() / NONCE_BUCKET_SECS;
        self.format_nonce_for_bucket(bucket)
    }

    fn format_nonce_for_bucket(&self, bucket: u64) -> String {
        let bucket_bytes = bucket.to_be_bytes();
        let tag = hmac_sha256_bytes(self.nonce_key.expose_bytes(), &bucket_bytes);
        let mut out = String::with_capacity(16 + 1 + 32);
        push_hex(&mut out, &bucket_bytes);
        out.push('.');
        // 16 bytes (128 bits) of HMAC-SHA256 tag keeps STUN NONCE compact and unforgeable.
        push_hex(&mut out, &tag[..16]);
        out
    }

    /// Verifies a stateless STUN `NONCE` in constant time against the active freshness window.
    pub fn verify_nonce(&self, nonce: &str) -> Result<(), AuthError> {
        if nonce.len() != 49 {
            return Err(AuthError::InvalidNonce);
        }
        let (bucket_hex, sig_hex) = nonce.split_once('.').ok_or(AuthError::InvalidNonce)?;
        if bucket_hex.len() != 16 || sig_hex.len() != 32 {
            return Err(AuthError::InvalidNonce);
        }

        let mut bucket_bytes = [0u8; 8];
        decode_hex_exact(bucket_hex, &mut bucket_bytes).ok_or(AuthError::InvalidNonce)?;
        let mut candidate_sig = [0u8; 16];
        decode_hex_exact(sig_hex, &mut candidate_sig).ok_or(AuthError::InvalidNonce)?;

        let expected_tag = hmac_sha256_bytes(self.nonce_key.expose_bytes(), &bucket_bytes);
        if !bool::from(expected_tag[..16].ct_eq(&candidate_sig)) {
            return Err(AuthError::InvalidNonce);
        }

        let bucket = u64::from_be_bytes(bucket_bytes);
        let current_bucket = self.clock.now_unix_secs() / NONCE_BUCKET_SECS;

        // Allow +1 bucket for slight clock skew, reject far-future forged buckets.
        if bucket > current_bucket.saturating_add(1) {
            return Err(AuthError::InvalidNonce);
        }

        let age_buckets = current_bucket.saturating_sub(bucket);
        if age_buckets > NONCE_FRESH_BUCKETS {
            if age_buckets <= NONCE_RECOGNIZED_STALE_BUCKETS {
                return Err(AuthError::StaleNonce);
            }
            return Err(AuthError::InvalidNonce);
        }

        Ok(())
    }

    /// Directly verifies a `(username, password)` pair in constant time.
    ///
    /// Used for REST/unit credential validation as well as internal key resolution.
    pub fn verify_direct_password(
        &self,
        username: &str,
        candidate_password: &str,
    ) -> Result<VerifiedPrincipal, AuthError> {
        if username.is_empty() || candidate_password.is_empty() {
            return Err(AuthError::MissingCredentials);
        }

        match &self.mode {
            AuthMode::TurnRest {
                secret,
                max_ttl_secs,
            } => self.verify_turn_rest_direct(secret, *max_ttl_secs, username, candidate_password),
            AuthMode::StaticToken { secret } => {
                self.verify_static_direct(secret, username, candidate_password)
            }
            AuthMode::Dual {
                turn_rest_secret,
                static_secret,
                max_ttl_secs,
            } => {
                if username.contains(':') {
                    self.verify_turn_rest_direct(
                        turn_rest_secret,
                        *max_ttl_secs,
                        username,
                        candidate_password,
                    )
                } else {
                    self.verify_static_direct(static_secret, username, candidate_password)
                }
            }
        }
    }

    fn verify_turn_rest_direct(
        &self,
        secret: &SecretToken,
        max_ttl_secs: u64,
        username: &str,
        candidate_password: &str,
    ) -> Result<VerifiedPrincipal, AuthError> {
        let claims = parse_turn_rest_username(username)?;
        let expected = derive_turn_rest_password(secret, username);
        let sig_ok = hash_ct_eq(expected.as_bytes(), candidate_password.as_bytes());
        if !sig_ok {
            return Err(AuthError::SignatureMismatch);
        }
        self.validate_claims_window(&claims, max_ttl_secs)?;
        Ok(VerifiedPrincipal {
            billing_entity_id: claims.billing_entity_id,
            credential_expiry_unix: Some(claims.expiry_unix),
        })
    }

    fn verify_static_direct(
        &self,
        secret: &SecretToken,
        username: &str,
        candidate_password: &str,
    ) -> Result<VerifiedPrincipal, AuthError> {
        if !is_valid_entity_id(username) {
            return Err(AuthError::MalformedUsername);
        }
        if !secret.ct_eq_bytes(candidate_password.as_bytes()) {
            return Err(AuthError::SignatureMismatch);
        }
        Ok(VerifiedPrincipal {
            billing_entity_id: SELF_HOSTED_ENTITY_ID.to_owned(),
            credential_expiry_unix: None,
        })
    }

    fn validate_claims_window(
        &self,
        claims: &TurnRestClaims,
        max_ttl_secs: u64,
    ) -> Result<(), AuthError> {
        let now = self.clock.now_unix_secs();
        if claims.expiry_unix <= now {
            return Err(AuthError::CredentialExpired);
        }
        let upper_bound = now
            .saturating_add(max_ttl_secs)
            .saturating_add(MAX_CLOCK_SKEW_SECS);
        if claims.expiry_unix > upper_bound {
            return Err(AuthError::CredentialTtlExceeded);
        }
        Ok(())
    }

    /// Resolves the expected STUN long-term integrity keys and principal for an incoming TURN
    /// message after validating `REALM`, `NONCE`, and `USERNAME` claims/TTL.
    pub fn resolve_stun_keys(
        &self,
        username: &str,
        realm: &str,
        nonce: &str,
    ) -> Result<(VerifiedPrincipal, StunIntegrityKeys), AuthError> {
        if realm != self.realm {
            return Err(AuthError::RealmMismatch);
        }
        self.verify_nonce(nonce)?;

        match &self.mode {
            AuthMode::TurnRest {
                secret,
                max_ttl_secs,
            } => self.resolve_turn_rest_stun_keys(secret, *max_ttl_secs, username),
            AuthMode::StaticToken { secret } => self.resolve_static_stun_keys(secret, username),
            AuthMode::Dual {
                turn_rest_secret,
                static_secret,
                max_ttl_secs,
            } => {
                if username.contains(':') {
                    self.resolve_turn_rest_stun_keys(turn_rest_secret, *max_ttl_secs, username)
                } else {
                    self.resolve_static_stun_keys(static_secret, username)
                }
            }
        }
    }

    fn resolve_turn_rest_stun_keys(
        &self,
        secret: &SecretToken,
        max_ttl_secs: u64,
        username: &str,
    ) -> Result<(VerifiedPrincipal, StunIntegrityKeys), AuthError> {
        let claims = parse_turn_rest_username(username)?;
        self.validate_claims_window(&claims, max_ttl_secs)?;
        let derived_pw = derive_turn_rest_password(secret, username);
        let keys = StunIntegrityKeys::derive(username, &self.realm, derived_pw.as_bytes());
        Ok((
            VerifiedPrincipal {
                billing_entity_id: claims.billing_entity_id,
                credential_expiry_unix: Some(claims.expiry_unix),
            },
            keys,
        ))
    }

    fn resolve_static_stun_keys(
        &self,
        secret: &SecretToken,
        username: &str,
    ) -> Result<(VerifiedPrincipal, StunIntegrityKeys), AuthError> {
        // Also allow clients using `turn-rest` credentials signed by `VELPANE_RELAY_SECRET`
        // or direct static token password with a valid username identifier.
        if username.contains(':') {
            return self.resolve_turn_rest_stun_keys(
                secret,
                DEFAULT_MAX_CREDENTIAL_TTL_SECS,
                username,
            );
        }
        if !is_valid_entity_id(username) {
            return Err(AuthError::MalformedUsername);
        }
        let keys = StunIntegrityKeys::derive(username, &self.realm, secret.expose_bytes());
        Ok((
            VerifiedPrincipal {
                billing_entity_id: SELF_HOSTED_ENTITY_ID.to_owned(),
                credential_expiry_unix: None,
            },
            keys,
        ))
    }
}

fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    if let Ok(mut mac) = HmacSha256::new_from_slice(key) {
        mac.update(data);
        let tag = mac.finalize().into_bytes();
        out.copy_from_slice(&tag);
    }
    out
}

fn hash_ct_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    bool::from(ha.as_slice().ct_eq(hb.as_slice()) & a.len().ct_eq(&b.len()))
}

fn push_hex(dst: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        dst.push(char::from(HEX[usize::from(b >> 4)]));
        dst.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
}

fn decode_hex_exact(src: &str, dst: &mut [u8]) -> Option<()> {
    let raw = src.as_bytes();
    if raw.len() != dst.len() * 2 {
        return None;
    }
    for (i, slot) in dst.iter_mut().enumerate() {
        let hi = hex_val(raw[i * 2])?;
        let lo = hex_val(raw[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
