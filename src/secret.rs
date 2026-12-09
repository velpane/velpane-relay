//! Zeroizing, constant-time secret wrappers with redacted formatting.

use std::fmt;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::SecretError;

/// Minimum allowed byte length for relay HMAC secrets and bearer tokens.
pub const MIN_SECRET_LEN: usize = 16;

/// Maximum allowed byte length for relay HMAC secrets and bearer tokens.
pub const MAX_SECRET_LEN: usize = 256;

/// Prefix reserved for local development secrets that must never load in production mode.
pub const DEV_SECRET_PREFIX: &[u8] = b"dev-";

/// Memory-zeroizing secret byte container.
///
/// - Automatically zeroizes heap bytes when dropped (`ZeroizeOnDrop`).
/// - Redacts both `Debug` and `Display` output so secrets never leak to logs or error strings.
/// - Compares candidate tokens in length-hiding constant time via SHA-256 + `subtle::ConstantTimeEq`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretToken {
    bytes: Vec<u8>,
}

impl SecretToken {
    /// Validates and wraps printable ASCII token material (used for CLI/env/URI secrets).
    pub fn from_str_checked(raw: &str, reject_dev_prefix: bool) -> Result<Self, SecretError> {
        let bytes = raw.as_bytes();
        Self::validate_bounds(bytes, reject_dev_prefix)?;
        if bytes
            .iter()
            .any(|&b| b <= 0x20 || b == 0x7F || !b.is_ascii())
        {
            return Err(SecretError::InvalidCharacters);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Validates and wraps arbitrary high-entropy key bytes (used for derived HMAC subkeys).
    pub fn from_bytes_checked(raw: &[u8], reject_dev_prefix: bool) -> Result<Self, SecretError> {
        Self::validate_bounds(raw, reject_dev_prefix)?;
        Ok(Self {
            bytes: raw.to_vec(),
        })
    }

    /// Infallibly wraps a 32-byte derived cryptographic subkey (`32` is within `16..=256`).
    #[must_use]
    pub(crate) fn from_fixed_32(key: &zeroize::Zeroizing<[u8; 32]>) -> Self {
        Self {
            bytes: key.as_slice().to_vec(),
        }
    }

    fn validate_bounds(bytes: &[u8], reject_dev_prefix: bool) -> Result<(), SecretError> {
        if bytes.len() < MIN_SECRET_LEN {
            return Err(SecretError::TooShort {
                min: MIN_SECRET_LEN,
                actual: bytes.len(),
            });
        }
        if bytes.len() > MAX_SECRET_LEN {
            return Err(SecretError::TooLong {
                max: MAX_SECRET_LEN,
                actual: bytes.len(),
            });
        }
        if reject_dev_prefix && bytes.starts_with(DEV_SECRET_PREFIX) {
            return Err(SecretError::DevSecretRejectedInProduction);
        }
        Ok(())
    }

    /// Exposes the underlying secret bytes for cryptographic operations.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Compares `candidate` with this secret in length-hiding constant time.
    ///
    /// Hashing both inputs with SHA-256 ensures the constant-time byte comparison always
    /// runs over 32 fixed bytes without early length short-circuiting, combined with
    /// constant-time length equality to rule out hash collisions.
    #[must_use]
    pub fn ct_eq_bytes(&self, candidate: &[u8]) -> bool {
        let expected_hash = Sha256::digest(&self.bytes);
        let candidate_hash = Sha256::digest(candidate);
        let hash_match = expected_hash.as_slice().ct_eq(candidate_hash.as_slice());
        let len_match = self.bytes.len().ct_eq(&candidate.len());
        bool::from(hash_match & len_match)
    }

    /// Produces a UI-safe masked tail hint (for example `••••••••••••k9Qz` per `SPEC-20`).
    #[must_use]
    pub fn masked_tail_hint(&self) -> String {
        const MASK_PREFIX: &str = "••••••••••••";
        if self.bytes.len() >= MIN_SECRET_LEN {
            let tail = &self.bytes[self.bytes.len() - 4..];
            if let Ok(s) = std::str::from_utf8(tail)
                && s.chars().all(|c| c.is_ascii_graphic())
            {
                let mut out = String::with_capacity(MASK_PREFIX.len() + 4);
                out.push_str(MASK_PREFIX);
                out.push_str(s);
                return out;
            }
        }
        MASK_PREFIX.to_owned()
    }
}

impl PartialEq for SecretToken {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq_bytes(&other.bytes)
    }
}

impl Eq for SecretToken {}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretToken([REDACTED])")
    }
}

impl fmt::Display for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}
