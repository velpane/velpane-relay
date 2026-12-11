//! TLS termination for the TCP 443 TURN fallback listener (`turns://`).
//!
//! When `tls_cert_pem` and `tls_key_pem` are configured, the relay terminates TLS itself and
//! then speaks the same RFC 8656 stream framing inside the encrypted channel. TLS here is only a
//! firewall-traversal wrapper: relayed payloads are already end-to-end encrypted by the peers.

use std::io::BufReader;
use std::sync::Arc;

use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroize;

use crate::config::ValidatedTlsConfig;
use crate::error::ConfigError;

/// Maximum time a client may take to complete the TLS handshake before the connection is closed.
pub const TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 10;

/// Loads the startup-validated PEM certificate chain and private key and builds a TLS 1.2/1.3
/// acceptor for the TCP TURN listener.
pub fn build_tls_acceptor(cfg: &ValidatedTlsConfig) -> Result<TlsAcceptor, ConfigError> {
    let cert_bytes =
        std::fs::read(&cfg.cert_pem_path).map_err(|_| ConfigError::InvalidTlsConfig {
            reason: "failed to read tls_cert_pem file",
        })?;
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(cert_bytes.as_slice()))
            .collect::<Result<_, _>>()
            .map_err(|_| ConfigError::InvalidTlsConfig {
                reason: "tls_cert_pem contains an undecodable certificate block",
            })?;
    if certs.is_empty() {
        return Err(ConfigError::InvalidTlsConfig {
            reason: "tls_cert_pem contains no certificate",
        });
    }

    let mut key_bytes =
        std::fs::read(&cfg.key_pem_path).map_err(|_| ConfigError::InvalidTlsConfig {
            reason: "failed to read tls_key_pem file",
        })?;
    let key_result = rustls_pemfile::private_key(&mut BufReader::new(key_bytes.as_slice()));
    key_bytes.zeroize();
    let key: PrivateKeyDer<'static> = key_result
        .map_err(|_| ConfigError::InvalidTlsConfig {
            reason: "tls_key_pem contains an undecodable private key block",
        })?
        .ok_or(ConfigError::InvalidTlsConfig {
            reason: "tls_key_pem contains no supported private key (PKCS#8, PKCS#1, or SEC1)",
        })?;

    let server_config = ServerConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| ConfigError::InvalidTlsConfig {
            reason: "failed to select TLS protocol versions",
        })?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| ConfigError::InvalidTlsConfig {
            reason: "tls_cert_pem and tls_key_pem do not form a usable certificate and key pair",
        })?;

    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

/// Returns the pure-Rust-buildable `ring` crypto provider.
///
/// `rustls` flags this provider as deprecated because it has no post-quantum key exchange. That
/// is acceptable for this listener: the TLS layer only wraps TURN framing for firewall traversal,
/// and every relayed payload is already end-to-end encrypted between the peers. `ring` keeps the
/// relay building on Linux, macOS, and Windows without a C toolchain beyond what Rust needs.
#[allow(deprecated)]
fn ring_provider() -> tokio_rustls::rustls::crypto::CryptoProvider {
    tokio_rustls::rustls::crypto::ring::default_provider()
}
