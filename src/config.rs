//! Validated runtime configuration for `velpane-relay` (CLI flags, environment variables, and TOML).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::Deserialize;
use zeroize::Zeroize;

use crate::auth::{AuthMode, DEFAULT_MAX_CREDENTIAL_TTL_SECS};
use crate::error::ConfigError;
use crate::rate_limit::{DEFAULT_ALLOCATE_BURST_PER_IP, DEFAULT_ALLOCATE_RATE_PER_IP_PER_SEC};
use crate::secret::SecretToken;
use crate::throttle::DEFAULT_VIDEO_SOFT_THROTTLE_BPS;
use crate::uri::RelayConnectionUri;
use crate::usage::DEFAULT_USAGE_REPORT_INTERVAL_SECS;

/// Startup-validated PEM certificate chain and `0600` private key paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTlsConfig {
    /// Path to the validated X.509 PEM certificate chain file.
    pub cert_pem_path: PathBuf,
    /// Path to the validated `0600` PEM private key file.
    pub key_pem_path: PathBuf,
    /// Number of valid `CERTIFICATE` PEM blocks discovered in `cert_pem_path`.
    pub certificate_count: usize,
}

/// Validated runtime configuration driving a `velpane-relay` node.
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// UDP listener bind address (`3478/udp` by default).
    pub udp_bind: SocketAddr,
    /// TCP fallback listener bind address (`443/tcp` by default).
    pub tcp_bind: SocketAddr,
    /// Internal HTTP listener for `/healthz`, `/metrics`, and `/internal/v1/*` (`127.0.0.1:9090` by default).
    pub internal_bind: SocketAddr,
    /// Public hostname or IP advertised in the pasteable startup banner.
    pub public_domain: String,
    /// Public port advertised in the pasteable startup banner.
    pub public_port: u16,
    /// IP address stamped into `XOR-RELAYED-ADDRESS` for peer media packets.
    pub relay_public_ip: IpAddr,
    /// Enterprise LAN opt-in allowing RFC1918/ULA private peer addresses on non-loopback relays.
    pub allow_private_peers: bool,
    /// Whether `turns://` TLS 443 is advertised in the generated `SPEC-20` connection string.
    pub auto_tls: bool,
    /// STUN/TURN authentication realm.
    pub realm: String,
    /// Region identifier reported in RTT probes, Prometheus metrics, and usage batches.
    pub region: String,
    /// Configured authentication mode (`TurnRest`, `StaticToken`, or `Dual`).
    pub auth_mode: AuthMode,
    /// Optional pasteable startup URI (present whenever static self-hosted secret is configured).
    pub startup_uri: Option<RelayConnectionUri>,
    /// Optional constant-time bearer token authorizing `/internal/v1/revoke` and `/internal/v1/quota`.
    pub control_token: Option<SecretToken>,
    /// Maximum concurrent TURN allocations permitted on this node.
    pub max_allocations: usize,
    /// Soft-throttle bit rate (`2 Mbps` default) applied to over-quota video channels.
    pub video_throttle_bps: u64,
    /// Optional internal HTTP endpoint receiving 10-second usage delta batches.
    pub usage_report_url: Option<String>,
    /// Usage batch reporting interval in seconds (`10` default).
    pub usage_report_interval_secs: u64,
    /// Optional inclusive UDP port range `(min, max)` for peer relay sockets (`None` = OS ephemeral).
    pub relay_port_range: Option<(u16, u16)>,
    /// Optional latest known semantic version used to surface update availability in logs and `/healthz`.
    pub latest_known_version: Option<String>,
    /// Whether `tcp_bind` expects an HAProxy PROXY Protocol v2 binary preamble from trusted L4 TLS terminators.
    pub accept_proxy_protocol_v2: bool,
    /// Additional allowlisted upstream proxy IPs permitted to send PROXY Protocol v2 headers.
    pub trusted_proxy_ips: Vec<IpAddr>,
    /// Optional startup-validated TLS PEM certificate and private key configuration.
    pub tls_config: Option<ValidatedTlsConfig>,
    /// Per-source-IP sustained TURN `Allocate` request rate limit (`requests/sec`).
    pub allocate_rate_per_ip: u32,
    /// Per-source-IP TURN `Allocate` burst capacity (`requests`).
    pub allocate_burst_per_ip: u32,
}

/// Raw unvalidated configuration loaded from CLI flags, environment variables, or TOML file.
///
/// Custom `Debug` redacts all secret strings, and `Drop` zeroizes any buffered secret strings.
#[derive(Clone, Default, Deserialize)]
pub struct RawRelayConfig {
    /// UDP bind socket string.
    pub udp_bind: Option<String>,
    /// TCP fallback bind socket string.
    pub tcp_bind: Option<String>,
    /// Internal HTTP bind socket string.
    pub internal_bind: Option<String>,
    /// Explicit opt-in allowing `internal_bind` on a non-loopback/non-private interface.
    #[serde(default)]
    pub allow_nonlocal_internal: bool,
    /// Public domain or IP advertised in the startup banner.
    pub public_domain: Option<String>,
    /// Public port advertised in the startup banner.
    pub public_port: Option<u16>,
    /// Public IP returned in `XOR-RELAYED-ADDRESS`.
    pub relay_public_ip: Option<IpAddr>,
    /// Explicit enterprise LAN opt-in allowing RFC1918/ULA private peer addresses.
    #[serde(default)]
    pub allow_private_peers: bool,
    /// Advertise TLS `turns://` in the startup connection URI.
    #[serde(default)]
    pub auto_tls: bool,
    /// Production mode flag (rejects `dev-` prefixed secrets).
    #[serde(default)]
    pub production_mode: bool,
    /// STUN/TURN realm.
    pub realm: Option<String>,
    /// Node region label.
    pub region: Option<String>,
    /// Static self-hosted secret (`VELPANE_RELAY_SECRET`).
    pub relay_secret: Option<String>,
    /// Shared HMAC-SHA256 secret for 12-hour `turn-rest` credentials (`VELPANE_TURN_REST_SECRET`).
    pub turn_rest_secret: Option<String>,
    /// Maximum `turn-rest` credential TTL in seconds (`43_200` default).
    pub max_credential_ttl_secs: Option<u64>,
    /// Internal control bearer token (`VELPANE_CONTROL_TOKEN`).
    pub control_token: Option<String>,
    /// Maximum concurrent allocations.
    pub max_allocations: Option<usize>,
    /// Over-quota video soft-throttle rate in bits/s (`2_000_000` default).
    pub video_throttle_bps: Option<u64>,
    /// Optional internal usage collector HTTP URL.
    pub usage_report_url: Option<String>,
    /// Usage reporting interval in seconds (`10` default).
    pub usage_report_interval_secs: Option<u64>,
    /// Optional relay port pool lower bound.
    pub relay_port_min: Option<u16>,
    /// Optional relay port pool upper bound.
    pub relay_port_max: Option<u16>,
    /// Optional latest known upstream semantic version.
    pub latest_known_version: Option<String>,
    /// Expect HAProxy PROXY Protocol v2 binary preamble on accepted `tcp_bind` connections.
    #[serde(default)]
    pub accept_proxy_protocol_v2: bool,
    /// Additional allowlisted upstream proxy IPs trusted for PROXY Protocol v2 headers.
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    /// Optional path to X.509 certificate chain PEM file (`VELPANE_TLS_CERT_PEM`).
    pub tls_cert_pem: Option<PathBuf>,
    /// Optional path to `0600` TLS private key PEM file (`VELPANE_TLS_KEY_PEM`).
    pub tls_key_pem: Option<PathBuf>,
    /// Optional per-IP sustained `Allocate` rate limit (`requests/sec`).
    pub allocate_rate_per_ip: Option<u32>,
    /// Optional per-IP `Allocate` burst allowance (`requests`).
    pub allocate_burst_per_ip: Option<u32>,
}

impl RawRelayConfig {
    /// Parses a TOML configuration file from disk.
    pub fn from_toml_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(|_| ConfigError::InvalidParameter {
            reason: "failed to read configuration TOML file",
        })?;
        toml::from_str(&content).map_err(|e| ConfigError::TomlParse {
            message: e.message().to_owned(),
        })
    }

    /// Merges CLI/environment overrides on top of a base TOML configuration.
    #[must_use]
    pub fn merge_overrides(mut self, mut overrides: Self) -> Self {
        Self {
            udp_bind: overrides.udp_bind.take().or_else(|| self.udp_bind.take()),
            tcp_bind: overrides.tcp_bind.take().or_else(|| self.tcp_bind.take()),
            internal_bind: overrides
                .internal_bind
                .take()
                .or_else(|| self.internal_bind.take()),
            allow_nonlocal_internal: overrides.allow_nonlocal_internal
                || self.allow_nonlocal_internal,
            public_domain: overrides
                .public_domain
                .take()
                .or_else(|| self.public_domain.take()),
            public_port: overrides.public_port.or(self.public_port),
            relay_public_ip: overrides.relay_public_ip.or(self.relay_public_ip),
            allow_private_peers: overrides.allow_private_peers || self.allow_private_peers,
            auto_tls: overrides.auto_tls || self.auto_tls,
            production_mode: overrides.production_mode || self.production_mode,
            realm: overrides.realm.take().or_else(|| self.realm.take()),
            region: overrides.region.take().or_else(|| self.region.take()),
            relay_secret: overrides
                .relay_secret
                .take()
                .or_else(|| self.relay_secret.take()),
            turn_rest_secret: overrides
                .turn_rest_secret
                .take()
                .or_else(|| self.turn_rest_secret.take()),
            max_credential_ttl_secs: overrides
                .max_credential_ttl_secs
                .or(self.max_credential_ttl_secs),
            control_token: overrides
                .control_token
                .take()
                .or_else(|| self.control_token.take()),
            max_allocations: overrides.max_allocations.or(self.max_allocations),
            video_throttle_bps: overrides.video_throttle_bps.or(self.video_throttle_bps),
            usage_report_url: overrides
                .usage_report_url
                .take()
                .or_else(|| self.usage_report_url.take()),
            usage_report_interval_secs: overrides
                .usage_report_interval_secs
                .or(self.usage_report_interval_secs),
            relay_port_min: overrides.relay_port_min.or(self.relay_port_min),
            relay_port_max: overrides.relay_port_max.or(self.relay_port_max),
            latest_known_version: overrides
                .latest_known_version
                .take()
                .or_else(|| self.latest_known_version.take()),
            accept_proxy_protocol_v2: overrides.accept_proxy_protocol_v2
                || self.accept_proxy_protocol_v2,
            trusted_proxy_ips: if overrides.trusted_proxy_ips.is_empty() {
                std::mem::take(&mut self.trusted_proxy_ips)
            } else {
                std::mem::take(&mut overrides.trusted_proxy_ips)
            },
            tls_cert_pem: overrides
                .tls_cert_pem
                .take()
                .or_else(|| self.tls_cert_pem.take()),
            tls_key_pem: overrides
                .tls_key_pem
                .take()
                .or_else(|| self.tls_key_pem.take()),
            allocate_rate_per_ip: overrides.allocate_rate_per_ip.or(self.allocate_rate_per_ip),
            allocate_burst_per_ip: overrides
                .allocate_burst_per_ip
                .or(self.allocate_burst_per_ip),
        }
    }

    /// Validates all addresses, security boundaries, port ranges, and secrets into a `RelayConfig`.
    pub fn validate(mut self) -> Result<RelayConfig, ConfigError> {
        let udp_bind: SocketAddr = self
            .udp_bind
            .as_deref()
            .unwrap_or("0.0.0.0:3478")
            .parse()
            .map_err(|_| ConfigError::InvalidParameter {
                reason: "invalid udp_bind socket address",
            })?;
        let tcp_bind: SocketAddr = self
            .tcp_bind
            .as_deref()
            .unwrap_or("0.0.0.0:443")
            .parse()
            .map_err(|_| ConfigError::InvalidParameter {
                reason: "invalid tcp_bind socket address",
            })?;
        let internal_bind: SocketAddr = self
            .internal_bind
            .as_deref()
            .unwrap_or("127.0.0.1:9090")
            .parse()
            .map_err(|_| ConfigError::InvalidParameter {
                reason: "invalid internal_bind socket address",
            })?;

        if !self.allow_nonlocal_internal && !is_internal_safe_ip(internal_bind.ip()) {
            return Err(ConfigError::ExposedInternalBind {
                bind: internal_bind.to_string(),
            });
        }

        let reject_dev = self.production_mode;
        let static_tok = match self.relay_secret.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => Some(SecretToken::from_str_checked(s, reject_dev)?),
            None => None,
        };
        let rest_tok = match self.turn_rest_secret.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => Some(SecretToken::from_str_checked(s, reject_dev)?),
            None => None,
        };
        let max_ttl_secs = self
            .max_credential_ttl_secs
            .unwrap_or(DEFAULT_MAX_CREDENTIAL_TTL_SECS);
        if max_ttl_secs == 0 || max_ttl_secs > DEFAULT_MAX_CREDENTIAL_TTL_SECS {
            return Err(ConfigError::InvalidParameter {
                reason: "max_credential_ttl_secs must be in 1..=43200 (12 hours)",
            });
        }

        let auth_mode = match (rest_tok, static_tok.clone()) {
            (Some(turn_rest_secret), Some(static_secret)) => AuthMode::Dual {
                turn_rest_secret,
                static_secret,
                max_ttl_secs,
            },
            (Some(secret), None) => AuthMode::TurnRest {
                secret,
                max_ttl_secs,
            },
            (None, Some(secret)) => AuthMode::StaticToken { secret },
            (None, None) => return Err(ConfigError::MissingAuthSecret),
        };

        let control_token = match self.control_token.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => Some(SecretToken::from_str_checked(s, reject_dev)?),
            None => None,
        };

        let public_domain = self
            .public_domain
            .take()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "127.0.0.1".to_owned());

        // The pasteable connection string says `turns` only when TLS really is in front of the
        // TCP listener: either this process terminates it (certificate and key configured) or
        // the operator declares an upstream L4 TLS terminator with `auto_tls`. A bare port 443
        // without TLS is advertised as plain TURN-over-TCP so clients do not attempt a handshake
        // the relay would reject.
        let tls_in_front =
            self.auto_tls || (self.tls_cert_pem.is_some() && self.tls_key_pem.is_some());
        let default_adv_port = if tls_in_front {
            if tcp_bind.port() == 0 {
                443
            } else {
                tcp_bind.port()
            }
        } else if udp_bind.port() == 0 {
            3478
        } else {
            udp_bind.port()
        };
        let public_port = self.public_port.unwrap_or(default_adv_port);

        let startup_uri = if let Some(secret) = static_tok {
            Some(RelayConnectionUri::new(
                &public_domain,
                public_port,
                tls_in_front,
                secret,
            )?)
        } else {
            None
        };

        let relay_public_ip = self.relay_public_ip.unwrap_or_else(|| {
            if udp_bind.ip().is_unspecified() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                udp_bind.ip()
            }
        });

        let relay_port_range = match (self.relay_port_min, self.relay_port_max) {
            (None, None) | (Some(0), Some(0)) => None,
            (Some(min), Some(max)) if min > 0 && min <= max => Some((min, max)),
            _ => {
                return Err(ConfigError::InvalidParameter {
                    reason: "relay_port_min and relay_port_max must both be set with 0 < min <= max",
                });
            }
        };

        let realm = self
            .realm
            .take()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "velpane-relay".to_owned());
        let region = self
            .region
            .take()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "self-hosted".to_owned());

        let max_allocations = self.max_allocations.unwrap_or(4_096);
        if max_allocations == 0 {
            return Err(ConfigError::InvalidParameter {
                reason: "max_allocations must be >= 1",
            });
        }
        let video_throttle_bps = self
            .video_throttle_bps
            .unwrap_or(DEFAULT_VIDEO_SOFT_THROTTLE_BPS);
        if video_throttle_bps < 8_000 {
            return Err(ConfigError::InvalidParameter {
                reason: "video_throttle_bps must be >= 8000",
            });
        }
        let usage_report_interval_secs = self
            .usage_report_interval_secs
            .unwrap_or(DEFAULT_USAGE_REPORT_INTERVAL_SECS);
        if usage_report_interval_secs == 0 {
            return Err(ConfigError::InvalidParameter {
                reason: "usage_report_interval_secs must be >= 1",
            });
        }

        let tls_config = match (self.tls_cert_pem.take(), self.tls_key_pem.take()) {
            (None, None) => None,
            (Some(cert_path), Some(key_path)) => {
                Some(validate_tls_pem_files(&cert_path, &key_path)?)
            }
            _ => {
                return Err(ConfigError::InvalidTlsConfig {
                    reason: "both tls_cert_pem and tls_key_pem must be specified together",
                });
            }
        };

        let allocate_rate_per_ip = self
            .allocate_rate_per_ip
            .unwrap_or(DEFAULT_ALLOCATE_RATE_PER_IP_PER_SEC);
        if allocate_rate_per_ip == 0 {
            return Err(ConfigError::InvalidParameter {
                reason: "allocate_rate_per_ip must be >= 1",
            });
        }
        let allocate_burst_per_ip = self
            .allocate_burst_per_ip
            .unwrap_or(DEFAULT_ALLOCATE_BURST_PER_IP);
        if allocate_burst_per_ip == 0 {
            return Err(ConfigError::InvalidParameter {
                reason: "allocate_burst_per_ip must be >= 1",
            });
        }

        Ok(RelayConfig {
            udp_bind,
            tcp_bind,
            internal_bind,
            public_domain,
            public_port,
            relay_public_ip,
            allow_private_peers: self.allow_private_peers,
            auto_tls: self.auto_tls,
            realm,
            region,
            auth_mode,
            startup_uri,
            control_token,
            max_allocations,
            video_throttle_bps,
            usage_report_url: self.usage_report_url.take().filter(|s| !s.is_empty()),
            usage_report_interval_secs,
            relay_port_range,
            latest_known_version: self.latest_known_version.take().filter(|s| !s.is_empty()),
            accept_proxy_protocol_v2: self.accept_proxy_protocol_v2,
            trusted_proxy_ips: std::mem::take(&mut self.trusted_proxy_ips),
            tls_config,
            allocate_rate_per_ip,
            allocate_burst_per_ip,
        })
    }
}

fn is_internal_safe_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Validates `--tls-cert-pem` and `--tls-key-pem` on disk at startup (verifying PEM structure,
/// ASN.1 DER base64 integrity, non-empty certificate chain, and `0600` private key permissions on Unix).
pub fn validate_tls_pem_files(
    cert_path: &Path,
    key_path: &Path,
) -> Result<ValidatedTlsConfig, ConfigError> {
    let cert_meta = std::fs::metadata(cert_path).map_err(|_| ConfigError::InvalidTlsConfig {
        reason: "failed to stat tls_cert_pem file",
    })?;
    if !cert_meta.is_file() || cert_meta.len() == 0 || cert_meta.len() > 1_048_576 {
        return Err(ConfigError::InvalidTlsConfig {
            reason: "tls_cert_pem must be a non-empty regular file <= 1 MiB",
        });
    }
    let cert_pem =
        std::fs::read_to_string(cert_path).map_err(|_| ConfigError::InvalidTlsConfig {
            reason: "failed to read tls_cert_pem as UTF-8 PEM",
        })?;
    let certificate_count = validate_certificate_chain_pem_str(&cert_pem)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sym_meta =
            std::fs::symlink_metadata(key_path).map_err(|_| ConfigError::InvalidTlsConfig {
                reason: "failed to stat tls_key_pem file",
            })?;
        if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
            return Err(ConfigError::InvalidTlsConfig {
                reason: "tls_key_pem must be a regular file (symlinks are rejected)",
            });
        }
        if sym_meta.len() == 0 || sym_meta.len() > 262_144 {
            return Err(ConfigError::InvalidTlsConfig {
                reason: "tls_key_pem must be non-empty and <= 256 KiB",
            });
        }
        let mode = sym_meta.permissions().mode() & 0o777;
        if (mode & 0o177) != 0 || (mode & 0o400) == 0 {
            return Err(ConfigError::InvalidTlsConfig {
                reason: "tls_key_pem on Unix must enforce 0600 permissions (no group, world, or execute bits)",
            });
        }
    }
    #[cfg(not(unix))]
    {
        let key_meta = std::fs::metadata(key_path).map_err(|_| ConfigError::InvalidTlsConfig {
            reason: "failed to stat tls_key_pem file",
        })?;
        if !key_meta.is_file() || key_meta.len() == 0 || key_meta.len() > 262_144 {
            return Err(ConfigError::InvalidTlsConfig {
                reason: "tls_key_pem must be a non-empty regular file <= 256 KiB",
            });
        }
    }

    let mut key_pem =
        std::fs::read_to_string(key_path).map_err(|_| ConfigError::InvalidTlsConfig {
            reason: "failed to read tls_key_pem as UTF-8 PEM",
        })?;
    let key_validation = validate_private_key_pem_str(&key_pem);
    key_pem.zeroize();
    key_validation?;

    Ok(ValidatedTlsConfig {
        cert_pem_path: cert_path.to_path_buf(),
        key_pem_path: key_path.to_path_buf(),
        certificate_count,
    })
}

fn validate_certificate_chain_pem_str(pem: &str) -> Result<usize, ConfigError> {
    let mut in_cert = false;
    let mut b64_buf = String::new();
    let mut cert_count = 0usize;

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "-----BEGIN CERTIFICATE-----" {
            if in_cert {
                return Err(ConfigError::InvalidTlsConfig {
                    reason: "nested BEGIN CERTIFICATE block in tls_cert_pem",
                });
            }
            in_cert = true;
            b64_buf.clear();
        } else if line == "-----END CERTIFICATE-----" {
            if !in_cert {
                return Err(ConfigError::InvalidTlsConfig {
                    reason: "unmatched END CERTIFICATE block in tls_cert_pem",
                });
            }
            let der =
                BASE64_STANDARD
                    .decode(&b64_buf)
                    .map_err(|_| ConfigError::InvalidTlsConfig {
                        reason: "malformed base64 body inside CERTIFICATE PEM block",
                    })?;
            // X.509 Certificate is an ASN.1 DER SEQUENCE (tag 0x30).
            if der.len() < 16 || der[0] != 0x30 {
                return Err(ConfigError::InvalidTlsConfig {
                    reason: "decoded CERTIFICATE PEM block is not a valid ASN.1 DER SEQUENCE",
                });
            }
            in_cert = false;
            cert_count += 1;
        } else if in_cert {
            b64_buf.push_str(line);
        }
    }

    if in_cert {
        return Err(ConfigError::InvalidTlsConfig {
            reason: "unclosed BEGIN CERTIFICATE block in tls_cert_pem",
        });
    }
    if cert_count == 0 {
        return Err(ConfigError::InvalidTlsConfig {
            reason: "tls_cert_pem contains no -----BEGIN CERTIFICATE----- block",
        });
    }
    Ok(cert_count)
}

fn validate_private_key_pem_str(pem: &str) -> Result<(), ConfigError> {
    if pem.contains("ENCRYPTED") {
        return Err(ConfigError::InvalidTlsConfig {
            reason: "encrypted private key PEM is unsupported in non-interactive relay startup",
        });
    }

    let mut active_end_marker: Option<&'static str> = None;
    let mut b64_buf = String::new();
    let mut key_blocks = 0usize;

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if active_end_marker.is_none() {
            let pkcs8_hdr = concat!("-----BEGIN ", "PRIVATE KEY-----");
            let ec_hdr = concat!("-----BEGIN EC ", "PRIVATE KEY-----");
            let rsa_hdr = concat!("-----BEGIN RSA ", "PRIVATE KEY-----");
            active_end_marker = if line == pkcs8_hdr {
                Some(concat!("-----END ", "PRIVATE KEY-----"))
            } else if line == ec_hdr {
                Some(concat!("-----END EC ", "PRIVATE KEY-----"))
            } else if line == rsa_hdr {
                Some(concat!("-----END RSA ", "PRIVATE KEY-----"))
            } else {
                None
            };
            if active_end_marker.is_some() {
                b64_buf.clear();
            }
        } else if Some(line) == active_end_marker {
            let decoded_res = BASE64_STANDARD.decode(&b64_buf);
            b64_buf.zeroize();
            let mut der = decoded_res.map_err(|_| ConfigError::InvalidTlsConfig {
                reason: "malformed base64 body inside private key PEM block",
            })?;
            let valid_asn1 = der.len() >= 16 && der[0] == 0x30;
            der.zeroize();
            if !valid_asn1 {
                return Err(ConfigError::InvalidTlsConfig {
                    reason: "decoded private key PEM block is not a valid ASN.1 DER SEQUENCE",
                });
            }
            active_end_marker = None;
            key_blocks += 1;
        } else if line.starts_with("-----BEGIN ") || line.starts_with("-----END ") {
            b64_buf.zeroize();
            return Err(ConfigError::InvalidTlsConfig {
                reason: "mismatched PEM header/footer markers in tls_key_pem",
            });
        } else {
            b64_buf.push_str(line);
        }
    }

    b64_buf.zeroize();
    if active_end_marker.is_some() {
        return Err(ConfigError::InvalidTlsConfig {
            reason: "unclosed private key PEM block in tls_key_pem",
        });
    }
    if key_blocks == 0 {
        return Err(ConfigError::InvalidTlsConfig {
            reason: "tls_key_pem contains no supported PRIVATE KEY PEM block",
        });
    }
    Ok(())
}

impl fmt::Debug for RawRelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawRelayConfig")
            .field("udp_bind", &self.udp_bind)
            .field("tcp_bind", &self.tcp_bind)
            .field("internal_bind", &self.internal_bind)
            .field("public_domain", &self.public_domain)
            .field("public_port", &self.public_port)
            .field("auto_tls", &self.auto_tls)
            .field("production_mode", &self.production_mode)
            .field("realm", &self.realm)
            .field("region", &self.region)
            .field(
                "relay_secret",
                &self.relay_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "turn_rest_secret",
                &self.turn_rest_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "control_token",
                &self.control_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for RawRelayConfig {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.relay_secret {
            s.zeroize();
        }
        if let Some(ref mut s) = self.turn_rest_secret {
            s.zeroize();
        }
        if let Some(ref mut s) = self.control_token {
            s.zeroize();
        }
    }
}
