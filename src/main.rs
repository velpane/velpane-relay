#![forbid(unsafe_code)]

//! CLI entry point for the `velpane-relay` zero-knowledge STUN and RFC 8656 TURN relay binary.

use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use tracing_subscriber::EnvFilter;
use velpane_relay::{RawRelayConfig, RelayConnectionUri, RunningRelay};

/// Apache-2.0 Open-Source Zero-Knowledge STUN & RFC 8656 TURN Relay.
#[derive(Parser)]
#[command(name = "velpane-relay", version, about)]
struct CliArgs {
    /// Optional path to a TOML configuration file.
    #[arg(long, env = "VELPANE_RELAY_CONFIG")]
    config: Option<PathBuf>,

    /// UDP STUN/TURN bind socket address.
    #[arg(long, env = "VELPANE_UDP_BIND")]
    udp_bind: Option<String>,

    /// TCP 443 fallback STUN/TURN bind socket address.
    #[arg(long, env = "VELPANE_TCP_BIND")]
    tcp_bind: Option<String>,

    /// Internal-only HTTP bind address for `/healthz`, `/metrics`, and `/internal/v1/*`.
    #[arg(long, env = "VELPANE_INTERNAL_BIND")]
    internal_bind: Option<String>,

    /// Allow `internal_bind` on a non-loopback/non-private interface (for VPC/container overlay).
    #[arg(long, env = "VELPANE_ALLOW_NONLOCAL_INTERNAL", default_value_t = false)]
    allow_nonlocal_internal: bool,

    /// Public hostname or IP advertised in the startup connection string.
    #[arg(long, env = "VELPANE_PUBLIC_DOMAIN")]
    public_domain: Option<String>,

    /// Public port advertised in the startup connection string.
    #[arg(long, env = "VELPANE_PUBLIC_PORT")]
    public_port: Option<u16>,

    /// Public IP returned in `XOR-RELAYED-ADDRESS`.
    #[arg(long, env = "VELPANE_RELAY_PUBLIC_IP")]
    relay_public_ip: Option<IpAddr>,

    /// Enterprise LAN opt-in allowing RFC1918/ULA private peer IPs on non-loopback relays.
    #[arg(long, env = "VELPANE_ALLOW_PRIVATE_PEERS", default_value_t = false)]
    allow_private_peers: bool,

    /// Declare that an upstream L4 proxy terminates TLS for the TCP listener, so the pasteable
    /// startup URI advertises `turns://`. Not needed when `--tls-cert-pem`/`--tls-key-pem` are set.
    #[arg(long, env = "VELPANE_AUTO_TLS", default_value_t = false)]
    auto_tls: bool,

    /// Production mode flag (rejects `dev-` prefixed secrets).
    #[arg(long, env = "VELPANE_PRODUCTION_MODE", default_value_t = false)]
    production_mode: bool,

    /// STUN/TURN authentication realm.
    #[arg(long, env = "VELPANE_REALM")]
    realm: Option<String>,

    /// Node region label for RTT probes, Prometheus metrics, and usage batches.
    #[arg(long, env = "VELPANE_REGION")]
    region: Option<String>,

    /// Static shared secret for self-hosted mode (`>= 16` bytes).
    #[arg(long, env = "VELPANE_RELAY_SECRET")]
    relay_secret: Option<String>,

    /// Shared HMAC-SHA256 secret for stateless 12-hour `turn-rest` credentials (`>= 16` bytes).
    #[arg(long, env = "VELPANE_TURN_REST_SECRET")]
    turn_rest_secret: Option<String>,

    /// Bearer token protecting `POST /internal/v1/revoke` and `POST /internal/v1/quota`.
    #[arg(long, env = "VELPANE_CONTROL_TOKEN")]
    control_token: Option<String>,

    /// Maximum concurrent allocations.
    #[arg(long, env = "VELPANE_MAX_ALLOCATIONS")]
    max_allocations: Option<usize>,

    /// Over-quota video soft-throttle rate in bits/s (`2000000` default).
    #[arg(long, env = "VELPANE_VIDEO_THROTTLE_BPS")]
    video_throttle_bps: Option<u64>,

    /// Optional internal HTTP endpoint receiving 10-second usage delta batches.
    #[arg(long, env = "VELPANE_USAGE_REPORT_URL")]
    usage_report_url: Option<String>,

    /// Usage reporting interval in seconds (`10` default).
    #[arg(long, env = "VELPANE_USAGE_REPORT_INTERVAL_SECS")]
    usage_report_interval_secs: Option<u64>,

    /// Optional lower UDP port bound for peer relay sockets.
    #[arg(long, env = "VELPANE_RELAY_PORT_MIN")]
    relay_port_min: Option<u16>,

    /// Optional upper UDP port bound for peer relay sockets.
    #[arg(long, env = "VELPANE_RELAY_PORT_MAX")]
    relay_port_max: Option<u16>,

    /// Optional latest known upstream version for update hints in startup log and `/healthz`.
    #[arg(long, env = "VELPANE_LATEST_KNOWN_VERSION")]
    latest_known_version: Option<String>,

    /// Accept HAProxy PROXY Protocol v2 binary preambles on `tcp_bind` from trusted L4 TLS terminators.
    #[arg(long, env = "VELPANE_ACCEPT_PROXY_V2", default_value_t = false)]
    accept_proxy_protocol_v2: bool,

    /// Comma-separated list of trusted upstream L4 proxy IPs allowed to send PROXY Protocol v2 headers.
    #[arg(long, env = "VELPANE_TRUSTED_PROXY_IPS", value_delimiter = ',')]
    trusted_proxy_ips: Vec<IpAddr>,

    /// Path to the X.509 certificate chain PEM file; with `--tls-key-pem` the relay terminates
    /// TLS on the TCP listener itself.
    #[arg(long, env = "VELPANE_TLS_CERT_PEM")]
    tls_cert_pem: Option<PathBuf>,

    /// Path to the `0600` TLS private key PEM file matching `--tls-cert-pem`.
    #[arg(long, env = "VELPANE_TLS_KEY_PEM")]
    tls_key_pem: Option<PathBuf>,

    /// Per-source-IP sustained TURN `Allocate` rate limit (`requests/sec`).
    #[arg(long, env = "VELPANE_ALLOCATE_RATE_PER_IP")]
    allocate_rate_per_ip: Option<u32>,

    /// Per-source-IP TURN `Allocate` burst capacity (`requests`).
    #[arg(long, env = "VELPANE_ALLOCATE_BURST_PER_IP")]
    allocate_burst_per_ip: Option<u32>,

    /// Validate a `SPEC-20` `velpane-relay://` connection string and exit.
    #[arg(long)]
    validate_uri: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let args = CliArgs::parse();

    if let Some(ref uri_str) = args.validate_uri {
        let parsed = RelayConnectionUri::parse_with_mode(uri_str, args.production_mode)
            .context("invalid SPEC-20 velpane-relay connection string")?;
        println!(
            "Valid SPEC-20 connection string -> TURN address: {}, secret: {}",
            parsed.turn_address(),
            parsed.masked_secret_hint()
        );
        return Ok(());
    }

    let base_raw = match args.config {
        Some(ref path) => RawRelayConfig::from_toml_file(path)
            .with_context(|| format!("failed to load configuration file {}", path.display()))?,
        None => RawRelayConfig::default(),
    };

    let cli_overrides = RawRelayConfig {
        udp_bind: args.udp_bind,
        tcp_bind: args.tcp_bind,
        internal_bind: args.internal_bind,
        allow_nonlocal_internal: args.allow_nonlocal_internal,
        public_domain: args.public_domain,
        public_port: args.public_port,
        relay_public_ip: args.relay_public_ip,
        allow_private_peers: args.allow_private_peers,
        auto_tls: args.auto_tls,
        production_mode: args.production_mode,
        realm: args.realm,
        region: args.region,
        relay_secret: args.relay_secret,
        turn_rest_secret: args.turn_rest_secret,
        max_credential_ttl_secs: None,
        control_token: args.control_token,
        max_allocations: args.max_allocations,
        video_throttle_bps: args.video_throttle_bps,
        usage_report_url: args.usage_report_url,
        usage_report_interval_secs: args.usage_report_interval_secs,
        relay_port_min: args.relay_port_min,
        relay_port_max: args.relay_port_max,
        latest_known_version: args.latest_known_version,
        accept_proxy_protocol_v2: args.accept_proxy_protocol_v2,
        trusted_proxy_ips: args.trusted_proxy_ips,
        tls_cert_pem: args.tls_cert_pem,
        tls_key_pem: args.tls_key_pem,
        allocate_rate_per_ip: args.allocate_rate_per_ip,
        allocate_burst_per_ip: args.allocate_burst_per_ip,
    };

    let config = base_raw
        .merge_overrides(cli_overrides)
        .validate()
        .context("relay configuration validation failed")?;

    let version = env!("CARGO_PKG_VERSION");
    if let Some(ref latest) = config.latest_known_version
        && latest != version
    {
        tracing::info!(
            current_version = version,
            latest_version = %latest,
            "a newer velpane-relay release is available at ghcr.io/velpane/relay"
        );
    }

    if config.tls_config.is_some() {
        tracing::info!("TLS termination enabled on the TCP TURN listener (turns://)");
    } else if config.auto_tls {
        tracing::warn!(
            "VELPANE_AUTO_TLS advertises turns:// but no certificate is configured: this process \
             speaks plain TURN-over-TCP, so TLS must be terminated by an upstream L4 proxy. Set \
             VELPANE_TLS_CERT_PEM and VELPANE_TLS_KEY_PEM to terminate TLS in the relay itself."
        );
    }

    let startup_banner = config
        .startup_uri
        .as_ref()
        .map(|uri| uri.format_startup_banner(version, &config.region));

    let region = config.region.clone();
    let running = RunningRelay::start(config)
        .await
        .context("failed to start velpane-relay listeners")?;

    tracing::info!(
        version,
        region = %region,
        udp_bind = %running.udp_local_addr(),
        tcp_bind = %running.tcp_local_addr(),
        internal_bind = %running.internal_local_addr(),
        "velpane-relay listeners active"
    );

    if let Some(banner) = startup_banner {
        println!("{banner}");
    }

    wait_for_shutdown_or_drain(&running).await;
    tracing::info!("shutting down velpane-relay");
    running.shutdown().await;
    Ok(())
}

#[cfg(unix)]
async fn wait_for_shutdown_or_drain(running: &RunningRelay) {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate()).ok();
    let mut sigusr1 = signal(SignalKind::user_defined1()).ok();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<Option<()>>().await;
                }
            } => {
                break;
            }
            _ = async {
                if let Some(ref mut s) = sigusr1 {
                    s.recv().await
                } else {
                    std::future::pending::<Option<()>>().await
                }
            } => {
                running.enter_drain_mode();
                tracing::info!("received SIGUSR1: entered graceful drain mode (rejecting new allocations)");
            }
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_or_drain(_running: &RunningRelay) {
    let _ = tokio::signal::ctrl_c().await;
}
