//! `velpane-relay` — Apache-2.0 Open-Source Zero-Knowledge STUN and RFC 8656 TURN Relay.
//!
//! All modules enforce `#![forbid(unsafe_code)]`, zero `unwrap`, `expect`, or `panic` calls in
//! library code, constant-time MAC verification, zeroizing secret storage, and a wait-free
//! zero-allocation packet forwarding fast path.

#![forbid(unsafe_code)]

pub mod auth;
pub mod clock;
pub mod config;
pub mod control;
pub mod error;
pub mod loopback;
pub mod metrics;
pub mod probe;
pub mod protocol;
pub mod proxy_v2;
pub mod rate_limit;
pub mod secret;
pub mod server;
pub mod stun;
pub mod table;
pub mod throttle;
pub mod tls;
pub mod uri;
pub mod usage;

pub use auth::{
    AuthMode, DEFAULT_MAX_CREDENTIAL_TTL_SECS, RelayAuthenticator, SELF_HOSTED_ENTITY_ID,
    StunIntegrityKeys, TurnRestClaims, VerifiedPrincipal, derive_turn_rest_password,
    parse_turn_rest_username,
};
pub use clock::{Clock, SystemClock, TestClock};
pub use config::{RawRelayConfig, RelayConfig, ValidatedTlsConfig, validate_tls_pem_files};
pub use error::{
    AuthError, ConfigError, ControlError, FrameError, ProxyV2Error, RelayError, SecretError,
    UriError,
};
pub use loopback::{RelayUdpSocket, VirtualUdpNetwork, VirtualUdpSocket};
pub use metrics::{DropReason, RelayMetrics};
pub use probe::{
    DualPeerRegionCandidate, RttProbeReply, RttProbeRequest, median_of_three_us,
    select_optimal_region, should_migrate_relay_node,
};
pub use protocol::{PeerAddressRejection, validate_peer_address};
pub use proxy_v2::{
    MAX_PROXY_V2_PAYLOAD_LEN, PROXY_V2_FIXED_HEADER_LEN, PROXY_V2_SIGNATURE, ProxyV2Header,
    build_proxy_v2_local_header, build_proxy_v2_tcp_header, is_raw_tls_record_prefix,
    is_trusted_proxy_upstream, parse_proxy_v2_header, read_proxy_v2_from_stream,
};
pub use rate_limit::{
    DEFAULT_ALLOCATE_BURST_PER_IP, DEFAULT_ALLOCATE_RATE_PER_IP_PER_SEC, PerIpAllocateRateLimiter,
};
pub use secret::SecretToken;
pub use server::RunningRelay;
#[cfg(unix)]
pub use server::VirtualRelayHarness;
pub use throttle::{AtomicTokenBucket, DEFAULT_VIDEO_SOFT_THROTTLE_BPS, TrafficClass};
pub use uri::{RelayConnectionUri, VELPANE_RELAY_SCHEME};
pub use usage::{
    HttpUsageReporter, InMemoryUsageReporter, NoopUsageReporter, UsageBatchReport, UsageReporter,
    UsageSyncDirective,
};
