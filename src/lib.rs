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
pub mod secret;
pub mod server;
pub mod stun;
pub mod table;
pub mod throttle;
pub mod uri;
pub mod usage;

pub use auth::{
    AuthMode, DEFAULT_MAX_CREDENTIAL_TTL_SECS, RelayAuthenticator, SELF_HOSTED_ENTITY_ID,
    StunIntegrityKeys, TurnRestClaims, VerifiedPrincipal, derive_turn_rest_password,
    parse_turn_rest_username,
};
pub use clock::{Clock, SystemClock, TestClock};
pub use config::{RawRelayConfig, RelayConfig};
pub use error::{
    AuthError, ConfigError, ControlError, FrameError, RelayError, SecretError, UriError,
};
pub use loopback::{RelayUdpSocket, VirtualUdpNetwork, VirtualUdpSocket};
pub use metrics::{DropReason, RelayMetrics};
pub use probe::{
    DualPeerRegionCandidate, RttProbeReply, RttProbeRequest, median_of_three_us,
    select_optimal_region, should_migrate_relay_node,
};
pub use protocol::{PeerAddressRejection, validate_peer_address};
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
