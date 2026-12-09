//! Low-overhead RTT probe codec and dual-peer optimal region selection (`F6-12`).
//!
//! Peers send 3 parallel STUN Binding probes with `ATTR_VELPANE_RTT_PROBE` (`0x8056`)
//! to each relay region, compute the median RTT, exchange medians via signaling, and select
//! the non-draining region minimizing `host_rtt + client_rtt`.

/// Fixed 12-byte wire payload inside a client `ATTR_VELPANE_RTT_PROBE` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttProbeRequest {
    /// Client monotonic send timestamp in microseconds.
    pub client_send_ts_us: u64,
    /// Probe sequence number (`0..2` for 3-sample median burst).
    pub sequence: u32,
}

impl RttProbeRequest {
    /// Fixed wire size in bytes (multiple of 4).
    pub const WIRE_LEN: usize = 12;

    /// Encodes this probe request into a 12-byte stack array.
    pub fn encode_into(&self, dst: &mut [u8; Self::WIRE_LEN]) {
        dst[0..8].copy_from_slice(&self.client_send_ts_us.to_be_bytes());
        dst[8..12].copy_from_slice(&self.sequence.to_be_bytes());
    }

    /// Decodes a 12-byte wire slice into an `RttProbeRequest`.
    #[must_use]
    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() != Self::WIRE_LEN {
            return None;
        }
        let client_send_ts_us = u64::from_be_bytes([
            src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
        ]);
        let sequence = u32::from_be_bytes([src[8], src[9], src[10], src[11]]);
        Some(Self {
            client_send_ts_us,
            sequence,
        })
    }
}

/// Fixed 48-byte wire payload returned in a STUN Binding Response for `ATTR_VELPANE_RTT_PROBE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttProbeReply {
    /// Echoed client send timestamp in microseconds.
    pub client_send_ts_us: u64,
    /// Relay monotonic receive timestamp in microseconds.
    pub server_recv_ts_us: u64,
    /// Relay monotonic transmit timestamp in microseconds.
    pub server_send_ts_us: u64,
    /// Echoed probe sequence number.
    pub sequence: u32,
    /// Node load ratio in permille (`0..=1000`, where `600` = 60% capacity threshold).
    pub load_permille: u16,
    /// Whether this relay node is currently in `SIGUSR1` graceful drain mode.
    pub draining: bool,
    /// Zero-padded ASCII region tag (up to 16 bytes, e.g. `us-east`, `eu-central`).
    pub region_tag: [u8; 16],
}

impl RttProbeReply {
    /// Fixed wire size in bytes (48 bytes, 4-byte aligned).
    pub const WIRE_LEN: usize = 48;

    /// Builds a fixed-size region tag from an ASCII region name.
    #[must_use]
    pub fn pack_region_tag(region: &str) -> [u8; 16] {
        let mut tag = [0u8; 16];
        let raw = region.as_bytes();
        let copy_len = raw.len().min(16);
        tag[..copy_len].copy_from_slice(&raw[..copy_len]);
        tag
    }

    /// Extracts the UTF-8 region string without trailing NUL padding.
    #[must_use]
    pub fn region_str(&self) -> &str {
        let end = self
            .region_tag
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.region_tag.len());
        std::str::from_utf8(&self.region_tag[..end]).unwrap_or("unknown")
    }

    /// Computes pure round-trip network latency in microseconds given `client_recv_ts_us`,
    /// subtracting server internal turnaround (`server_send_ts_us - server_recv_ts_us`).
    #[must_use]
    pub const fn measured_rtt_us(&self, client_recv_ts_us: u64) -> u64 {
        let total = client_recv_ts_us.saturating_sub(self.client_send_ts_us);
        let server_turnaround = self
            .server_send_ts_us
            .saturating_sub(self.server_recv_ts_us);
        total.saturating_sub(server_turnaround)
    }

    /// Encodes this probe reply into a 48-byte stack array with zero heap allocations.
    pub fn encode_into(&self, dst: &mut [u8; Self::WIRE_LEN]) {
        dst[0..8].copy_from_slice(&self.client_send_ts_us.to_be_bytes());
        dst[8..16].copy_from_slice(&self.server_recv_ts_us.to_be_bytes());
        dst[16..24].copy_from_slice(&self.server_send_ts_us.to_be_bytes());
        dst[24..28].copy_from_slice(&self.sequence.to_be_bytes());
        dst[28..30].copy_from_slice(&self.load_permille.to_be_bytes());
        dst[30] = u8::from(self.draining);
        dst[31] = 0; // reserved alignment byte
        dst[32..48].copy_from_slice(&self.region_tag);
    }

    /// Decodes a 48-byte wire slice into an `RttProbeReply`.
    #[must_use]
    pub fn decode(src: &[u8]) -> Option<Self> {
        if src.len() != Self::WIRE_LEN {
            return None;
        }
        let client_send_ts_us = u64::from_be_bytes([
            src[0], src[1], src[2], src[3], src[4], src[5], src[6], src[7],
        ]);
        let server_recv_ts_us = u64::from_be_bytes([
            src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
        ]);
        let server_send_ts_us = u64::from_be_bytes([
            src[16], src[17], src[18], src[19], src[20], src[21], src[22], src[23],
        ]);
        let sequence = u32::from_be_bytes([src[24], src[25], src[26], src[27]]);
        let load_permille = u16::from_be_bytes([src[28], src[29]]);
        let draining = src[30] != 0;
        let mut region_tag = [0u8; 16];
        region_tag.copy_from_slice(&src[32..48]);
        Some(Self {
            client_send_ts_us,
            server_recv_ts_us,
            server_send_ts_us,
            sequence,
            load_permille,
            draining,
            region_tag,
        })
    }
}

/// Computes the exact median of 3 RTT measurements in microseconds.
#[must_use]
pub fn median_of_three_us(mut samples: [u64; 3]) -> u64 {
    samples.sort_unstable();
    samples[1]
}

/// Combined dual-peer RTT candidate for optimal relay node selection (`F6-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualPeerRegionCandidate {
    /// Region or node identifier.
    pub region: String,
    /// Host-to-node median RTT in microseconds.
    pub host_rtt_us: u64,
    /// Client-to-node median RTT in microseconds.
    pub client_rtt_us: u64,
    /// Current node load permille (`0..=1000`).
    pub load_permille: u16,
    /// Whether the node is draining and rejecting new allocations.
    pub draining: bool,
}

impl DualPeerRegionCandidate {
    /// Combined dual-peer round-trip latency sum (`host_rtt_us + client_rtt_us`).
    #[must_use]
    pub const fn combined_rtt_us(&self) -> u64 {
        self.host_rtt_us.saturating_add(self.client_rtt_us)
    }
}

/// Selects the optimal non-draining relay node minimizing `host_rtt_us + client_rtt_us`,
/// breaking ties by lower `load_permille`.
#[must_use]
pub fn select_optimal_region(
    candidates: &[DualPeerRegionCandidate],
) -> Option<&DualPeerRegionCandidate> {
    candidates
        .iter()
        .filter(|c| !c.draining)
        .min_by_key(|c| (c.combined_rtt_us(), c.load_permille))
}

/// Evaluates the background session migration hysteresis policy (`F6-12`):
/// migrate only when an alternate node improves combined RTT by at least `15 ms` (`15_000 µs`)
/// continuously for at least `10 s` (`10_000 ms`).
#[must_use]
pub const fn should_migrate_relay_node(
    current_combined_rtt_us: u64,
    best_combined_rtt_us: u64,
    sustained_duration_ms: u64,
) -> bool {
    const MIN_IMPROVEMENT_US: u64 = 15_000;
    const MIN_SUSTAINED_MS: u64 = 10_000;
    current_combined_rtt_us.saturating_sub(best_combined_rtt_us) >= MIN_IMPROVEMENT_US
        && sustained_duration_ms >= MIN_SUSTAINED_MS
}
