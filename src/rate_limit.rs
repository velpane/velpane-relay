//! Sharded, bounded-memory per-source-IP token-bucket flood protection for TURN `Allocate` requests.
//!
//! Protects `velpane-relay` against both unauthenticated UDP `401` challenge reflection floods
//! and authenticated PBKDF/HMAC + ephemeral socket exhaustion floods without ever touching or
//! slowing down active `ChannelData` (`0x4000..=0x7FFF`) media packets.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Mutex;

/// Default sustained TURN `Allocate` refill rate per source IP (`16` requests/second).
pub const DEFAULT_ALLOCATE_RATE_PER_IP_PER_SEC: u32 = 16;

/// Default TURN `Allocate` burst allowance per source IP (`32` requests — sufficient for 16
/// simultaneous clients behind a shared office NAT completing `401` + authenticated `Allocate`).
pub const DEFAULT_ALLOCATE_BURST_PER_IP: u32 = 32;

const RATE_SHARD_COUNT: usize = 64;
const MAX_TRACKED_IPS_PER_SHARD: usize = 1_024;
const MICRO_TOKENS_PER_REQUEST: u64 = 1_000_000;

#[derive(Clone, Copy)]
struct IpBucketEntry {
    micro_tokens: u64,
    last_seen_us: u64,
}

#[derive(Default)]
struct RateShard {
    entries: HashMap<IpAddr, IpBucketEntry>,
}

/// Bounded 64-shard per-source-IP token-bucket rate limiter for TURN `Allocate` control packets.
pub struct PerIpAllocateRateLimiter {
    shards: Box<[Mutex<RateShard>; RATE_SHARD_COUNT]>,
    rate_per_sec: u64,
    burst_micro_tokens: u64,
}

impl std::fmt::Debug for PerIpAllocateRateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PerIpAllocateRateLimiter")
            .field("rate_per_sec", &self.rate_per_sec)
            .field(
                "burst_requests",
                &(self.burst_micro_tokens / MICRO_TOKENS_PER_REQUEST),
            )
            .finish()
    }
}

impl Default for PerIpAllocateRateLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_ALLOCATE_RATE_PER_IP_PER_SEC,
            DEFAULT_ALLOCATE_BURST_PER_IP,
        )
    }
}

impl PerIpAllocateRateLimiter {
    /// Creates a sharded per-IP `Allocate` token-bucket rate limiter.
    #[must_use]
    pub fn new(rate_per_sec: u32, burst_requests: u32) -> Self {
        let clamped_rate = u64::from(rate_per_sec.max(1));
        let clamped_burst =
            u64::from(burst_requests.max(1)).saturating_mul(MICRO_TOKENS_PER_REQUEST);
        let shards: [Mutex<RateShard>; RATE_SHARD_COUNT] =
            std::array::from_fn(|_| Mutex::new(RateShard::default()));
        Self {
            shards: Box::new(shards),
            rate_per_sec: clamped_rate,
            burst_micro_tokens: clamped_burst,
        }
    }

    /// Attempts to consume 1 `Allocate` token for `source_ip` at `now_monotonic_us`.
    ///
    /// Returns `true` if admitted, or `false` if `source_ip` has exhausted its burst allowance.
    #[must_use]
    pub fn try_admit(&self, source_ip: IpAddr, now_monotonic_us: u64) -> bool {
        let key = canonical_ip_key(source_ip);
        let shard_idx = shard_for_ip(key);
        let Ok(mut guard) = self.shards[shard_idx].lock() else {
            return false;
        };

        if let Some(entry) = guard.entries.get_mut(&key) {
            let elapsed_us = now_monotonic_us.saturating_sub(entry.last_seen_us);
            // 1 elapsed_us * rate_per_sec = rate_per_sec micro-tokens (since 1_000_000 µs = 1s
            // and 1_000_000 micro-tokens = 1 request).
            let refill = elapsed_us.saturating_mul(self.rate_per_sec);
            let updated = entry
                .micro_tokens
                .saturating_add(refill)
                .min(self.burst_micro_tokens);
            entry.last_seen_us = now_monotonic_us;

            if updated >= MICRO_TOKENS_PER_REQUEST {
                entry.micro_tokens = updated - MICRO_TOKENS_PER_REQUEST;
                return true;
            }
            entry.micro_tokens = updated;
            return false;
        }

        if guard.entries.len() >= MAX_TRACKED_IPS_PER_SHARD
            && let Some(oldest_ip) = guard
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_seen_us)
                .map(|(&ip, _)| ip)
        {
            guard.entries.remove(&oldest_ip);
        }

        let remaining = self
            .burst_micro_tokens
            .saturating_sub(MICRO_TOKENS_PER_REQUEST);
        guard.entries.insert(
            key,
            IpBucketEntry {
                micro_tokens: remaining,
                last_seen_us: now_monotonic_us,
            },
        );
        true
    }
}

const fn canonical_ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn shard_for_ip(ip: IpAddr) -> usize {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    ip.hash(&mut hasher);
    let h = hasher.finish();
    let mixed = h ^ (h >> 32);
    (mixed as usize) & (RATE_SHARD_COUNT - 1)
}
