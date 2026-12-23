//! Lock-free single-word atomic token-bucket soft-throttler (`2 Mbps` over-quota video shaping).
//!
//! When a billing entity exceeds its monthly official TURN quota, video channels are shaped to
//! `2 Mbps` (`250,000 bytes/s`) without terminating the allocation, while interactive channels
//! (`Audio`, `PTY`, `Input`, `Control`, `Agent`) bypass the video throttler completely.
//!
//! A client that shapes its own video binds its channel as `Interactive`. A browser cannot send
//! the attribute, and everything it does shares one 5-tuple, so an untagged channel is `Mixed`:
//! it gets room for the shaped video plus sound, input and terminals, and a burst long enough
//! for a keyframe, instead of losing keystrokes and pictures to a video-only budget.

use std::sync::atomic::{AtomicU64, Ordering};

/// Applies `update` to `cell` with a compare-and-swap retry loop and returns the previous value
/// (`Ok`) when the closure produced a new value, or the observed value (`Err`) when it declined.
///
/// Equivalent to the standard library's atomic update helper, written out so the crate builds
/// warning-free on every supported toolchain regardless of how that helper is named.
pub(crate) fn atomic_try_update(
    cell: &AtomicU64,
    mut update: impl FnMut(u64) -> Option<u64>,
) -> Result<u64, u64> {
    let mut current = cell.load(Ordering::Acquire);
    loop {
        let Some(next) = update(current) else {
            return Err(current);
        };
        match cell.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(previous) => return Ok(previous),
            Err(observed) => current = observed,
        }
    }
}

/// Default soft-throttle bit rate for over-quota video streams (`2 Mbps` = `2,000,000 bits/s`).
pub const DEFAULT_VIDEO_SOFT_THROTTLE_BPS: u64 = 2_000_000;

/// Default token-bucket burst window in milliseconds (`100 ms` = `25,000 bytes` at `2 Mbps`).
pub const DEFAULT_BURST_WINDOW_MS: u64 = 100;

/// Rate of an untagged (`Mixed`) channel relative to the video soft-throttle, in percent.
pub const MIXED_RATE_PERCENT: u64 = 150;

/// Burst window of an untagged (`Mixed`) channel: a keyframe leaves its sender within one frame.
pub const MIXED_BURST_WINDOW_MS: u64 = 1_000;

const TOKENS_BITS: u32 = 26;
const TOKENS_MASK: u64 = (1u64 << TOKENS_BITS) - 1; // 67,108,863 bytes max burst
const TICK_MASK: u64 = (1u64 << (64 - TOKENS_BITS)) - 1; // 38 bits @ 16 µs = 50.9 days
const TICKS_PER_SEC: u64 = 62_500; // 1_000_000 µs / 16 µs
const UNINITIALIZED_PACKED: u64 = u64::MAX;

/// Logical traffic class bound to a TURN channel without inspecting encrypted payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrafficClass {
    /// High-bandwidth media or bulk stream subject to `2 Mbps` soft-throttling when over quota.
    Video,
    /// Latency-critical low-bandwidth interactive stream (`Audio`, `PTY`, `Input`, `Control`, `Agent`)
    /// exempt from over-quota video soft-throttling.
    Interactive,
    /// Untagged: video and interactive traffic of one client on the same 5-tuple.
    #[default]
    Mixed,
}

impl TrafficClass {
    /// Encodes this traffic class into a single attribute byte.
    #[must_use]
    pub const fn to_wire_byte(self) -> u8 {
        match self {
            Self::Video => 0,
            Self::Interactive => 1,
            Self::Mixed => 2,
        }
    }

    /// Decodes a wire byte into a `TrafficClass`.
    #[must_use]
    pub const fn from_wire_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Video),
            1 => Some(Self::Interactive),
            2 => Some(Self::Mixed),
            _ => None,
        }
    }
}

/// Lock-free token bucket backed by a single `AtomicU64` CAS state word.
///
/// Zero mutexes, zero heap allocations, and deterministic to `16 µs` ticks.
#[derive(Debug)]
pub struct AtomicTokenBucket {
    rate_bps: AtomicU64,
    burst_bytes: AtomicU64,
    burst_window_ms: u64,
    packed_state: AtomicU64,
}

impl AtomicTokenBucket {
    /// Creates a new lock-free token bucket configured for `rate_bps` bits per second.
    #[must_use]
    pub fn new(rate_bps: u64) -> Self {
        Self::with_burst_window_ms(rate_bps, DEFAULT_BURST_WINDOW_MS)
    }

    /// Creates a new lock-free token bucket with a custom `burst_window_ms` burst capacity.
    #[must_use]
    pub fn with_burst_window_ms(rate_bps: u64, burst_window_ms: u64) -> Self {
        let clamped_bps = rate_bps.max(8_000);
        let burst = compute_burst_bytes(clamped_bps, burst_window_ms);
        Self {
            rate_bps: AtomicU64::new(clamped_bps),
            burst_bytes: AtomicU64::new(burst),
            burst_window_ms,
            packed_state: AtomicU64::new(UNINITIALIZED_PACKED),
        }
    }

    /// Dynamically updates the target bit rate (`bits/s`) without taking any lock.
    pub fn set_rate_bps(&self, rate_bps: u64) {
        let clamped_bps = rate_bps.max(8_000);
        let burst = compute_burst_bytes(clamped_bps, self.burst_window_ms);
        self.rate_bps.store(clamped_bps, Ordering::Release);
        self.burst_bytes.store(burst, Ordering::Release);
    }

    /// Current configured bit-rate limit in bits per second.
    #[must_use]
    pub fn rate_bps(&self) -> u64 {
        self.rate_bps.load(Ordering::Acquire)
    }

    /// Attempts to consume `packet_bytes` at `now_monotonic_us` microseconds.
    ///
    /// Returns `true` if allowed, or `false` if the packet exceeds the token bucket and must be shed.
    #[must_use]
    pub fn try_consume(&self, packet_bytes: usize, now_monotonic_us: u64) -> bool {
        let Ok(needed) = u64::try_from(packet_bytes) else {
            return false;
        };
        let rate_bytes_per_sec = (self.rate_bps.load(Ordering::Relaxed) / 8).max(1);
        let burst = self
            .burst_bytes
            .load(Ordering::Relaxed)
            .clamp(1_500, TOKENS_MASK);

        if needed > burst {
            return false;
        }

        let now_tick = (now_monotonic_us >> 4) & TICK_MASK;

        atomic_try_update(&self.packed_state, |current| {
            let (new_tick, new_avail) = if current == UNINITIALIZED_PACKED {
                (now_tick, burst)
            } else {
                let last_tick = (current >> TOKENS_BITS) & TICK_MASK;
                let avail = (current & TOKENS_MASK).min(burst);
                let elapsed_ticks = now_tick.wrapping_sub(last_tick) & TICK_MASK;

                if elapsed_ticks >= TICKS_PER_SEC.saturating_mul(16) || avail >= burst {
                    (now_tick, burst)
                } else {
                    let added_u128 = (u128::from(elapsed_ticks)
                        .saturating_mul(u128::from(rate_bytes_per_sec)))
                        / u128::from(TICKS_PER_SEC);
                    if added_u128 == 0 {
                        (last_tick, avail)
                    } else {
                        let added = u64::try_from(added_u128).unwrap_or(burst);
                        let capped = avail.saturating_add(added).min(burst);
                        if capped >= burst {
                            (now_tick, burst)
                        } else {
                            let used_ticks_u128 = (u128::from(added)
                                .saturating_mul(u128::from(TICKS_PER_SEC)))
                                / u128::from(rate_bytes_per_sec);
                            let used_ticks =
                                u64::try_from(used_ticks_u128).unwrap_or(elapsed_ticks);
                            let advanced_tick = last_tick.wrapping_add(used_ticks) & TICK_MASK;
                            (advanced_tick, capped)
                        }
                    }
                }
            };

            if new_avail >= needed {
                let remaining = new_avail - needed;
                Some((new_tick << TOKENS_BITS) | (remaining & TOKENS_MASK))
            } else {
                None
            }
        })
        .is_ok()
    }
}

fn compute_burst_bytes(rate_bps: u64, burst_window_ms: u64) -> u64 {
    let rate_bytes_per_sec = (rate_bps / 8).max(1);
    let window = burst_window_ms.max(10);
    let raw = (rate_bytes_per_sec.saturating_mul(window)) / 1_000;
    // Guarantee at least 2 standard 1500-byte MTU frames can pass back-to-back.
    raw.clamp(3_000, TOKENS_MASK)
}
