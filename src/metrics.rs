//! Lock-free Prometheus metrics registry for `velpane-relay`.
//!
//! All fast-path observations (`velpane_relay_forward_ms`, byte counters, packet counters,
//! and drop counters) execute strictly with `Ordering::Relaxed` atomic increments—zero locks,
//! zero floating-point operations on the hot path, and zero heap allocations.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Upper bounds in nanoseconds for `velpane_relay_forward_ms` buckets:
/// `0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 0.75, 1.0, 2.0, 5.0` ms.
const FORWARD_BUCKET_BOUNDS_NS: [u64; 10] = [
    10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 750_000, 1_000_000, 2_000_000, 5_000_000,
];

const FORWARD_BUCKET_LABELS: [&str; 10] = [
    "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "0.75", "1.0", "2.0", "5.0",
];

/// Upper bounds in microseconds for `velpane_relay_revocation_duration_ms` buckets:
/// `0.1, 0.5, 1.0, 5.0, 10.0, 25.0, 50.0, 100.0` ms.
const REVOKE_BUCKET_BOUNDS_US: [u64; 8] = [100, 500, 1_000, 5_000, 10_000, 25_000, 50_000, 100_000];

const REVOKE_BUCKET_LABELS: [&str; 8] =
    ["0.1", "0.5", "1.0", "5.0", "10.0", "25.0", "50.0", "100.0"];

/// Reason label classification for dropped packets (`velpane_relay_dropped_packets_total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Over-quota video packet shed by the `2 Mbps` soft-throttler.
    Throttle,
    /// Peer packet rejected because no active TURN permission exists for peer IP.
    Unpermitted,
    /// Malformed STUN/TURN or `ChannelData` wire framing.
    Malformed,
    /// Entity or allocation was revoked.
    Revoked,
    /// TURN authentication (`401`/`438`) failed.
    AuthFailed,
    /// Raw TLS `ClientHello` / Handshake record (`0x16 0x03 ...`) arrived on an unencrypted plain TCP listener.
    UnexpectedTlsRecordOnPlainTcp,
    /// Invalid, truncated, or untrusted-source HAProxy PROXY Protocol v2 header rejected on TCP.
    ProxyProtocolRejected,
    /// TURN `Allocate` request shed by the per-source-IP flood rate limiter.
    AllocateRateLimited,
    /// TLS handshake on the TLS-terminating TCP listener failed or timed out.
    TlsHandshakeFailed,
}

/// Lock-free metrics store shared across UDP/TCP workers and internal HTTP `/metrics`.
#[derive(Debug)]
pub struct RelayMetrics {
    forward_buckets: [AtomicU64; 11],
    forward_sum_ns: AtomicU64,
    forward_count: AtomicU64,

    revoke_buckets: [AtomicU64; 9],
    revoke_sum_us: AtomicU64,
    revoke_count: AtomicU64,

    active_allocations: AtomicU64,
    relayed_ingress_bytes: AtomicU64,
    relayed_egress_bytes: AtomicU64,
    relayed_packets: AtomicU64,

    dropped_throttle: AtomicU64,
    dropped_unpermitted: AtomicU64,
    dropped_malformed: AtomicU64,
    dropped_revoked: AtomicU64,
    dropped_auth_failed: AtomicU64,
    dropped_unexpected_tls: AtomicU64,
    dropped_tls_handshake_failed: AtomicU64,
    dropped_proxy_v2_rejected: AtomicU64,
    dropped_allocate_rate_limited: AtomicU64,

    revocations_total: AtomicU64,
    rtt_probes_total: AtomicU64,
    usage_batches_total: AtomicU64,
    usage_failures_total: AtomicU64,
    draining: AtomicBool,
}

impl Default for RelayMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayMetrics {
    /// Creates an initialized zeroed metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            forward_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            forward_sum_ns: AtomicU64::new(0),
            forward_count: AtomicU64::new(0),
            revoke_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            revoke_sum_us: AtomicU64::new(0),
            revoke_count: AtomicU64::new(0),
            active_allocations: AtomicU64::new(0),
            relayed_ingress_bytes: AtomicU64::new(0),
            relayed_egress_bytes: AtomicU64::new(0),
            relayed_packets: AtomicU64::new(0),
            dropped_throttle: AtomicU64::new(0),
            dropped_unpermitted: AtomicU64::new(0),
            dropped_malformed: AtomicU64::new(0),
            dropped_revoked: AtomicU64::new(0),
            dropped_auth_failed: AtomicU64::new(0),
            dropped_unexpected_tls: AtomicU64::new(0),
            dropped_tls_handshake_failed: AtomicU64::new(0),
            dropped_proxy_v2_rejected: AtomicU64::new(0),
            dropped_allocate_rate_limited: AtomicU64::new(0),
            revocations_total: AtomicU64::new(0),
            rtt_probes_total: AtomicU64::new(0),
            usage_batches_total: AtomicU64::new(0),
            usage_failures_total: AtomicU64::new(0),
            draining: AtomicBool::new(false),
        }
    }

    /// Records a single packet's internal forwarding turnaround (`recv -> send`) in nanoseconds.
    #[inline]
    pub fn record_forward_packet_ns(&self, elapsed_ns: u64, ingress_bytes: u64, egress_bytes: u64) {
        let idx = FORWARD_BUCKET_BOUNDS_NS
            .iter()
            .position(|&bound| elapsed_ns <= bound)
            .unwrap_or(FORWARD_BUCKET_BOUNDS_NS.len());
        self.forward_buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.forward_sum_ns.fetch_add(elapsed_ns, Ordering::Relaxed);
        self.forward_count.fetch_add(1, Ordering::Relaxed);
        self.relayed_ingress_bytes
            .fetch_add(ingress_bytes, Ordering::Relaxed);
        self.relayed_egress_bytes
            .fetch_add(egress_bytes, Ordering::Relaxed);
        self.relayed_packets.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the dropped packet counter for `reason`.
    #[inline]
    pub fn inc_dropped(&self, reason: DropReason) {
        let counter = match reason {
            DropReason::Throttle => &self.dropped_throttle,
            DropReason::Unpermitted => &self.dropped_unpermitted,
            DropReason::Malformed => &self.dropped_malformed,
            DropReason::Revoked => &self.dropped_revoked,
            DropReason::AuthFailed => &self.dropped_auth_failed,
            DropReason::UnexpectedTlsRecordOnPlainTcp => &self.dropped_unexpected_tls,
            DropReason::ProxyProtocolRejected => &self.dropped_proxy_v2_rejected,
            DropReason::AllocateRateLimited => &self.dropped_allocate_rate_limited,
            DropReason::TlsHandshakeFailed => &self.dropped_tls_handshake_failed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Updates the active allocation gauge.
    #[inline]
    pub fn set_active_allocations(&self, count: u64) {
        self.active_allocations.store(count, Ordering::Release);
    }

    /// Current active allocation count.
    #[must_use]
    pub fn active_allocations(&self) -> u64 {
        self.active_allocations.load(Ordering::Acquire)
    }

    /// Total relayed packets across all allocations.
    #[must_use]
    pub fn relayed_packets(&self) -> u64 {
        self.relayed_packets.load(Ordering::Relaxed)
    }

    /// Total relayed egress bytes across all allocations.
    #[must_use]
    pub fn relayed_egress_bytes(&self) -> u64 {
        self.relayed_egress_bytes.load(Ordering::Relaxed)
    }

    /// Total packets dropped for `reason`.
    #[must_use]
    pub fn dropped_packets(&self, reason: DropReason) -> u64 {
        match reason {
            DropReason::Throttle => self.dropped_throttle.load(Ordering::Relaxed),
            DropReason::Unpermitted => self.dropped_unpermitted.load(Ordering::Relaxed),
            DropReason::Malformed => self.dropped_malformed.load(Ordering::Relaxed),
            DropReason::Revoked => self.dropped_revoked.load(Ordering::Relaxed),
            DropReason::AuthFailed => self.dropped_auth_failed.load(Ordering::Relaxed),
            DropReason::UnexpectedTlsRecordOnPlainTcp => {
                self.dropped_unexpected_tls.load(Ordering::Relaxed)
            }
            DropReason::ProxyProtocolRejected => {
                self.dropped_proxy_v2_rejected.load(Ordering::Relaxed)
            }
            DropReason::AllocateRateLimited => {
                self.dropped_allocate_rate_limited.load(Ordering::Relaxed)
            }
            DropReason::TlsHandshakeFailed => {
                self.dropped_tls_handshake_failed.load(Ordering::Relaxed)
            }
        }
    }

    /// Records an entity revocation sweep duration in microseconds.
    pub fn record_revocation_us(&self, elapsed_us: u64) {
        let idx = REVOKE_BUCKET_BOUNDS_US
            .iter()
            .position(|&bound| elapsed_us <= bound)
            .unwrap_or(REVOKE_BUCKET_BOUNDS_US.len());
        self.revoke_buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.revoke_sum_us.fetch_add(elapsed_us, Ordering::Relaxed);
        self.revoke_count.fetch_add(1, Ordering::Relaxed);
        self.revocations_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the RTT probe responder counter.
    #[inline]
    pub fn inc_rtt_probes(&self) {
        self.rtt_probes_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Total RTT probe requests answered.
    #[must_use]
    pub fn rtt_probes_total(&self) -> u64 {
        self.rtt_probes_total.load(Ordering::Relaxed)
    }

    /// Records a completed 10-second usage report batch attempt.
    pub fn record_usage_batch(&self, succeeded: bool) {
        self.usage_batches_total.fetch_add(1, Ordering::Relaxed);
        if !succeeded {
            self.usage_failures_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Sets or clears graceful drain state (`SIGUSR1`).
    pub fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::Release);
    }

    /// Returns `true` when the relay is draining (`SIGUSR1`).
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    /// Renders all metrics in Prometheus text exposition format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self, region: &str) -> String {
        let safe_region = sanitize_label_value(region);
        let mut out = String::with_capacity(4096);

        let _ = writeln!(
            out,
            "# HELP velpane_relay_forward_ms Per-packet internal relay forwarding latency in milliseconds."
        );
        let _ = writeln!(out, "# TYPE velpane_relay_forward_ms histogram");
        let mut cumulative = 0u64;
        for (i, label) in FORWARD_BUCKET_LABELS.iter().enumerate() {
            cumulative = cumulative.saturating_add(self.forward_buckets[i].load(Ordering::Relaxed));
            let _ = writeln!(
                out,
                "velpane_relay_forward_ms_bucket{{region=\"{safe_region}\",le=\"{label}\"}} {cumulative}"
            );
        }
        cumulative = cumulative.saturating_add(self.forward_buckets[10].load(Ordering::Relaxed));
        let _ = writeln!(
            out,
            "velpane_relay_forward_ms_bucket{{region=\"{safe_region}\",le=\"+Inf\"}} {cumulative}"
        );
        let sum_ms = (self.forward_sum_ns.load(Ordering::Relaxed) as f64) / 1_000_000.0;
        let count = self.forward_count.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "velpane_relay_forward_ms_sum{{region=\"{safe_region}\"}} {sum_ms:.6}"
        );
        let _ = writeln!(
            out,
            "velpane_relay_forward_ms_count{{region=\"{safe_region}\"}} {count}"
        );

        let _ = writeln!(
            out,
            "# HELP velpane_relay_active_allocations Number of active RFC 8656 TURN allocations."
        );
        let _ = writeln!(out, "# TYPE velpane_relay_active_allocations gauge");
        let _ = writeln!(
            out,
            "velpane_relay_active_allocations{{region=\"{safe_region}\"}} {}",
            self.active_allocations()
        );

        let _ = writeln!(
            out,
            "# HELP velpane_relay_relayed_bytes_total Total opaque ciphertext bytes forwarded by direction."
        );
        let _ = writeln!(out, "# TYPE velpane_relay_relayed_bytes_total counter");
        let _ = writeln!(
            out,
            "velpane_relay_relayed_bytes_total{{region=\"{safe_region}\",direction=\"ingress\"}} {}",
            self.relayed_ingress_bytes.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "velpane_relay_relayed_bytes_total{{region=\"{safe_region}\",direction=\"egress\"}} {}",
            self.relayed_egress_bytes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP velpane_relay_relayed_packets_total Total opaque ciphertext packets forwarded."
        );
        let _ = writeln!(out, "# TYPE velpane_relay_relayed_packets_total counter");
        let _ = writeln!(
            out,
            "velpane_relay_relayed_packets_total{{region=\"{safe_region}\"}} {}",
            self.relayed_packets()
        );

        let _ = writeln!(
            out,
            "# HELP velpane_relay_dropped_packets_total Total packets dropped by reason."
        );
        let _ = writeln!(out, "# TYPE velpane_relay_dropped_packets_total counter");
        for (label, reason) in [
            ("throttle", DropReason::Throttle),
            ("unpermitted", DropReason::Unpermitted),
            ("malformed", DropReason::Malformed),
            ("revoked", DropReason::Revoked),
            ("auth_failed", DropReason::AuthFailed),
            (
                "unexpected_tls_on_plain_tcp",
                DropReason::UnexpectedTlsRecordOnPlainTcp,
            ),
            ("proxy_protocol_rejected", DropReason::ProxyProtocolRejected),
            ("allocate_rate_limited", DropReason::AllocateRateLimited),
            ("tls_handshake_failed", DropReason::TlsHandshakeFailed),
        ] {
            let _ = writeln!(
                out,
                "velpane_relay_dropped_packets_total{{region=\"{safe_region}\",reason=\"{label}\"}} {}",
                self.dropped_packets(reason)
            );
        }

        let _ = writeln!(
            out,
            "# HELP velpane_relay_revocations_total Total administrative billing-entity revocations executed."
        );
        let _ = writeln!(out, "# TYPE velpane_relay_revocations_total counter");
        let _ = writeln!(
            out,
            "velpane_relay_revocations_total{{region=\"{safe_region}\"}} {}",
            self.revocations_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP velpane_relay_revocation_duration_ms Time taken to close all allocations for a revoked entity."
        );
        let _ = writeln!(out, "# TYPE velpane_relay_revocation_duration_ms histogram");
        let mut rev_cum = 0u64;
        for (i, label) in REVOKE_BUCKET_LABELS.iter().enumerate() {
            rev_cum = rev_cum.saturating_add(self.revoke_buckets[i].load(Ordering::Relaxed));
            let _ = writeln!(
                out,
                "velpane_relay_revocation_duration_ms_bucket{{region=\"{safe_region}\",le=\"{label}\"}} {rev_cum}"
            );
        }
        rev_cum = rev_cum.saturating_add(self.revoke_buckets[8].load(Ordering::Relaxed));
        let _ = writeln!(
            out,
            "velpane_relay_revocation_duration_ms_bucket{{region=\"{safe_region}\",le=\"+Inf\"}} {rev_cum}"
        );
        let rev_sum_ms = (self.revoke_sum_us.load(Ordering::Relaxed) as f64) / 1_000.0;
        let rev_cnt = self.revoke_count.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "velpane_relay_revocation_duration_ms_sum{{region=\"{safe_region}\"}} {rev_sum_ms:.6}"
        );
        let _ = writeln!(
            out,
            "velpane_relay_revocation_duration_ms_count{{region=\"{safe_region}\"}} {rev_cnt}"
        );

        let _ = writeln!(
            out,
            "# HELP velpane_relay_rtt_probes_total Total STUN RTT probes answered."
        );
        let _ = writeln!(out, "# TYPE velpane_relay_rtt_probes_total counter");
        let _ = writeln!(
            out,
            "velpane_relay_rtt_probes_total{{region=\"{safe_region}\"}} {}",
            self.rtt_probes_total()
        );

        let _ = writeln!(
            out,
            "# HELP velpane_relay_draining Whether this node is in graceful drain mode (1 = draining)."
        );
        let _ = writeln!(out, "# TYPE velpane_relay_draining gauge");
        let _ = writeln!(
            out,
            "velpane_relay_draining{{region=\"{safe_region}\"}} {}",
            u8::from(self.is_draining())
        );

        out
    }
}

fn sanitize_label_value(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(32)
        .collect()
}
