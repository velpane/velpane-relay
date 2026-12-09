//! Monotonic and wall-clock time abstraction for deterministic testing.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Time source providing both Unix epoch wall time (for `turn-rest` credential expiry)
/// and monotonic nanoseconds (for allocation lifetimes, permissions, RTT probes, and token buckets).
pub trait Clock: std::fmt::Debug + Send + Sync + 'static {
    /// Current Unix timestamp in whole seconds since `1970-01-01T00:00:00Z`.
    fn now_unix_secs(&self) -> u64;

    /// Monotonic nanoseconds elapsed since clock initialization.
    fn now_monotonic_ns(&self) -> u64;

    /// Monotonic microseconds elapsed since clock initialization.
    fn now_monotonic_us(&self) -> u64 {
        self.now_monotonic_ns() / 1_000
    }
}

/// Production OS clock backed by `SystemTime` and monotonic `Instant`.
#[derive(Debug, Clone)]
pub struct SystemClock {
    base_instant: Instant,
}

impl SystemClock {
    /// Creates a new OS-backed clock anchored at the current monotonic instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            base_instant: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn now_monotonic_ns(&self) -> u64 {
        let nanos = self.base_instant.elapsed().as_nanos();
        u64::try_from(nanos).unwrap_or(u64::MAX)
    }
}

/// Deterministic manual clock for unit and integration tests (zero sleeps required).
#[derive(Debug, Clone)]
pub struct TestClock {
    unix_secs: Arc<AtomicU64>,
    monotonic_ns: Arc<AtomicU64>,
}

impl TestClock {
    /// Creates a deterministic test clock starting at `unix_secs` and `1` second monotonic offset.
    #[must_use]
    pub fn at_unix_secs(unix_secs: u64) -> Self {
        Self {
            unix_secs: Arc::new(AtomicU64::new(unix_secs)),
            monotonic_ns: Arc::new(AtomicU64::new(1_000_000_000)),
        }
    }

    /// Advances both monotonic time and Unix wall time by `duration`.
    pub fn advance(&self, duration: Duration) {
        let add_ns = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        let prev_ns = self.monotonic_ns.fetch_add(add_ns, Ordering::AcqRel);
        let total_secs_delta = ((prev_ns % 1_000_000_000) + add_ns) / 1_000_000_000;
        if total_secs_delta > 0 {
            self.unix_secs.fetch_add(total_secs_delta, Ordering::AcqRel);
        }
    }

    /// Advances both monotonic and Unix time by `secs` seconds.
    pub fn advance_secs(&self, secs: u64) {
        self.advance(Duration::from_secs(secs));
    }

    /// Advances monotonic time (and Unix time across second boundaries) by `ms` milliseconds.
    pub fn advance_ms(&self, ms: u64) {
        self.advance(Duration::from_millis(ms));
    }

    /// Advances monotonic time by `us` microseconds.
    pub fn advance_us(&self, us: u64) {
        self.advance(Duration::from_micros(us));
    }

    /// Simulates a wall-clock rollback while keeping monotonic time untouched.
    pub fn set_wall_clock_unix_secs(&self, unix_secs: u64) {
        self.unix_secs.store(unix_secs, Ordering::Release);
    }
}

impl Clock for TestClock {
    fn now_unix_secs(&self) -> u64 {
        self.unix_secs.load(Ordering::Acquire)
    }

    fn now_monotonic_ns(&self) -> u64 {
        self.monotonic_ns.load(Ordering::Acquire)
    }
}
