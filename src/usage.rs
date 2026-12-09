//! Asynchronous 10-second usage batch reporter hook (`F6-04`, `deployment/01 §3.3`).
//!
//! Forwarding tasks only increment per-entity `Ordering::Relaxed` atomic byte counters.
//! Every 10 seconds, a background task atomically drains non-zero deltas and posts a single
//! batch to the configured control-plane usage collector without ever blocking the fast path.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use crate::clock::Clock;
#[cfg(unix)]
use crate::loopback::VirtualStreamConnector;
use crate::metrics::RelayMetrics;
use crate::secret::SecretToken;
use crate::table::{EntityUsageDelta, ShardedAllocationTable};

/// Default usage reporting window in seconds (`10s`).
pub const DEFAULT_USAGE_REPORT_INTERVAL_SECS: u64 = 10;

/// Batch usage payload reported every 10 seconds by a relay node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageBatchReport {
    /// Region identifier of this relay node.
    pub region: String,
    /// Unix epoch timestamp when this batch was drained.
    pub reported_at_unix: u64,
    /// Reporting interval length in seconds.
    pub window_secs: u64,
    /// Per-entity byte and packet deltas for the window.
    pub entries: Vec<EntityUsageDelta>,
}

/// Optional quota and revocation state updates piggybacked on the usage batch response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageSyncDirective {
    /// Entities that have exceeded monthly quota and should soft-throttle video to `2 Mbps`.
    #[serde(default)]
    pub over_quota_entities: Vec<String>,
    /// Entities whose quota has reset or upgraded and should clear soft-throttling.
    #[serde(default)]
    pub cleared_quota_entities: Vec<String>,
    /// Entities that must be immediately revoked.
    #[serde(default)]
    pub revoked_entities: Vec<String>,
}

/// Pluggable asynchronous batch sink for 10-second relay usage telemetry.
pub trait UsageReporter: Send + Sync + 'static {
    /// Delivers a non-empty `UsageBatchReport` and optionally returns quota/revocation sync directives.
    fn report_batch<'a>(
        &'a self,
        batch: &'a UsageBatchReport,
    ) -> Pin<Box<dyn Future<Output = Result<UsageSyncDirective, io::Error>> + Send + 'a>>;
}

/// Default zero-dependency usage reporter for standalone self-hosted deployments.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopUsageReporter;

impl UsageReporter for NoopUsageReporter {
    fn report_batch<'a>(
        &'a self,
        _batch: &'a UsageBatchReport,
    ) -> Pin<Box<dyn Future<Output = Result<UsageSyncDirective, io::Error>> + Send + 'a>> {
        Box::pin(async { Ok(UsageSyncDirective::default()) })
    }
}

/// In-memory usage reporter for deterministic unit and E2E testing.
#[derive(Debug, Default)]
pub struct InMemoryUsageReporter {
    batches: Mutex<Vec<UsageBatchReport>>,
    next_directive: Mutex<UsageSyncDirective>,
    fail_next: std::sync::atomic::AtomicBool,
}

impl InMemoryUsageReporter {
    /// Creates an empty in-memory reporter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of all recorded usage batches.
    #[must_use]
    pub fn recorded_batches(&self) -> Vec<UsageBatchReport> {
        self.batches.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Configures the `UsageSyncDirective` returned on subsequent reports.
    pub fn set_directive(&self, directive: UsageSyncDirective) {
        if let Ok(mut g) = self.next_directive.lock() {
            *g = directive;
        }
    }

    /// Injects a transient upstream failure on the next `report_batch` call to test delta requeueing.
    pub fn fail_next_report(&self) {
        self.fail_next
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

impl UsageReporter for InMemoryUsageReporter {
    fn report_batch<'a>(
        &'a self,
        batch: &'a UsageBatchReport,
    ) -> Pin<Box<dyn Future<Output = Result<UsageSyncDirective, io::Error>> + Send + 'a>> {
        Box::pin(async move {
            if self
                .fail_next
                .swap(false, std::sync::atomic::Ordering::AcqRel)
            {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "simulated usage collector outage",
                ));
            }
            if let Ok(mut guard) = self.batches.lock() {
                guard.push(batch.clone());
            }
            let directive = self
                .next_directive
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            Ok(directive)
        })
    }
}

/// Lightweight pure-Rust HTTP/1.1 JSON usage batch reporter for internal VPC / WireGuard endpoints.
#[derive(Debug, Clone)]
pub struct HttpUsageReporter {
    host_header: String,
    connect_target: String,
    path: String,
    bearer_token: Option<SecretToken>,
    timeout: Duration,
    #[cfg(unix)]
    virtual_connector: Option<VirtualStreamConnector>,
}

impl HttpUsageReporter {
    /// Parses an `http://<host>:<port>/<path>` internal collector endpoint URL.
    pub fn from_http_url(
        url: &str,
        bearer_token: Option<SecretToken>,
    ) -> Result<Self, &'static str> {
        let rest = url
            .strip_prefix("http://")
            .ok_or("usage report URL must use internal http:// scheme")?;
        let (authority, raw_path) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (rest, "/".to_owned()),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err("invalid usage report authority");
        }
        let connect_target = if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:80")
        };
        Ok(Self {
            host_header: authority.to_owned(),
            connect_target,
            path: raw_path,
            bearer_token,
            timeout: Duration::from_secs(5),
            #[cfg(unix)]
            virtual_connector: None,
        })
    }

    /// Attaches a kernel `UnixStream` connector for sandboxed HTTP/1.1 wire testing.
    #[cfg(unix)]
    #[must_use]
    pub fn with_virtual_connector(mut self, connector: VirtualStreamConnector) -> Self {
        self.virtual_connector = Some(connector);
        self
    }
}

impl UsageReporter for HttpUsageReporter {
    fn report_batch<'a>(
        &'a self,
        batch: &'a UsageBatchReport,
    ) -> Pin<Box<dyn Future<Output = Result<UsageSyncDirective, io::Error>> + Send + 'a>> {
        Box::pin(async move {
            let body = serde_json::to_vec(batch)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

            let io_fut = async {
                let auth_line = match &self.bearer_token {
                    Some(tok) => {
                        let s = std::str::from_utf8(tok.expose_bytes()).unwrap_or("");
                        format!("Authorization: Bearer {s}\r\n")
                    }
                    None => String::new(),
                };
                let req_head = format!(
                    "POST {} HTTP/1.1\r\n\
                     Host: {}\r\n\
                     Content-Type: application/json\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\
                     {auth_line}\r\n",
                    self.path,
                    self.host_header,
                    body.len()
                );

                #[cfg(unix)]
                if let Some(ref vc) = self.virtual_connector {
                    let client_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 59999));
                    let mut stream = vc.connect_from(client_addr).await?;
                    return write_and_read_http(&mut stream, req_head.as_bytes(), &body).await;
                }

                let mut stream = TcpStream::connect(&self.connect_target).await?;
                write_and_read_http(&mut stream, req_head.as_bytes(), &body).await
            };

            let raw_resp = tokio::time::timeout(self.timeout, io_fut)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "usage report timed out"))??;

            let resp_str = std::str::from_utf8(&raw_resp).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "non-utf8 HTTP response")
            })?;
            let Some((headers, json_body)) = resp_str.split_once("\r\n\r\n") else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed HTTP response",
                ));
            };
            let status_ok = headers.lines().next().is_some_and(|line| {
                line.contains(" 200 ") || line.contains(" 202 ") || line.contains(" 204 ")
            });
            if !status_ok {
                return Err(io::Error::other("usage collector returned non-2xx status"));
            }

            let trimmed = json_body.trim();
            if trimmed.is_empty() {
                return Ok(UsageSyncDirective::default());
            }
            let directive: UsageSyncDirective = serde_json::from_str(trimmed).unwrap_or_default();
            Ok(directive)
        })
    }
}

async fn write_and_read_http<S>(
    stream: &mut S,
    head: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, io::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    stream.write_all(head).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    let mut resp = Vec::with_capacity(1024);
    let mut limited = stream.take(65_536);
    limited.read_to_end(&mut resp).await?;
    Ok(resp)
}

/// Executes a single usage drain-and-report cycle, requeueing deltas on transient failure.
pub async fn flush_usage_once(
    table: &ShardedAllocationTable,
    metrics: &RelayMetrics,
    clock: &dyn Clock,
    region: &str,
    window_secs: u64,
    reporter: &dyn UsageReporter,
) -> Result<usize, io::Error> {
    let entries = table.drain_usage_deltas();
    if entries.is_empty() {
        return Ok(0);
    }
    let count = entries.len();
    let batch = UsageBatchReport {
        region: region.to_owned(),
        reported_at_unix: clock.now_unix_secs(),
        window_secs,
        entries,
    };

    match reporter.report_batch(&batch).await {
        Ok(directive) => {
            metrics.record_usage_batch(true);
            for entity_id in &directive.over_quota_entities {
                table.set_entity_over_quota(entity_id, true, None);
            }
            for entity_id in &directive.cleared_quota_entities {
                table.set_entity_over_quota(entity_id, false, None);
            }
            for entity_id in &directive.revoked_entities {
                let _ = table.revoke_entity(entity_id);
            }
            Ok(count)
        }
        Err(err) => {
            metrics.record_usage_batch(false);
            table.requeue_usage_deltas(&batch.entries);
            Err(err)
        }
    }
}

/// Spawns the 10-second periodic usage batch reporter background task.
pub fn spawn_usage_reporter_loop(
    table: Arc<ShardedAllocationTable>,
    metrics: Arc<RelayMetrics>,
    clock: Arc<dyn Clock>,
    region: String,
    interval: Duration,
    reporter: Arc<dyn UsageReporter>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let window_secs = interval.as_secs().max(1);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(50)));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        // Consume immediate first tick so first flush happens after one full window.
        ticker.tick().await;

        loop {
            tokio::select! {
                () = cancel.cancelled() => {
                    let _ = flush_usage_once(
                        &table,
                        &metrics,
                        clock.as_ref(),
                        &region,
                        window_secs,
                        reporter.as_ref(),
                    ).await;
                    break;
                }
                _ = ticker.tick() => {
                    table.reap_expired();
                    if let Err(err) = flush_usage_once(
                        &table,
                        &metrics,
                        clock.as_ref(),
                        &region,
                        window_secs,
                        reporter.as_ref(),
                    ).await {
                        tracing::warn!(error = %err, "periodic usage batch report failed; deltas requeued");
                    }
                }
            }
        }
    })
}
