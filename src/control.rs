//! Internal-only HTTP `/healthz`, Prometheus `/metrics`, and authenticated `< 100 ms`
//! entity revocation & over-quota control endpoints.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::auth::is_valid_entity_id;
use crate::clock::Clock;
use crate::metrics::{DropReason, RelayMetrics};
use crate::secret::SecretToken;
use crate::table::ShardedAllocationTable;
use crate::throttle::DEFAULT_VIDEO_SOFT_THROTTLE_BPS;

/// Shared state served by the internal observability and control HTTP router.
#[derive(Clone)]
pub struct InternalControlState {
    /// Sharded allocation and entity table.
    pub table: Arc<ShardedAllocationTable>,
    /// Lock-free Prometheus metrics registry.
    pub metrics: Arc<RelayMetrics>,
    /// Clock used to compute node uptime.
    pub clock: Arc<dyn Clock>,
    /// Monotonic timestamp (`ns`) captured when the relay started.
    pub started_at_mono_ns: u64,
    /// Node region label (`self-hosted`, `us-east`, etc.).
    pub region: String,
    /// Optional latest known release version for `/healthz` update notification (`deployment/04 §2`).
    pub latest_known_version: Option<String>,
    /// Optional constant-time verified bearer token protecting `/internal/v1/*`.
    pub control_token: Option<SecretToken>,
}

/// JSON response payload returned by `GET /healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthzResponse {
    /// `"ok"` when accepting allocations, `"draining"` after `SIGUSR1`.
    pub status: String,
    /// Semantic version of this `velpane-relay` binary.
    pub version: String,
    /// Latest known upstream release version if configured.
    pub latest_known_version: Option<String>,
    /// Whether a newer release version is available.
    pub update_available: bool,
    /// Configured node region tag.
    pub region: String,
    /// Current active TURN allocation count.
    pub active_allocations: u64,
    /// Node uptime in seconds.
    pub uptime_secs: u64,
    /// Diagnostic count of raw TLS `ClientHello` records rejected on an unencrypted TCP listener.
    #[serde(default)]
    pub unexpected_tls_on_plain_tcp: u64,
}

/// Request payload for `POST /internal/v1/revoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeEntityRequest {
    /// Target `billing_entity_id` whose allocations must be closed immediately.
    pub billing_entity_id: String,
    /// Optional audit reason code (for example `"member_revoked"` or `"subscription_refunded"`).
    #[serde(default)]
    pub reason: Option<String>,
    /// Refuse only credentials that expire at or before this Unix time: pass the expiry a
    /// credential issued right now would get, and ones issued later keep working. Every
    /// credential of the entity is refused when it is absent.
    #[serde(default)]
    pub credentials_through_unix: Option<u64>,
}

/// Response payload returned by `POST /internal/v1/revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeEntityResponse {
    /// Always `true` once revocation kill-switch and teardown complete.
    pub revoked: bool,
    /// Echoed `billing_entity_id`.
    pub billing_entity_id: String,
    /// Number of active UDP/TCP allocations synchronously closed.
    pub closed_allocations: usize,
    /// Elapsed revocation execution time in microseconds (`< 100_000 µs` = `< 100 ms`).
    pub elapsed_us: u64,
}

/// Request payload for `POST /internal/v1/quota`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaUpdateRequest {
    /// Target `billing_entity_id`.
    pub billing_entity_id: String,
    /// Whether `billing_entity_id` has exceeded monthly quota (`true` enables `2 Mbps` soft-throttle).
    pub over_quota: bool,
    /// Optional custom video soft-throttle rate in bits/s (defaults to `2_000_000`).
    #[serde(default)]
    pub video_limit_bps: Option<u64>,
}

/// Response payload returned by `POST /internal/v1/quota`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaUpdateResponse {
    /// Confirmation flag.
    pub updated: bool,
    /// Echoed `billing_entity_id`.
    pub billing_entity_id: String,
    /// Effective `over_quota` status.
    pub over_quota: bool,
    /// Effective video soft-throttle bit rate in bits/s.
    pub video_limit_bps: u64,
}

#[derive(Debug, Serialize)]
struct ControlErrorBody {
    error: &'static str,
}

/// Builds the internal-only `axum::Router` exposing `/healthz`, `/metrics`,
/// `POST /internal/v1/revoke`, and `POST /internal/v1/quota`.
pub fn build_internal_router(state: InternalControlState) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/metrics", get(handle_metrics))
        .route("/internal/v1/revoke", post(handle_revoke))
        .route("/internal/v1/quota", post(handle_quota))
        .with_state(state)
}

async fn handle_healthz(State(state): State<InternalControlState>) -> Json<HealthzResponse> {
    let version = env!("CARGO_PKG_VERSION").to_owned();
    let update_available = state
        .latest_known_version
        .as_deref()
        .is_some_and(|latest| !latest.is_empty() && latest != version);
    let status = if state.metrics.is_draining() {
        "draining"
    } else {
        "ok"
    };
    let elapsed_ns = state
        .clock
        .now_monotonic_ns()
        .saturating_sub(state.started_at_mono_ns);

    Json(HealthzResponse {
        status: status.to_owned(),
        version,
        latest_known_version: state.latest_known_version.clone(),
        update_available,
        region: state.region.clone(),
        active_allocations: state.table.active_allocations(),
        uptime_secs: elapsed_ns / 1_000_000_000,
        unexpected_tls_on_plain_tcp: state
            .metrics
            .dropped_packets(DropReason::UnexpectedTlsRecordOnPlainTcp),
    })
}

async fn handle_metrics(State(state): State<InternalControlState>) -> impl IntoResponse {
    let body = state.metrics.render_prometheus(&state.region);
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

async fn handle_revoke(
    State(state): State<InternalControlState>,
    headers: HeaderMap,
    Json(req): Json<RevokeEntityRequest>,
) -> impl IntoResponse {
    if let Err(code) = verify_control_bearer(&headers, state.control_token.as_ref()) {
        return (
            code,
            Json(serde_json::json!(ControlErrorBody {
                error: "unauthorized"
            })),
        );
    }
    if !is_valid_entity_id(&req.billing_entity_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!(ControlErrorBody {
                error: "invalid_billing_entity_id"
            })),
        );
    }

    let (closed_allocations, elapsed_us) = state
        .table
        .revoke_entity(&req.billing_entity_id, req.credentials_through_unix);
    tracing::info!(
        entity_id = %req.billing_entity_id,
        closed_allocations,
        elapsed_us,
        reason = req.reason.as_deref().unwrap_or("unspecified"),
        "revoked billing entity allocations"
    );

    (
        StatusCode::OK,
        Json(serde_json::json!(RevokeEntityResponse {
            revoked: true,
            billing_entity_id: req.billing_entity_id,
            closed_allocations,
            elapsed_us,
        })),
    )
}

async fn handle_quota(
    State(state): State<InternalControlState>,
    headers: HeaderMap,
    Json(req): Json<QuotaUpdateRequest>,
) -> impl IntoResponse {
    if let Err(code) = verify_control_bearer(&headers, state.control_token.as_ref()) {
        return (
            code,
            Json(serde_json::json!(ControlErrorBody {
                error: "unauthorized"
            })),
        );
    }
    if !is_valid_entity_id(&req.billing_entity_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!(ControlErrorBody {
                error: "invalid_billing_entity_id"
            })),
        );
    }

    let limit_bps = req
        .video_limit_bps
        .unwrap_or(DEFAULT_VIDEO_SOFT_THROTTLE_BPS)
        .max(8_000);
    state
        .table
        .set_entity_over_quota(&req.billing_entity_id, req.over_quota, Some(limit_bps));

    let entity = state.table.get_or_create_entity(&req.billing_entity_id);
    (
        StatusCode::OK,
        Json(serde_json::json!(QuotaUpdateResponse {
            updated: true,
            billing_entity_id: req.billing_entity_id,
            over_quota: req.over_quota,
            video_limit_bps: entity.video_bucket.rate_bps(),
        })),
    )
}

fn verify_control_bearer(
    headers: &HeaderMap,
    expected_token: Option<&SecretToken>,
) -> Result<(), StatusCode> {
    let Some(expected) = expected_token else {
        return Err(StatusCode::FORBIDDEN);
    };
    let Some(raw_header) = headers.get(header::AUTHORIZATION) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let Ok(header_str) = raw_header.to_str() else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let Some(candidate) = header_str.strip_prefix("Bearer ") else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if !expected.ct_eq_bytes(candidate.as_bytes()) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}
