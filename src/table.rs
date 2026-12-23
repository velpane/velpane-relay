//! Wait-free sharded RFC 8656 TURN allocation, channel, metering, and revocation table.
//!
//! Fast-path packet forwarding (`ChannelData 0x4000..=0x7FFF` and peer UDP datagrams) reads
//! immutable snapshots via `arc_swap::ArcSwap::load()`, acquiring **zero locks**, performing
//! **zero heap allocations**, and touching **zero payload bytes**.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::clock::Clock;
use crate::loopback::RelayUdpSocket;
use crate::metrics::{DropReason, RelayMetrics};
use crate::throttle::{
    AtomicTokenBucket, DEFAULT_VIDEO_SOFT_THROTTLE_BPS, MIXED_BURST_WINDOW_MS, MIXED_RATE_PERCENT,
    TrafficClass, atomic_try_update,
};

/// Number of independent allocation shards (power of two for fast bitmask dispatch).
pub const SHARD_COUNT: usize = 64;

/// Default RFC 8656 allocation lifetime in seconds (10 minutes).
pub const DEFAULT_ALLOCATION_LIFETIME_SECS: u32 = 600;

/// Maximum permitted RFC 8656 allocation lifetime in seconds (1 hour).
pub const MAX_ALLOCATION_LIFETIME_SECS: u32 = 3_600;

/// RFC 8656 IP permission lifetime in seconds (5 minutes).
pub const PERMISSION_LIFETIME_SECS: u64 = 300;

/// RFC 8656 `ChannelBind` lifetime in seconds (10 minutes).
pub const CHANNEL_BIND_LIFETIME_SECS: u64 = 600;

/// Maximum concurrent permissions per allocation (DoS bound).
pub const MAX_PERMISSIONS_PER_ALLOCATION: usize = 64;

/// Maximum concurrent channel bindings per allocation (DoS bound).
pub const MAX_CHANNELS_PER_ALLOCATION: usize = 64;

/// Transport protocol used by the TURN client to talk to this relay listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientTransport {
    /// Client connected over UDP (`3478/udp`).
    Udp,
    /// Client connected over stream-framed TCP fallback (`443/tcp`).
    Tcp,
}

/// Five-tuple key identifying a client TURN allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientTuple {
    /// Client transport (`Udp` or `Tcp`).
    pub transport: ClientTransport,
    /// Client source `SocketAddr`.
    pub client_addr: SocketAddr,
}

/// Destination sink used by a peer UDP relay loop to deliver packets back to the TURN client.
#[derive(Clone)]
pub enum ClientSink {
    /// Direct zero-allocation UDP datagram send on the server's UDP listener socket.
    Udp {
        /// Shared server UDP listener socket.
        socket: Arc<RelayUdpSocket>,
        /// Client source address.
        client_addr: SocketAddr,
    },
    /// Bounded non-blocking channel feeding a TCP 443 client connection writer task.
    Tcp {
        /// Bounded sender; full queue sheds stale frames rather than accumulating latency.
        tx: mpsc::Sender<Bytes>,
    },
}

impl std::fmt::Debug for ClientSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Udp { client_addr, .. } => f
                .debug_struct("ClientSink::Udp")
                .field("client_addr", client_addr)
                .finish(),
            Self::Tcp { .. } => f.write_str("ClientSink::Tcp(..)"),
        }
    }
}

const fn mixed_rate_bps(video_bps: u64) -> u64 {
    video_bps.saturating_mul(MIXED_RATE_PERCENT) / 100
}

/// Shared per-billing-entity metering, soft-throttle, and instant revocation kill-switch.
#[derive(Debug)]
pub struct EntityState {
    /// Billing entity identifier (`user_id`, `org_id`, or `self-hosted`).
    pub billing_entity_id: String,
    /// Atomic kill-switch tripped immediately on `POST /internal/v1/revoke`: credentials that
    /// expire at or before this Unix time are refused (`0` = none, `u64::MAX` = all of them).
    /// Credentials issued after the revocation expire later, so an entity that is entitled
    /// again only needs fresh ones.
    revoked_through_unix: AtomicU64,
    /// Atomic flag indicating whether this entity is currently over its monthly relay quota.
    pub over_quota: AtomicBool,
    /// Lock-free `2 Mbps` token bucket applied ONLY to `TrafficClass::Video` when `over_quota` is true.
    pub video_bucket: AtomicTokenBucket,
    /// Token bucket of untagged (`TrafficClass::Mixed`) channels when `over_quota` is true.
    mixed_bucket: AtomicTokenBucket,
    /// Unreported ingress ciphertext bytes accumulated since the last 10-second batch flush.
    pub delta_ingress_bytes: AtomicU64,
    /// Unreported egress ciphertext bytes accumulated since the last 10-second batch flush.
    pub delta_egress_bytes: AtomicU64,
    /// Unreported relayed packet count since the last 10-second batch flush.
    pub delta_relayed_packets: AtomicU64,
    /// Unreported throttled/shed video packet count since the last 10-second batch flush.
    pub delta_throttled_packets: AtomicU64,
}

impl EntityState {
    /// Creates a new default entity metering and quota state.
    #[must_use]
    pub fn new(billing_entity_id: String, video_throttle_bps: u64) -> Self {
        Self {
            billing_entity_id,
            revoked_through_unix: AtomicU64::new(0),
            over_quota: AtomicBool::new(false),
            video_bucket: AtomicTokenBucket::new(video_throttle_bps),
            mixed_bucket: AtomicTokenBucket::with_burst_window_ms(
                mixed_rate_bps(video_throttle_bps),
                MIXED_BURST_WINDOW_MS,
            ),
            delta_ingress_bytes: AtomicU64::new(0),
            delta_egress_bytes: AtomicU64::new(0),
            delta_relayed_packets: AtomicU64::new(0),
            delta_throttled_packets: AtomicU64::new(0),
        }
    }

    /// Refuses the entity's credentials that expire at or before `through_unix`, or all of them
    /// when it is `None`. A revocation is never weakened by a later, narrower one.
    pub fn revoke(&self, through_unix: Option<u64>) {
        self.revoked_through_unix
            .fetch_max(through_unix.unwrap_or(u64::MAX), Ordering::AcqRel);
    }

    /// Whether a credential of this entity with the given expiry is revoked. A credential
    /// without an expiry is covered by every revocation.
    #[inline]
    #[must_use]
    pub fn is_revoked(&self, credential_expiry_unix: Option<u64>) -> bool {
        match self.revoked_through_unix.load(Ordering::Acquire) {
            0 => false,
            u64::MAX => true,
            through => credential_expiry_unix.is_none_or(|expiry| expiry <= through),
        }
    }

    /// Changes the over-quota video rate, and the untagged one with it.
    pub fn set_throttle_bps(&self, video_bps: u64) {
        self.video_bucket.set_rate_bps(video_bps);
        self.mixed_bucket.set_rate_bps(mixed_rate_bps(video_bps));
    }

    /// Evaluates fast-path revocation and over-quota `2 Mbps` video token-bucket admission.
    #[inline]
    pub fn check_fast_path_admission(
        &self,
        credential_expiry_unix: Option<u64>,
        traffic_class: TrafficClass,
        payload_len: usize,
        now_monotonic_us: u64,
        metrics: &RelayMetrics,
    ) -> bool {
        if self.is_revoked(credential_expiry_unix) {
            metrics.inc_dropped(DropReason::Revoked);
            return false;
        }
        let bucket = match traffic_class {
            TrafficClass::Interactive => None,
            TrafficClass::Video => Some(&self.video_bucket),
            TrafficClass::Mixed => Some(&self.mixed_bucket),
        };
        if let Some(bucket) = bucket
            && self.over_quota.load(Ordering::Acquire)
            && !bucket.try_consume(payload_len, now_monotonic_us)
        {
            self.delta_throttled_packets.fetch_add(1, Ordering::Relaxed);
            metrics.inc_dropped(DropReason::Throttle);
            return false;
        }
        true
    }

    /// Atomically records forwarded ciphertext byte and packet counts.
    #[inline]
    pub fn record_forwarded(&self, ingress_bytes: u64, egress_bytes: u64) {
        self.delta_ingress_bytes
            .fetch_add(ingress_bytes, Ordering::Relaxed);
        self.delta_egress_bytes
            .fetch_add(egress_bytes, Ordering::Relaxed);
        self.delta_relayed_packets.fetch_add(1, Ordering::Relaxed);
    }
}

/// Immutable wait-free snapshot of permissions and reverse channel bindings for `peer -> client` traffic.
#[derive(Debug, Clone, Default)]
pub struct PeerRouteSnapshot {
    /// Permitted peer IP addresses mapped to monotonic expiration timestamp (`ns`).
    pub permissions: HashMap<IpAddr, u64>,
    /// Bound peer `SocketAddr` mapped to `(channel_number, traffic_class, expires_at_mono_ns)`.
    pub channels_by_peer: HashMap<SocketAddr, (u16, TrafficClass, u64)>,
}

/// Wait-free route entry used by the `client -> peer` `ChannelData` fast path.
#[derive(Debug)]
pub struct FastChannelRoute {
    /// Owning allocation identifier.
    pub allocation_id: u64,
    /// Bound TURN channel number (`0x4000..=0x7FFF`).
    pub channel_number: u16,
    /// Traffic class (`Video` vs `Interactive`).
    pub traffic_class: TrafficClass,
    /// Target peer `SocketAddr`.
    pub peer_addr: SocketAddr,
    /// Dedicated UDP relay socket allocated for this TURN session.
    pub relay_socket: Arc<RelayUdpSocket>,
    /// Billing entity state (atomic revocation, token bucket, byte counters).
    pub entity: Arc<EntityState>,
    /// Expiry of the credential that created the allocation (if `turn-rest`).
    pub credential_expiry_unix: Option<u64>,
    /// Owning allocation handle (to verify allocation lifetime hasn't expired).
    pub allocation_expires_mono_ns: Arc<AtomicU64>,
    /// Monotonic expiration timestamp (`ns`) of this channel binding.
    pub channel_expires_mono_ns: u64,
}

/// Active RFC 8656 TURN allocation state.
#[derive(Debug)]
pub struct AllocationEntry {
    /// Monotonically increasing unique allocation identifier.
    pub id: u64,
    /// Client 5-tuple owning this allocation.
    pub tuple: ClientTuple,
    /// Authenticated TURN `USERNAME` that created the allocation.
    pub username: String,
    /// Billing entity state shared across all allocations of the same `billing_entity_id`.
    pub entity: Arc<EntityState>,
    /// Absolute credential expiration Unix timestamp (if `turn-rest`).
    pub credential_expiry_unix: Option<u64>,
    /// Monotonic allocation expiration timestamp in nanoseconds.
    pub expires_at_mono_ns: Arc<AtomicU64>,
    /// Dedicated peer-facing UDP relay socket.
    pub relay_socket: Arc<RelayUdpSocket>,
    /// Public/advertised `XOR-RELAYED-ADDRESS` for peers.
    pub relayed_addr: SocketAddr,
    /// Sink back to the TURN client (`UDP` or `TCP 443`).
    pub client_sink: ClientSink,
    /// Wait-free snapshot read by the `peer -> client` receiver loop and `Send` indications.
    pub peer_routes: ArcSwap<PeerRouteSnapshot>,
    /// Forward channel map (`channel_number -> (peer_addr, traffic_class, expires_at_mono_ns)`).
    pub channels_by_num: Mutex<HashMap<u16, (SocketAddr, TrafficClass, u64)>>,
    /// Instant teardown signal cancelled upon `Refresh(0)`, expiry, TCP disconnect, or `revoke_entity`.
    pub cancel: CancellationToken,
}

impl AllocationEntry {
    /// Returns `true` if this allocation is still alive and unrevoked at `now_mono_ns`.
    #[inline]
    #[must_use]
    pub fn is_active(&self, now_mono_ns: u64) -> bool {
        !self.cancel.is_cancelled()
            && !self.entity.is_revoked(self.credential_expiry_unix)
            && self.expires_at_mono_ns.load(Ordering::Acquire) > now_mono_ns
    }

    /// Checks whether `peer_ip` currently holds an active 5-minute TURN permission.
    #[inline]
    #[must_use]
    pub fn has_permission(&self, peer_ip: IpAddr, now_mono_ns: u64) -> bool {
        let snap = self.peer_routes.load();
        snap.permissions
            .get(&peer_ip)
            .is_some_and(|&exp| exp > now_mono_ns)
    }
}

/// Parameters required to insert a newly bound TURN allocation into the sharded table.
#[derive(Debug)]
pub struct NewAllocationParams {
    /// Client 5-tuple owning the allocation.
    pub tuple: ClientTuple,
    /// Authenticated TURN `USERNAME`.
    pub username: String,
    /// Billing entity identifier (`billing_entity_id` or `self-hosted`).
    pub billing_entity_id: String,
    /// Absolute credential expiration Unix timestamp (if `turn-rest`).
    pub credential_expiry_unix: Option<u64>,
    /// Effective allocation lifetime in seconds.
    pub lifetime_secs: u32,
    /// Bound peer-facing UDP relay socket.
    pub relay_socket: Arc<RelayUdpSocket>,
    /// Advertised `XOR-RELAYED-ADDRESS`.
    pub relayed_addr: SocketAddr,
    /// Outbound sink back to the TURN client (`UDP` or `TCP 443`).
    pub client_sink: ClientSink,
}

/// Errors returned when mutating TURN allocation, permission, or channel state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocationOpError {
    /// Allocation already exists for this client 5-tuple (`437 Allocation Mismatch`).
    AllocationMismatch,
    /// No active allocation exists for this client 5-tuple (`437 Allocation Mismatch`).
    NotFound,
    /// Authenticated username differs from the owner of the allocation (`441 Wrong Credentials`).
    WrongCredentials,
    /// Entity has been revoked (`401 Unauthorized`).
    EntityRevoked,
    /// Allocation or permission/channel table capacity reached (`486 Allocation Quota Reached`).
    QuotaReached,
    /// Channel number or peer address conflicts with an existing binding (`400 Bad Request`).
    ChannelConflict,
}

#[derive(Default)]
struct ShardControl {
    allocations: HashMap<ClientTuple, Arc<AllocationEntry>>,
}

struct AllocationShard {
    fast_routes: ArcSwap<HashMap<(ClientTuple, u16), Arc<FastChannelRoute>>>,
    control: Mutex<ShardControl>,
}

impl Default for AllocationShard {
    fn default() -> Self {
        Self {
            fast_routes: ArcSwap::from_pointee(HashMap::new()),
            control: Mutex::new(ShardControl::default()),
        }
    }
}

/// Usage delta entry for a single billing entity during a 10-second reporting window.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EntityUsageDelta {
    /// Billing entity identifier (`user_id`, `org_id`, or `self-hosted`).
    pub billing_entity_id: String,
    /// Forwarded ingress bytes during the window.
    pub ingress_bytes: u64,
    /// Forwarded egress bytes during the window.
    pub egress_bytes: u64,
    /// Forwarded packets during the window.
    pub relayed_packets: u64,
    /// Video packets shed due to over-quota `2 Mbps` soft-throttling during the window.
    pub throttled_packets: u64,
}

/// Sharded allocation and entity manager supporting wait-free fast-path packet lookups
/// and `< 100 ms` administrative entity revocation.
pub struct ShardedAllocationTable {
    shards: Box<[AllocationShard; SHARD_COUNT]>,
    entities: Mutex<HashMap<String, Arc<EntityState>>>,
    next_alloc_id: AtomicU64,
    active_count: AtomicU64,
    max_allocations: usize,
    video_throttle_bps: u64,
    clock: Arc<dyn Clock>,
    metrics: Arc<RelayMetrics>,
}

impl std::fmt::Debug for ShardedAllocationTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShardedAllocationTable")
            .field("active_count", &self.active_count.load(Ordering::Relaxed))
            .field("max_allocations", &self.max_allocations)
            .finish()
    }
}

impl ShardedAllocationTable {
    /// Creates a new 64-shard wait-free allocation table.
    #[must_use]
    pub fn new(
        max_allocations: usize,
        video_throttle_bps: u64,
        clock: Arc<dyn Clock>,
        metrics: Arc<RelayMetrics>,
    ) -> Self {
        let shards: [AllocationShard; SHARD_COUNT] =
            std::array::from_fn(|_| AllocationShard::default());
        Self {
            shards: Box::new(shards),
            entities: Mutex::new(HashMap::new()),
            next_alloc_id: AtomicU64::new(1),
            active_count: AtomicU64::new(0),
            max_allocations: max_allocations.max(1),
            video_throttle_bps: if video_throttle_bps == 0 {
                DEFAULT_VIDEO_SOFT_THROTTLE_BPS
            } else {
                video_throttle_bps
            },
            clock,
            metrics,
        }
    }

    /// Wait-free fast-path lookup of a `ChannelData` route (`client -> peer`).
    ///
    /// Acquires zero locks and performs zero heap allocations.
    #[inline]
    #[must_use]
    pub fn lookup_fast_channel(
        &self,
        tuple: ClientTuple,
        channel_number: u16,
        now_mono_ns: u64,
    ) -> Option<Arc<FastChannelRoute>> {
        let shard = &self.shards[shard_index_for(tuple)];
        let snap = shard.fast_routes.load();
        let route = snap.get(&(tuple, channel_number))?;
        if route.channel_expires_mono_ns <= now_mono_ns
            || route.allocation_expires_mono_ns.load(Ordering::Acquire) <= now_mono_ns
        {
            return None;
        }
        Some(Arc::clone(route))
    }

    /// Looks up an existing allocation for `tuple` (used on slow-path TURN control & `Send` indications).
    #[must_use]
    pub fn get_allocation(&self, tuple: ClientTuple) -> Option<Arc<AllocationEntry>> {
        let shard = &self.shards[shard_index_for(tuple)];
        let guard = shard.control.lock().ok()?;
        let alloc = guard.allocations.get(&tuple)?;
        if alloc.is_active(self.clock.now_monotonic_ns()) {
            Some(Arc::clone(alloc))
        } else {
            None
        }
    }

    /// Returns or initializes the shared `EntityState` for `billing_entity_id`.
    pub fn get_or_create_entity(&self, billing_entity_id: &str) -> Arc<EntityState> {
        if let Ok(mut guard) = self.entities.lock() {
            if let Some(existing) = guard.get(billing_entity_id) {
                return Arc::clone(existing);
            }
            let created = Arc::new(EntityState::new(
                billing_entity_id.to_owned(),
                self.video_throttle_bps,
            ));
            guard.insert(billing_entity_id.to_owned(), Arc::clone(&created));
            return created;
        }
        Arc::new(EntityState::new(
            billing_entity_id.to_owned(),
            self.video_throttle_bps,
        ))
    }

    /// Returns `true` if the credential of `billing_entity_id` with this expiry is revoked.
    #[must_use]
    pub fn is_entity_revoked(
        &self,
        billing_entity_id: &str,
        credential_expiry_unix: Option<u64>,
    ) -> bool {
        let Ok(guard) = self.entities.lock() else {
            return false;
        };
        guard
            .get(billing_entity_id)
            .is_some_and(|e| e.is_revoked(credential_expiry_unix))
    }

    /// Computes effective allocation lifetime in seconds clamped to `[60..=MAX_ALLOCATION_LIFETIME_SECS]`
    /// and bounded by remaining `credential_expiry_unix` if present.
    #[must_use]
    pub fn clamp_lifetime_secs(
        &self,
        requested: Option<u32>,
        credential_expiry_unix: Option<u64>,
    ) -> u32 {
        let base = requested
            .unwrap_or(DEFAULT_ALLOCATION_LIFETIME_SECS)
            .clamp(1, MAX_ALLOCATION_LIFETIME_SECS);
        if let Some(exp_unix) = credential_expiry_unix {
            let now_unix = self.clock.now_unix_secs();
            let remaining = exp_unix.saturating_sub(now_unix);
            let rem_u32 = u32::try_from(remaining).unwrap_or(MAX_ALLOCATION_LIFETIME_SECS);
            base.min(rem_u32).max(1)
        } else {
            base
        }
    }

    /// Registers a newly bound TURN allocation in its target shard.
    pub fn insert_allocation(
        &self,
        params: NewAllocationParams,
    ) -> Result<Arc<AllocationEntry>, AllocationOpError> {
        let NewAllocationParams {
            tuple,
            username,
            billing_entity_id,
            credential_expiry_unix,
            lifetime_secs,
            relay_socket,
            relayed_addr,
            client_sink,
        } = params;
        let entity = self.get_or_create_entity(&billing_entity_id);
        if entity.is_revoked(credential_expiry_unix) {
            return Err(AllocationOpError::EntityRevoked);
        }

        let now_mono = self.clock.now_monotonic_ns();
        let shard = &self.shards[shard_index_for(tuple)];
        let mut guard = shard
            .control
            .lock()
            .map_err(|_| AllocationOpError::QuotaReached)?;

        // Evict stale expired entry on the same 5-tuple if any before checking collision.
        if let Some(existing) = guard.allocations.get(&tuple) {
            if existing.is_active(now_mono) {
                return Err(AllocationOpError::AllocationMismatch);
            }
            existing.cancel.cancel();
            guard.allocations.remove(&tuple);
            self.dec_active_count();
        }

        if usize::try_from(self.active_count.load(Ordering::Acquire)).unwrap_or(usize::MAX)
            >= self.max_allocations
        {
            return Err(AllocationOpError::QuotaReached);
        }

        let expires_ns = now_mono.saturating_add(u64::from(lifetime_secs) * 1_000_000_000);
        let entry = Arc::new(AllocationEntry {
            id: self.next_alloc_id.fetch_add(1, Ordering::Relaxed),
            tuple,
            username,
            entity,
            credential_expiry_unix,
            expires_at_mono_ns: Arc::new(AtomicU64::new(expires_ns)),
            relay_socket,
            relayed_addr,
            client_sink,
            peer_routes: ArcSwap::from_pointee(PeerRouteSnapshot::default()),
            channels_by_num: Mutex::new(HashMap::new()),
            cancel: CancellationToken::new(),
        });

        guard.allocations.insert(tuple, Arc::clone(&entry));
        let count = self.active_count.fetch_add(1, Ordering::AcqRel) + 1;
        self.metrics.set_active_allocations(count);
        Ok(entry)
    }

    /// Refreshes or deletes (`lifetime_secs == Some(0)`) an existing allocation.
    pub fn refresh_allocation(
        &self,
        tuple: ClientTuple,
        username: &str,
        requested_lifetime: Option<u32>,
    ) -> Result<u32, AllocationOpError> {
        let now_mono = self.clock.now_monotonic_ns();
        let shard = &self.shards[shard_index_for(tuple)];
        let mut guard = shard
            .control
            .lock()
            .map_err(|_| AllocationOpError::NotFound)?;

        let Some(alloc) = guard.allocations.get(&tuple).cloned() else {
            return Err(AllocationOpError::NotFound);
        };
        if !alloc.is_active(now_mono) {
            alloc.cancel.cancel();
            guard.allocations.remove(&tuple);
            self.rebuild_shard_fast_routes(shard, &guard);
            self.dec_active_count();
            return Err(AllocationOpError::NotFound);
        }
        if alloc.username != username {
            return Err(AllocationOpError::WrongCredentials);
        }
        if alloc.entity.is_revoked(alloc.credential_expiry_unix) {
            return Err(AllocationOpError::EntityRevoked);
        }

        if requested_lifetime == Some(0) {
            alloc.cancel.cancel();
            guard.allocations.remove(&tuple);
            self.rebuild_shard_fast_routes(shard, &guard);
            self.dec_active_count();
            return Ok(0);
        }

        let effective = self.clamp_lifetime_secs(requested_lifetime, alloc.credential_expiry_unix);
        let new_exp = now_mono.saturating_add(u64::from(effective) * 1_000_000_000);
        alloc.expires_at_mono_ns.store(new_exp, Ordering::Release);
        Ok(effective)
    }

    /// Removes a specific allocation (for example when a TCP 443 client connection closes).
    pub fn remove_allocation(&self, tuple: ClientTuple) -> bool {
        let shard = &self.shards[shard_index_for(tuple)];
        let Ok(mut guard) = shard.control.lock() else {
            return false;
        };
        if let Some(alloc) = guard.allocations.remove(&tuple) {
            alloc.cancel.cancel();
            self.rebuild_shard_fast_routes(shard, &guard);
            self.dec_active_count();
            true
        } else {
            false
        }
    }

    /// Installs or refreshes 5-minute IP permissions on `tuple`'s allocation (`CreatePermission`).
    pub fn create_permissions(
        &self,
        tuple: ClientTuple,
        username: &str,
        peer_ips: &[IpAddr],
    ) -> Result<(), AllocationOpError> {
        let now_mono = self.clock.now_monotonic_ns();
        let alloc = self
            .get_allocation(tuple)
            .ok_or(AllocationOpError::NotFound)?;
        if alloc.username != username {
            return Err(AllocationOpError::WrongCredentials);
        }
        if alloc.entity.is_revoked(alloc.credential_expiry_unix) {
            return Err(AllocationOpError::EntityRevoked);
        }

        let exp = now_mono.saturating_add(PERMISSION_LIFETIME_SECS * 1_000_000_000);
        let current = alloc.peer_routes.load_full();
        let mut next = (*current).clone();
        next.permissions.retain(|_, &mut e| e > now_mono);

        for &ip in peer_ips {
            if !next.permissions.contains_key(&ip)
                && next.permissions.len() >= MAX_PERMISSIONS_PER_ALLOCATION
            {
                return Err(AllocationOpError::QuotaReached);
            }
            next.permissions.insert(ip, exp);
        }
        alloc.peer_routes.store(Arc::new(next));
        Ok(())
    }

    /// Binds or refreshes a fast-path TURN `ChannelBind` (`0x4000..=0x7FFF`) and updates both
    /// the forward wait-free `fast_routes` shard map and reverse `peer_routes` snapshot.
    pub fn bind_channel(
        &self,
        tuple: ClientTuple,
        username: &str,
        channel_number: u16,
        peer_addr: SocketAddr,
        traffic_class: TrafficClass,
    ) -> Result<(), AllocationOpError> {
        let now_mono = self.clock.now_monotonic_ns();
        let shard = &self.shards[shard_index_for(tuple)];
        let guard = shard
            .control
            .lock()
            .map_err(|_| AllocationOpError::NotFound)?;

        let Some(alloc) = guard.allocations.get(&tuple).cloned() else {
            return Err(AllocationOpError::NotFound);
        };
        if !alloc.is_active(now_mono) {
            return Err(AllocationOpError::NotFound);
        }
        if alloc.username != username {
            return Err(AllocationOpError::WrongCredentials);
        }
        if alloc.entity.is_revoked(alloc.credential_expiry_unix) {
            return Err(AllocationOpError::EntityRevoked);
        }

        let mut ch_map = alloc
            .channels_by_num
            .lock()
            .map_err(|_| AllocationOpError::QuotaReached)?;
        ch_map.retain(|_, &mut (_, _, exp)| exp > now_mono);

        // RFC 8656 §11 conflict checks:
        if let Some(&(bound_peer, _, _)) = ch_map.get(&channel_number)
            && bound_peer != peer_addr
        {
            return Err(AllocationOpError::ChannelConflict);
        }
        for (&ch, &(bound_peer, _, _)) in ch_map.iter() {
            if bound_peer == peer_addr && ch != channel_number {
                return Err(AllocationOpError::ChannelConflict);
            }
        }
        if !ch_map.contains_key(&channel_number) && ch_map.len() >= MAX_CHANNELS_PER_ALLOCATION {
            return Err(AllocationOpError::QuotaReached);
        }

        let ch_exp = now_mono.saturating_add(CHANNEL_BIND_LIFETIME_SECS * 1_000_000_000);
        let perm_exp = now_mono.saturating_add(PERMISSION_LIFETIME_SECS * 1_000_000_000);
        ch_map.insert(channel_number, (peer_addr, traffic_class, ch_exp));
        drop(ch_map);

        // Update reverse peer snapshot (`ChannelBind` also installs/refreshes IP permission per RFC 8656 §11).
        let current_peer = alloc.peer_routes.load_full();
        let mut next_peer = (*current_peer).clone();
        next_peer.permissions.retain(|_, &mut e| e > now_mono);
        next_peer
            .channels_by_peer
            .retain(|_, &mut (_, _, e)| e > now_mono);
        next_peer.permissions.insert(peer_addr.ip(), perm_exp);
        next_peer
            .channels_by_peer
            .insert(peer_addr, (channel_number, traffic_class, ch_exp));
        alloc.peer_routes.store(Arc::new(next_peer));

        // Rebuild shard wait-free `fast_routes` RCU map.
        self.rebuild_shard_fast_routes(shard, &guard);
        Ok(())
    }

    /// Immediately revokes the credentials of `billing_entity_id` that expire at or before
    /// `through_unix` (all of them when `None`) and tears down ALL their active UDP and TCP
    /// allocations across all 64 shards in `< 100 ms` (typically `< 1 ms`).
    ///
    /// Returns `(closed_allocations, elapsed_us)`.
    pub fn revoke_entity(
        &self,
        billing_entity_id: &str,
        through_unix: Option<u64>,
    ) -> (usize, u64) {
        let start_us = self.clock.now_monotonic_us();
        let entity = self.get_or_create_entity(billing_entity_id);
        // Step 1: Trip the atomic kill-switch immediately so in-flight fast-path packets stop in < 1 µs.
        entity.revoke(through_unix);

        // Step 2: Sweep all 64 shards, cancelling allocation tokens and evicting fast-path routes.
        let mut closed = 0usize;
        for shard in self.shards.iter() {
            if let Ok(mut guard) = shard.control.lock() {
                let before = guard.allocations.len();
                guard.allocations.retain(|_, alloc| {
                    if alloc.entity.billing_entity_id == billing_entity_id
                        && alloc.entity.is_revoked(alloc.credential_expiry_unix)
                    {
                        alloc.cancel.cancel();
                        closed += 1;
                        false
                    } else {
                        true
                    }
                });
                if guard.allocations.len() != before {
                    self.rebuild_shard_fast_routes(shard, &guard);
                }
            }
        }

        if closed > 0 {
            let closed_u64 = u64::try_from(closed).unwrap_or(0);
            let prev = atomic_try_update(&self.active_count, |cur| {
                Some(cur.saturating_sub(closed_u64))
            })
            .unwrap_or(0);
            self.metrics
                .set_active_allocations(prev.saturating_sub(closed_u64));
        }

        let elapsed_us = self.clock.now_monotonic_us().saturating_sub(start_us);
        self.metrics.record_revocation_us(elapsed_us);
        (closed, elapsed_us)
    }

    /// Marks or clears the over-quota `2 Mbps` video soft-throttle flag for `billing_entity_id`.
    pub fn set_entity_over_quota(
        &self,
        billing_entity_id: &str,
        over_quota: bool,
        custom_rate_bps: Option<u64>,
    ) {
        let entity = self.get_or_create_entity(billing_entity_id);
        if let Some(bps) = custom_rate_bps {
            entity.set_throttle_bps(bps);
        }
        entity.over_quota.store(over_quota, Ordering::Release);
    }

    /// Periodically sweeps expired allocations across all shards.
    pub fn reap_expired(&self) -> usize {
        let now_mono = self.clock.now_monotonic_ns();
        let mut reaped = 0usize;
        for shard in self.shards.iter() {
            if let Ok(mut guard) = shard.control.lock() {
                let before = guard.allocations.len();
                guard.allocations.retain(|_, alloc| {
                    if !alloc.is_active(now_mono) {
                        alloc.cancel.cancel();
                        reaped += 1;
                        false
                    } else {
                        true
                    }
                });
                if guard.allocations.len() != before {
                    self.rebuild_shard_fast_routes(shard, &guard);
                }
            }
        }
        if reaped > 0 {
            let reaped_u64 = u64::try_from(reaped).unwrap_or(0);
            let prev = atomic_try_update(&self.active_count, |cur| {
                Some(cur.saturating_sub(reaped_u64))
            })
            .unwrap_or(0);
            self.metrics
                .set_active_allocations(prev.saturating_sub(reaped_u64));
        }
        reaped
    }

    /// Atomically drains non-zero 10-second byte/packet usage deltas across all tracked entities.
    #[must_use]
    pub fn drain_usage_deltas(&self) -> Vec<EntityUsageDelta> {
        let entities_snapshot: Vec<Arc<EntityState>> = match self.entities.lock() {
            Ok(guard) => guard.values().cloned().collect(),
            Err(_) => return Vec::new(),
        };

        let mut deltas = Vec::new();
        for entity in entities_snapshot {
            let ingress = entity.delta_ingress_bytes.swap(0, Ordering::AcqRel);
            let egress = entity.delta_egress_bytes.swap(0, Ordering::AcqRel);
            let packets = entity.delta_relayed_packets.swap(0, Ordering::AcqRel);
            let throttled = entity.delta_throttled_packets.swap(0, Ordering::AcqRel);
            if ingress > 0 || egress > 0 || packets > 0 || throttled > 0 {
                deltas.push(EntityUsageDelta {
                    billing_entity_id: entity.billing_entity_id.clone(),
                    ingress_bytes: ingress,
                    egress_bytes: egress,
                    relayed_packets: packets,
                    throttled_packets: throttled,
                });
            }
        }
        deltas
    }

    /// Restores drained usage deltas back into the atomic counters if an upstream batch report failed.
    pub fn requeue_usage_deltas(&self, deltas: &[EntityUsageDelta]) {
        for d in deltas {
            let entity = self.get_or_create_entity(&d.billing_entity_id);
            entity
                .delta_ingress_bytes
                .fetch_add(d.ingress_bytes, Ordering::Relaxed);
            entity
                .delta_egress_bytes
                .fetch_add(d.egress_bytes, Ordering::Relaxed);
            entity
                .delta_relayed_packets
                .fetch_add(d.relayed_packets, Ordering::Relaxed);
            entity
                .delta_throttled_packets
                .fetch_add(d.throttled_packets, Ordering::Relaxed);
        }
    }

    /// Current active allocation count.
    #[must_use]
    pub fn active_allocations(&self) -> u64 {
        self.active_count.load(Ordering::Acquire)
    }

    /// Current load ratio in permille (`0..=1000`) relative to `max_allocations`.
    #[must_use]
    pub fn load_permille(&self) -> u16 {
        let active = self.active_count.load(Ordering::Relaxed);
        let max_u64 = u64::try_from(self.max_allocations).unwrap_or(1).max(1);
        let permille = (active.saturating_mul(1_000)) / max_u64;
        u16::try_from(permille.min(1_000)).unwrap_or(1_000)
    }

    fn dec_active_count(&self) {
        let prev =
            atomic_try_update(&self.active_count, |cur| Some(cur.saturating_sub(1))).unwrap_or(0);
        self.metrics.set_active_allocations(prev.saturating_sub(1));
    }

    fn rebuild_shard_fast_routes(&self, shard: &AllocationShard, guard: &ShardControl) {
        let now_mono = self.clock.now_monotonic_ns();
        let mut next_fast = HashMap::new();
        for (&tuple, alloc) in &guard.allocations {
            if !alloc.is_active(now_mono) {
                continue;
            }
            if let Ok(ch_map) = alloc.channels_by_num.lock() {
                for (&ch_num, &(peer_addr, traffic_class, ch_exp)) in ch_map.iter() {
                    if ch_exp > now_mono {
                        next_fast.insert(
                            (tuple, ch_num),
                            Arc::new(FastChannelRoute {
                                allocation_id: alloc.id,
                                channel_number: ch_num,
                                traffic_class,
                                peer_addr,
                                relay_socket: Arc::clone(&alloc.relay_socket),
                                entity: Arc::clone(&alloc.entity),
                                credential_expiry_unix: alloc.credential_expiry_unix,
                                allocation_expires_mono_ns: Arc::clone(&alloc.expires_at_mono_ns),
                                channel_expires_mono_ns: ch_exp,
                            }),
                        );
                    }
                }
            }
        }
        shard.fast_routes.store(Arc::new(next_fast));
    }
}

fn shard_index_for(tuple: ClientTuple) -> usize {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    tuple.hash(&mut hasher);
    let h = usize::try_from(hasher.finish() & 0xFFFF).unwrap_or(0);
    h & (SHARD_COUNT - 1)
}
