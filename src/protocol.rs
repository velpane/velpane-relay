//! Shared UDP and TCP 443 STUN / RFC 8656 TURN protocol dispatcher and fast-path forwarding engine.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use crate::auth::{RelayAuthenticator, StunIntegrityKeys};
use crate::clock::Clock;
use crate::error::AuthError;
use crate::loopback::{RelayUdpSocket, VirtualUdpNetwork};
use crate::metrics::{DropReason, RelayMetrics};
use crate::probe::RttProbeReply;
use crate::rate_limit::PerIpAllocateRateLimiter;
use crate::stun::{
    ATTR_DATA, ATTR_LIFETIME, ATTR_NONCE, ATTR_REALM, ATTR_XOR_MAPPED_ADDRESS,
    ATTR_XOR_PEER_ADDRESS, ATTR_XOR_RELAYED_ADDRESS, MSG_ALLOCATE_REQUEST, MSG_BINDING_REQUEST,
    MSG_CHANNEL_BIND_REQUEST, MSG_CREATE_PERMISSION_REQUEST, MSG_REFRESH_REQUEST,
    MSG_SEND_INDICATION, ParsedStunAttributes, StunMessageBuilder, StunPacketView,
    TRANSPORT_PROTOCOL_UDP, WireFrame, decode_wire_frame, encode_binding_response_into,
    encode_channel_data_into, encode_data_indication_into, error_response_type_for,
    success_response_type_for,
};
use crate::table::{
    AllocationEntry, AllocationOpError, ClientSink, ClientTuple, NewAllocationParams,
    ShardedAllocationTable,
};
use crate::throttle::TrafficClass;

/// Response action produced after processing a single client wire frame.
pub enum EngineReply {
    /// No response packet needs to be sent back to the client (fast-path `ChannelData` or `Send` indication).
    None,
    /// Fixed stack-allocated STUN `Binding` / RTT probe response (`(buf, len)`).
    StackBinding([u8; 128], usize),
    /// Control-plane TURN response packet (`Allocate`, `Refresh`, `CreatePermission`, `ChannelBind`, or error).
    Control(Vec<u8>),
}

/// Core protocol engine shared between UDP and TCP 443 listeners.
pub struct RelayProtocolEngine {
    /// Stateless `turn-rest` / static-token authenticator.
    pub authenticator: RelayAuthenticator,
    /// Wait-free sharded allocation and fast-path channel table.
    pub table: Arc<ShardedAllocationTable>,
    /// Lock-free Prometheus metrics registry.
    pub metrics: Arc<RelayMetrics>,
    /// Monotonic and Unix wall clock.
    pub clock: Arc<dyn Clock>,
    /// Region identifier stamped into RTT probes and metrics.
    pub region: String,
    /// Pre-packed 16-byte region tag for zero-alloc RTT probe responses.
    pub region_tag: [u8; 16],
    /// Public IP returned in `XOR-RELAYED-ADDRESS`.
    pub relay_public_ip: IpAddr,
    /// Explicit enterprise LAN opt-in permitting RFC1918/CGNAT/ULA private peer ranges.
    pub allow_private_peers: bool,
    /// Optional inclusive UDP port range `(min, max)` for peer relay sockets.
    pub relay_port_range: Option<(u16, u16)>,
    /// Optional virtual UDP switch used in sandboxed loopback harnesses.
    virtual_udp: Option<Arc<VirtualUdpNetwork>>,
    /// Monotonic port cursor when `relay_port_range` is configured.
    port_cursor: AtomicU64,
    /// Sharded per-source-IP token-bucket flood limiter gating `Allocate` requests.
    pub allocate_limiter: PerIpAllocateRateLimiter,
}

/// Rejection classification when validating a TURN `XOR-PEER-ADDRESS` (`RFC 8656 §9.1 / §21.1.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAddressRejection {
    /// Peer IP family differs from the allocation's relayed IP family (`443 Peer Address Family Mismatch`).
    AddressFamilyMismatch,
    /// Peer IP or port is prohibited by SSRF, broadcast, multicast, or port-0 rules (`403 Forbidden`).
    Forbidden,
}

/// Validates a TURN peer transport address against RFC 8656 §9.1 / §10.1 / §11.1 / §21.1.3
/// and CVE-2020-26262 SSRF / broadcast amplification protections.
pub fn validate_peer_address(
    peer_addr: SocketAddr,
    relay_public_ip: IpAddr,
    allow_private_peers: bool,
    require_nonzero_port: bool,
) -> Result<(), PeerAddressRejection> {
    if peer_addr.ip().is_ipv4() != relay_public_ip.is_ipv4() {
        return Err(PeerAddressRejection::AddressFamilyMismatch);
    }
    if require_nonzero_port && peer_addr.port() == 0 {
        return Err(PeerAddressRejection::Forbidden);
    }

    let relay_is_loopback = relay_public_ip.is_loopback();
    match peer_addr.ip() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // Always reject unspecified (`0.0.0.0`), "this network" (`0.0.0.0/8`),
            // multicast (`224.0.0.0/4`), broadcast (`255.255.255.255`), and Class E (`240.0.0.0/4`).
            if v4.is_unspecified()
                || octets[0] == 0
                || v4.is_multicast()
                || v4.is_broadcast()
                || octets[0] >= 240
            {
                return Err(PeerAddressRejection::Forbidden);
            }

            if !relay_is_loopback {
                // Non-loopback relays unconditionally block loopback (`127.0.0.0/8`) and
                // link-local / cloud IMDS (`169.254.0.0/16`) even when `allow_private_peers` is set.
                if v4.is_loopback() || v4.is_link_local() {
                    return Err(PeerAddressRejection::Forbidden);
                }
                if !allow_private_peers
                    && (v4.is_private()
                        || v4.is_documentation()
                        || is_ipv4_cgnat(octets)
                        || is_ipv4_benchmarking(octets)
                        || is_ipv4_ietf_protocol(octets))
                {
                    return Err(PeerAddressRejection::Forbidden);
                }
            }
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            // Always reject unspecified (`::`), multicast (`ff00::/8`), IPv4-mapped (`::ffff:0:0/96`),
            // and NAT64 well-known prefix (`64:ff9b::/96`).
            if v6.is_unspecified()
                || v6.is_multicast()
                || v6.to_ipv4_mapped().is_some()
                || (segs[0] == 0x0064 && segs[1] == 0xff9b)
            {
                return Err(PeerAddressRejection::Forbidden);
            }

            if !relay_is_loopback {
                if v6.is_loopback() || v6.is_unicast_link_local() {
                    return Err(PeerAddressRejection::Forbidden);
                }
                if !allow_private_peers
                    && (v6.is_unique_local() || (segs[0] == 0x2001 && segs[1] == 0x0db8))
                {
                    return Err(PeerAddressRejection::Forbidden);
                }
            }
        }
    }

    Ok(())
}

const fn is_ipv4_cgnat(octets: [u8; 4]) -> bool {
    octets[0] == 100 && (octets[1] & 0xC0) == 64
}

const fn is_ipv4_benchmarking(octets: [u8; 4]) -> bool {
    octets[0] == 198 && (octets[1] & 0xFE) == 18
}

const fn is_ipv4_ietf_protocol(octets: [u8; 4]) -> bool {
    octets[0] == 192 && octets[1] == 0 && octets[2] == 0
}

impl RelayProtocolEngine {
    /// Creates a new protocol engine backed by real OS UDP sockets.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        authenticator: RelayAuthenticator,
        table: Arc<ShardedAllocationTable>,
        metrics: Arc<RelayMetrics>,
        clock: Arc<dyn Clock>,
        region: String,
        relay_public_ip: IpAddr,
        allow_private_peers: bool,
        relay_port_range: Option<(u16, u16)>,
    ) -> Self {
        Self::with_virtual_udp(
            authenticator,
            table,
            metrics,
            clock,
            region,
            relay_public_ip,
            allow_private_peers,
            relay_port_range,
            None,
        )
    }

    /// Creates a protocol engine optionally attached to a `VirtualUdpNetwork`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn with_virtual_udp(
        authenticator: RelayAuthenticator,
        table: Arc<ShardedAllocationTable>,
        metrics: Arc<RelayMetrics>,
        clock: Arc<dyn Clock>,
        region: String,
        relay_public_ip: IpAddr,
        allow_private_peers: bool,
        relay_port_range: Option<(u16, u16)>,
        virtual_udp: Option<Arc<VirtualUdpNetwork>>,
    ) -> Self {
        let region_tag = RttProbeReply::pack_region_tag(&region);
        Self {
            authenticator,
            table,
            metrics,
            clock,
            region,
            region_tag,
            relay_public_ip,
            allow_private_peers,
            relay_port_range,
            virtual_udp,
            port_cursor: AtomicU64::new(0),
            allocate_limiter: PerIpAllocateRateLimiter::default(),
        }
    }

    /// Configures custom per-source-IP sustained `Allocate` rate and burst limits.
    #[must_use]
    pub fn with_allocate_rate_limit(mut self, rate_per_sec: u32, burst_requests: u32) -> Self {
        self.allocate_limiter = PerIpAllocateRateLimiter::new(rate_per_sec, burst_requests);
        self
    }

    /// Processes a single incoming client packet (`ChannelData` or STUN/TURN message).
    pub async fn handle_client_packet(
        self: &Arc<Self>,
        raw_pkt: &[u8],
        tuple: ClientTuple,
        client_sink: &ClientSink,
    ) -> EngineReply {
        let recv_mono_ns = self.clock.now_monotonic_ns();
        let frame = match decode_wire_frame(raw_pkt) {
            Ok(f) => f,
            Err(_) => {
                self.metrics.inc_dropped(DropReason::Malformed);
                return EngineReply::None;
            }
        };

        match frame {
            WireFrame::ChannelData(cd) => {
                let Some(route) =
                    self.table
                        .lookup_fast_channel(tuple, cd.channel_number, recv_mono_ns)
                else {
                    self.metrics.inc_dropped(DropReason::Unpermitted);
                    return EngineReply::None;
                };

                if !route.entity.check_fast_path_admission(
                    route.credential_expiry_unix,
                    route.traffic_class,
                    cd.payload.len(),
                    recv_mono_ns / 1_000,
                    &self.metrics,
                ) {
                    return EngineReply::None;
                }

                if route
                    .relay_socket
                    .send_to(cd.payload, route.peer_addr)
                    .await
                    .is_ok()
                {
                    let done_ns = self.clock.now_monotonic_ns();
                    let in_bytes = u64::try_from(raw_pkt.len()).unwrap_or(0);
                    let out_bytes = u64::try_from(cd.payload.len()).unwrap_or(0);
                    route.entity.record_forwarded(in_bytes, out_bytes);
                    self.metrics.record_forward_packet_ns(
                        done_ns.saturating_sub(recv_mono_ns),
                        in_bytes,
                        out_bytes,
                    );
                }
                EngineReply::None
            }
            WireFrame::Stun(pkt) => {
                self.handle_stun_packet(pkt, tuple, client_sink, recv_mono_ns)
                    .await
            }
        }
    }

    async fn handle_stun_packet(
        self: &Arc<Self>,
        pkt: StunPacketView<'_>,
        tuple: ClientTuple,
        client_sink: &ClientSink,
        recv_mono_ns: u64,
    ) -> EngineReply {
        let attrs = match pkt.parse_attributes() {
            Ok(a) => a,
            Err(_) => {
                self.metrics.inc_dropped(DropReason::Malformed);
                if is_stun_request(pkt.msg_type) {
                    return EngineReply::Control(build_unauthenticated_error(
                        pkt.msg_type,
                        pkt.transaction_id,
                        400,
                        "Malformed STUN Attributes",
                        None,
                    ));
                }
                return EngineReply::None;
            }
        };

        match pkt.msg_type {
            MSG_BINDING_REQUEST => {
                let rtt_reply = attrs.rtt_probe_request.map(|req| {
                    self.metrics.inc_rtt_probes();
                    RttProbeReply {
                        client_send_ts_us: req.client_send_ts_us,
                        server_recv_ts_us: recv_mono_ns / 1_000,
                        server_send_ts_us: self.clock.now_monotonic_us(),
                        sequence: req.sequence,
                        load_permille: self.table.load_permille(),
                        draining: self.metrics.is_draining(),
                        region_tag: self.region_tag,
                    }
                });
                let mut stack_buf = [0u8; 128];
                let len = encode_binding_response_into(
                    &pkt.transaction_id,
                    tuple.client_addr,
                    rtt_reply.as_ref(),
                    &mut stack_buf,
                );
                EngineReply::StackBinding(stack_buf, len)
            }
            MSG_SEND_INDICATION => {
                self.handle_send_indication(pkt, &attrs, tuple, recv_mono_ns)
                    .await;
                EngineReply::None
            }
            MSG_ALLOCATE_REQUEST => {
                if !self
                    .allocate_limiter
                    .try_admit(tuple.client_addr.ip(), recv_mono_ns / 1_000)
                {
                    self.metrics.inc_dropped(DropReason::AllocateRateLimited);
                    return EngineReply::None;
                }
                EngineReply::Control(
                    self.handle_authenticated_turn_request(pkt, &attrs, tuple, client_sink)
                        .await,
                )
            }
            MSG_REFRESH_REQUEST | MSG_CREATE_PERMISSION_REQUEST | MSG_CHANNEL_BIND_REQUEST => {
                EngineReply::Control(
                    self.handle_authenticated_turn_request(pkt, &attrs, tuple, client_sink)
                        .await,
                )
            }
            _ => {
                if is_stun_request(pkt.msg_type) {
                    EngineReply::Control(build_unauthenticated_error(
                        pkt.msg_type,
                        pkt.transaction_id,
                        400,
                        "Unsupported STUN/TURN Method",
                        None,
                    ))
                } else {
                    self.metrics.inc_dropped(DropReason::Malformed);
                    EngineReply::None
                }
            }
        }
    }

    async fn handle_send_indication(
        &self,
        pkt: StunPacketView<'_>,
        attrs: &ParsedStunAttributes<'_>,
        tuple: ClientTuple,
        recv_mono_ns: u64,
    ) {
        let (Some(&peer_addr), Some(payload)) = (attrs.xor_peer_addresses.first(), attrs.data)
        else {
            self.metrics.inc_dropped(DropReason::Malformed);
            return;
        };
        if validate_peer_address(
            peer_addr,
            self.relay_public_ip,
            self.allow_private_peers,
            true,
        )
        .is_err()
        {
            self.metrics.inc_dropped(DropReason::Unpermitted);
            return;
        }
        let Some(alloc) = self.table.get_allocation(tuple) else {
            self.metrics.inc_dropped(DropReason::Unpermitted);
            return;
        };
        if !alloc.has_permission(peer_addr.ip(), recv_mono_ns) {
            self.metrics.inc_dropped(DropReason::Unpermitted);
            return;
        }
        if !alloc.entity.check_fast_path_admission(
            alloc.credential_expiry_unix,
            TrafficClass::Video,
            payload.len(),
            recv_mono_ns / 1_000,
            &self.metrics,
        ) {
            return;
        }
        if alloc.relay_socket.send_to(payload, peer_addr).await.is_ok() {
            let done_ns = self.clock.now_monotonic_ns();
            let in_bytes = u64::try_from(pkt.raw.len()).unwrap_or(0);
            let out_bytes = u64::try_from(payload.len()).unwrap_or(0);
            alloc.entity.record_forwarded(in_bytes, out_bytes);
            self.metrics.record_forward_packet_ns(
                done_ns.saturating_sub(recv_mono_ns),
                in_bytes,
                out_bytes,
            );
        }
    }

    async fn handle_authenticated_turn_request(
        self: &Arc<Self>,
        pkt: StunPacketView<'_>,
        attrs: &ParsedStunAttributes<'_>,
        tuple: ClientTuple,
        client_sink: &ClientSink,
    ) -> Vec<u8> {
        let use_sha256 = attrs.message_integrity_sha256.is_some();
        let has_integrity = use_sha256 || attrs.message_integrity.is_some();
        let (Some(username), Some(realm), Some(nonce), true) =
            (attrs.username, attrs.realm, attrs.nonce, has_integrity)
        else {
            // Standard RFC 5389 initial unauthenticated challenge (401 with REALM + NONCE).
            let challenge_nonce = self.authenticator.issue_nonce();
            return build_unauthenticated_error(
                pkt.msg_type,
                pkt.transaction_id,
                401,
                "Unauthorized",
                Some((self.authenticator.realm(), &challenge_nonce)),
            );
        };

        let (principal, keys) = match self.authenticator.resolve_stun_keys(username, realm, nonce) {
            Ok(pair) => pair,
            Err(AuthError::StaleNonce) => {
                self.metrics.inc_dropped(DropReason::AuthFailed);
                let fresh_nonce = self.authenticator.issue_nonce();
                return build_unauthenticated_error(
                    pkt.msg_type,
                    pkt.transaction_id,
                    438,
                    "Stale Nonce",
                    Some((self.authenticator.realm(), &fresh_nonce)),
                );
            }
            Err(_) => {
                self.metrics.inc_dropped(DropReason::AuthFailed);
                let fresh_nonce = self.authenticator.issue_nonce();
                return build_unauthenticated_error(
                    pkt.msg_type,
                    pkt.transaction_id,
                    401,
                    "Unauthorized",
                    Some((self.authenticator.realm(), &fresh_nonce)),
                );
            }
        };

        if self.table.is_entity_revoked(
            &principal.billing_entity_id,
            principal.credential_expiry_unix,
        ) {
            self.metrics.inc_dropped(DropReason::Revoked);
            let fresh_nonce = self.authenticator.issue_nonce();
            return build_unauthenticated_error(
                pkt.msg_type,
                pkt.transaction_id,
                401,
                "Entity Revoked",
                Some((self.authenticator.realm(), &fresh_nonce)),
            );
        }

        if !pkt.verify_integrity(attrs, &keys) {
            self.metrics.inc_dropped(DropReason::AuthFailed);
            let fresh_nonce = self.authenticator.issue_nonce();
            return build_unauthenticated_error(
                pkt.msg_type,
                pkt.transaction_id,
                401,
                "Integrity Verification Failed",
                Some((self.authenticator.realm(), &fresh_nonce)),
            );
        }

        match pkt.msg_type {
            MSG_ALLOCATE_REQUEST => {
                if self.metrics.is_draining() {
                    return build_signed_error(
                        pkt.msg_type,
                        pkt.transaction_id,
                        486,
                        "Relay Node Draining",
                        &keys,
                        use_sha256,
                    );
                }
                match attrs.requested_transport {
                    None => {
                        return build_signed_error(
                            pkt.msg_type,
                            pkt.transaction_id,
                            400,
                            "Missing REQUESTED-TRANSPORT",
                            &keys,
                            use_sha256,
                        );
                    }
                    Some(p) if p != TRANSPORT_PROTOCOL_UDP => {
                        return build_signed_error(
                            pkt.msg_type,
                            pkt.transaction_id,
                            442,
                            "Unsupported Transport Protocol",
                            &keys,
                            use_sha256,
                        );
                    }
                    Some(_) => {}
                }

                let Ok(relay_sock) = self.bind_peer_relay_socket() else {
                    return build_signed_error(
                        pkt.msg_type,
                        pkt.transaction_id,
                        486,
                        "Relay Port Pool Exhausted",
                        &keys,
                        use_sha256,
                    );
                };
                let Ok(local_addr) = relay_sock.local_addr() else {
                    return build_signed_error(
                        pkt.msg_type,
                        pkt.transaction_id,
                        500,
                        "Socket Bind Error",
                        &keys,
                        use_sha256,
                    );
                };
                let relayed_addr = SocketAddr::new(self.relay_public_ip, local_addr.port());
                let lifetime = self
                    .table
                    .clamp_lifetime_secs(attrs.lifetime, principal.credential_expiry_unix);
                let relay_sock_arc = Arc::new(relay_sock);

                match self.table.insert_allocation(NewAllocationParams {
                    tuple,
                    username: username.to_owned(),
                    billing_entity_id: principal.billing_entity_id.clone(),
                    credential_expiry_unix: principal.credential_expiry_unix,
                    lifetime_secs: lifetime,
                    relay_socket: relay_sock_arc,
                    relayed_addr,
                    client_sink: client_sink.clone(),
                }) {
                    Ok(alloc) => {
                        spawn_peer_to_client_loop(
                            alloc,
                            self.relay_public_ip,
                            self.allow_private_peers,
                            Arc::clone(&self.clock),
                            Arc::clone(&self.metrics),
                        );
                        let mut b = StunMessageBuilder::new(
                            success_response_type_for(pkt.msg_type),
                            pkt.transaction_id,
                        );
                        b.push_xor_address(ATTR_XOR_RELAYED_ADDRESS, relayed_addr)
                            .push_xor_address(ATTR_XOR_MAPPED_ADDRESS, tuple.client_addr)
                            .push_lifetime(lifetime);
                        finalize_signed(b, &keys, use_sha256)
                    }
                    Err(err) => {
                        map_alloc_error(pkt.msg_type, pkt.transaction_id, err, &keys, use_sha256)
                    }
                }
            }
            MSG_REFRESH_REQUEST => {
                match self
                    .table
                    .refresh_allocation(tuple, username, attrs.lifetime)
                {
                    Ok(effective_lifetime) => {
                        let mut b = StunMessageBuilder::new(
                            success_response_type_for(pkt.msg_type),
                            pkt.transaction_id,
                        );
                        b.push_lifetime(effective_lifetime);
                        finalize_signed(b, &keys, use_sha256)
                    }
                    Err(err) => {
                        map_alloc_error(pkt.msg_type, pkt.transaction_id, err, &keys, use_sha256)
                    }
                }
            }
            MSG_CREATE_PERMISSION_REQUEST => {
                if attrs.xor_peer_addresses.is_empty() {
                    return build_signed_error(
                        pkt.msg_type,
                        pkt.transaction_id,
                        400,
                        "Missing XOR-PEER-ADDRESS",
                        &keys,
                        use_sha256,
                    );
                }
                for &peer_addr in &attrs.xor_peer_addresses {
                    if let Err(rej) = validate_peer_address(
                        peer_addr,
                        self.relay_public_ip,
                        self.allow_private_peers,
                        false,
                    ) {
                        self.metrics.inc_dropped(DropReason::Unpermitted);
                        return map_peer_rejection_error(
                            pkt.msg_type,
                            pkt.transaction_id,
                            rej,
                            &keys,
                            use_sha256,
                        );
                    }
                }
                let peer_ips: Vec<IpAddr> = attrs
                    .xor_peer_addresses
                    .iter()
                    .map(SocketAddr::ip)
                    .collect();
                match self.table.create_permissions(tuple, username, &peer_ips) {
                    Ok(()) => {
                        let b = StunMessageBuilder::new(
                            success_response_type_for(pkt.msg_type),
                            pkt.transaction_id,
                        );
                        finalize_signed(b, &keys, use_sha256)
                    }
                    Err(err) => {
                        map_alloc_error(pkt.msg_type, pkt.transaction_id, err, &keys, use_sha256)
                    }
                }
            }
            MSG_CHANNEL_BIND_REQUEST => {
                let (Some(ch_num), Some(&peer_addr)) =
                    (attrs.channel_number, attrs.xor_peer_addresses.first())
                else {
                    return build_signed_error(
                        pkt.msg_type,
                        pkt.transaction_id,
                        400,
                        "Missing CHANNEL-NUMBER or XOR-PEER-ADDRESS",
                        &keys,
                        use_sha256,
                    );
                };
                if let Err(rej) = validate_peer_address(
                    peer_addr,
                    self.relay_public_ip,
                    self.allow_private_peers,
                    true,
                ) {
                    self.metrics.inc_dropped(DropReason::Unpermitted);
                    return map_peer_rejection_error(
                        pkt.msg_type,
                        pkt.transaction_id,
                        rej,
                        &keys,
                        use_sha256,
                    );
                }
                let traffic_class = attrs.traffic_class.unwrap_or(TrafficClass::Video);
                match self
                    .table
                    .bind_channel(tuple, username, ch_num, peer_addr, traffic_class)
                {
                    Ok(()) => {
                        let b = StunMessageBuilder::new(
                            success_response_type_for(pkt.msg_type),
                            pkt.transaction_id,
                        );
                        finalize_signed(b, &keys, use_sha256)
                    }
                    Err(err) => {
                        map_alloc_error(pkt.msg_type, pkt.transaction_id, err, &keys, use_sha256)
                    }
                }
            }
            _ => build_signed_error(
                pkt.msg_type,
                pkt.transaction_id,
                400,
                "Unsupported Method",
                &keys,
                use_sha256,
            ),
        }
    }

    fn bind_peer_relay_socket(&self) -> std::io::Result<RelayUdpSocket> {
        let bind_ip = match self.relay_public_ip {
            IpAddr::V4(v4) if v4.is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(v6) if v6.is_loopback() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };

        if let Some(ref vnet) = self.virtual_udp {
            let v = vnet.bind(SocketAddr::new(self.relay_public_ip, 0))?;
            return Ok(RelayUdpSocket::Virtual(v));
        }

        if let Some((min_port, max_port)) = self.relay_port_range {
            let span = u64::from(max_port.saturating_sub(min_port)) + 1;
            for _ in 0..span.min(128) {
                let offset = self.port_cursor.fetch_add(1, Ordering::Relaxed) % span;
                let candidate_port = min_port.saturating_add(u16::try_from(offset).unwrap_or(0));
                if let Ok(sock) =
                    bind_tuned_udp_std(SocketAddr::new(bind_ip, candidate_port), false)
                    && let Ok(tokio_sock) = UdpSocket::from_std(sock)
                {
                    return Ok(RelayUdpSocket::Os(tokio_sock));
                }
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                "exhausted configured relay port range",
            ))
        } else {
            let sock = bind_tuned_udp_std(SocketAddr::new(bind_ip, 0), false)?;
            Ok(RelayUdpSocket::Os(UdpSocket::from_std(sock)?))
        }
    }
}

/// Binds a non-blocking `std::net::UdpSocket` with tuned kernel receive/send buffers
/// (falling back gracefully when macOS/OS `maxsockbuf` limits reject large buffers).
pub fn bind_tuned_udp_std(
    addr: SocketAddr,
    reuse_addr: bool,
) -> std::io::Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if reuse_addr {
        let _ = sock.set_reuse_address(true);
    }
    for target_size in [26_214_400usize, 4_194_304, 1_048_576] {
        if sock.set_recv_buffer_size(target_size).is_ok() {
            break;
        }
    }
    for target_size in [26_214_400usize, 4_194_304, 1_048_576] {
        if sock.set_send_buffer_size(target_size).is_ok() {
            break;
        }
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

/// Spawns the dedicated `peer -> client` fast-path receiver loop for an allocation.
///
/// Pre-allocates its ingress and egress scratch buffers once on task startup so zero heap
/// allocations occur on the UDP forwarding fast path.
fn spawn_peer_to_client_loop(
    alloc: Arc<AllocationEntry>,
    relay_public_ip: IpAddr,
    allow_private_peers: bool,
    clock: Arc<dyn Clock>,
    metrics: Arc<RelayMetrics>,
) {
    tokio::spawn(async move {
        let mut recv_buf = vec![0u8; 65_536];
        let mut out_buf = vec![0u8; 65_600];
        let mut indication_seq: u64 = 1;
        let is_tcp_sink = matches!(alloc.client_sink, ClientSink::Tcp { .. });

        loop {
            tokio::select! {
                biased;
                () = alloc.cancel.cancelled() => {
                    break;
                }
                recv_res = alloc.relay_socket.recv_from(&mut recv_buf) => {
                    let Ok((n, peer_addr)) = recv_res else {
                        break;
                    };
                    let recv_mono_ns = clock.now_monotonic_ns();
                    if alloc.expires_at_mono_ns.load(Ordering::Acquire) <= recv_mono_ns {
                        break;
                    }
                    if validate_peer_address(peer_addr, relay_public_ip, allow_private_peers, true).is_err() {
                        metrics.inc_dropped(DropReason::Unpermitted);
                        continue;
                    }

                    let snap = alloc.peer_routes.load();
                    let permitted = snap
                        .permissions
                        .get(&peer_addr.ip())
                        .is_some_and(|&exp| exp > recv_mono_ns);
                    if !permitted {
                        metrics.inc_dropped(DropReason::Unpermitted);
                        continue;
                    }

                    let active_channel = snap
                        .channels_by_peer
                        .get(&peer_addr)
                        .copied()
                        .filter(|&(_, _, exp)| exp > recv_mono_ns);

                    let traffic_class = active_channel
                        .map_or(TrafficClass::Video, |(_, tc, _)| tc);

                    if !alloc.entity.check_fast_path_admission(
                        alloc.credential_expiry_unix,
                        traffic_class,
                        n,
                        recv_mono_ns / 1_000,
                        &metrics,
                    ) {
                        continue;
                    }

                    let encode_res = if let Some((ch_num, _, _)) = active_channel {
                        encode_channel_data_into(ch_num, &recv_buf[..n], is_tcp_sink, &mut out_buf)
                    } else {
                        let mut tx_id = [0u8; 12];
                        tx_id[4..12].copy_from_slice(&indication_seq.to_be_bytes());
                        indication_seq = indication_seq.wrapping_add(1);
                        encode_data_indication_into(&tx_id, peer_addr, &recv_buf[..n], &mut out_buf)
                    };

                    let Ok(out_len) = encode_res else {
                        metrics.inc_dropped(DropReason::Malformed);
                        continue;
                    };

                    let delivered = match &alloc.client_sink {
                        ClientSink::Udp { socket, client_addr } => {
                            socket.send_to(&out_buf[..out_len], *client_addr).await.is_ok()
                        }
                        ClientSink::Tcp { tx } => {
                            tx.try_send(Bytes::copy_from_slice(&out_buf[..out_len])).is_ok()
                        }
                    };

                    if delivered {
                        let done_ns = clock.now_monotonic_ns();
                        let in_bytes = u64::try_from(n).unwrap_or(0);
                        let out_bytes = u64::try_from(out_len).unwrap_or(0);
                        alloc.entity.record_forwarded(in_bytes, out_bytes);
                        metrics.record_forward_packet_ns(
                            done_ns.saturating_sub(recv_mono_ns),
                            in_bytes,
                            out_bytes,
                        );
                    }
                }
            }
        }
    });
}

const fn is_stun_request(msg_type: u16) -> bool {
    (msg_type & 0x0110) == 0x0000
}

fn build_unauthenticated_error(
    req_type: u16,
    transaction_id: [u8; 12],
    code: u16,
    reason: &str,
    challenge: Option<(&str, &str)>,
) -> Vec<u8> {
    let mut b = StunMessageBuilder::new(error_response_type_for(req_type), transaction_id);
    b.push_error_code(code, reason);
    if let Some((realm, nonce)) = challenge {
        b.push_str(ATTR_REALM, realm).push_str(ATTR_NONCE, nonce);
    }
    b.push_fingerprint();
    b.build()
}

fn build_signed_error(
    req_type: u16,
    transaction_id: [u8; 12],
    code: u16,
    reason: &str,
    keys: &StunIntegrityKeys,
    use_sha256: bool,
) -> Vec<u8> {
    let mut b = StunMessageBuilder::new(error_response_type_for(req_type), transaction_id);
    b.push_error_code(code, reason);
    finalize_signed(b, keys, use_sha256)
}

fn finalize_signed(
    mut builder: StunMessageBuilder,
    keys: &StunIntegrityKeys,
    use_sha256: bool,
) -> Vec<u8> {
    if use_sha256 {
        builder.sign_integrity_sha256(keys);
    } else {
        builder.sign_integrity_sha1(keys);
    }
    builder.push_fingerprint();
    builder.build()
}

fn map_peer_rejection_error(
    req_type: u16,
    transaction_id: [u8; 12],
    rejection: PeerAddressRejection,
    keys: &StunIntegrityKeys,
    use_sha256: bool,
) -> Vec<u8> {
    let (code, reason) = match rejection {
        PeerAddressRejection::AddressFamilyMismatch => (443, "Peer Address Family Mismatch"),
        PeerAddressRejection::Forbidden => (403, "Forbidden Peer Address"),
    };
    build_signed_error(req_type, transaction_id, code, reason, keys, use_sha256)
}

fn map_alloc_error(
    req_type: u16,
    transaction_id: [u8; 12],
    err: AllocationOpError,
    keys: &StunIntegrityKeys,
    use_sha256: bool,
) -> Vec<u8> {
    let (code, reason) = match err {
        AllocationOpError::AllocationMismatch | AllocationOpError::NotFound => {
            (437, "Allocation Mismatch")
        }
        AllocationOpError::WrongCredentials => (441, "Wrong Credentials"),
        AllocationOpError::EntityRevoked => (401, "Entity Revoked"),
        AllocationOpError::QuotaReached => (486, "Allocation Quota Reached"),
        AllocationOpError::ChannelConflict => (400, "Channel Binding Conflict"),
    };
    build_signed_error(req_type, transaction_id, code, reason, keys, use_sha256)
}

/// Suppresses unused-import lint if `ATTR_DATA` / `ATTR_LIFETIME` / `ATTR_XOR_PEER_ADDRESS` are used via `stun`.
const _: (u16, u16, u16) = (ATTR_DATA, ATTR_LIFETIME, ATTR_XOR_PEER_ADDRESS);
