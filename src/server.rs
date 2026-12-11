//! Asynchronous dual-listener (`UDP 3478` + `TCP 443` stream-framed fallback) TURN relay runtime.

use std::fmt;
use std::io;
#[cfg(unix)]
use std::net::Ipv4Addr;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::auth::RelayAuthenticator;
use crate::clock::{Clock, SystemClock};
use crate::config::RelayConfig;
use crate::control::{InternalControlState, build_internal_router};
use crate::error::{ProxyV2Error, RelayError};
use crate::loopback::RelayUdpSocket;
#[cfg(unix)]
use crate::loopback::{VirtualStreamConnector, VirtualStreamListener, VirtualUdpNetwork};
use crate::metrics::{DropReason, RelayMetrics};
use crate::protocol::{EngineReply, RelayProtocolEngine, bind_tuned_udp_std};
use crate::proxy_v2::{ProxyV2Header, is_raw_tls_record_prefix, read_proxy_v2_from_stream};
use crate::stun::{
    CHANNEL_DATA_HEADER_LEN, MAX_CHANNEL_DATA_PAYLOAD_LEN, MAX_STUN_BODY_LEN, STUN_HEADER_LEN,
    STUN_MAGIC_COOKIE, is_valid_channel_number,
};
use crate::table::{ClientSink, ClientTransport, ClientTuple, ShardedAllocationTable};
use crate::tls::{TLS_HANDSHAKE_TIMEOUT_SECS, build_tls_acceptor};
use crate::usage::{
    HttpUsageReporter, NoopUsageReporter, UsageReporter, spawn_usage_reporter_loop,
};

/// Bounded outgoing frame queue depth per TCP 443 fallback client connection.
const TCP_CLIENT_SEND_QUEUE_DEPTH: usize = 256;

#[derive(Clone)]
struct TcpListenerSecurityOptions {
    accept_proxy_protocol_v2: bool,
    trusted_proxy_ips: Arc<[IpAddr]>,
}

/// Running `velpane-relay` instance handle exposing bound addresses and lifecycle controls.
pub struct RunningRelay {
    udp_local_addr: SocketAddr,
    tcp_local_addr: SocketAddr,
    internal_local_addr: SocketAddr,
    engine: Arc<RelayProtocolEngine>,
    shutdown: CancellationToken,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for RunningRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningRelay")
            .field("udp_local_addr", &self.udp_local_addr)
            .field("tcp_local_addr", &self.tcp_local_addr)
            .field("internal_local_addr", &self.internal_local_addr)
            .finish()
    }
}

/// Sandbox-compatible loopback relay harness running the identical `RelayProtocolEngine`,
/// TCP 443 stream framer, and `axum` internal HTTP control router over `VirtualUdpNetwork`
/// and OS kernel `UnixStream::pair()` sockets.
#[cfg(unix)]
pub struct VirtualRelayHarness {
    /// Active relay node handle.
    pub relay: RunningRelay,
    /// Shared virtual UDP datagram switch.
    pub udp_net: Arc<VirtualUdpNetwork>,
    tcp_connector: VirtualStreamConnector,
    internal_http_connector: VirtualStreamConnector,
    next_client_port: AtomicU16,
}

#[cfg(unix)]
impl VirtualRelayHarness {
    /// Binds a new client or peer virtual UDP socket on `127.0.0.1:<ephemeral>`.
    pub fn bind_udp(&self) -> io::Result<crate::loopback::VirtualUdpSocket> {
        self.udp_net
            .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
    }

    /// Opens an OS kernel `UnixStream` connected directly to the relay's TCP 443 fallback listener.
    pub async fn connect_tcp_443(&self) -> io::Result<tokio::net::UnixStream> {
        let port = self.next_client_port.fetch_add(1, Ordering::Relaxed);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        self.tcp_connector.connect_from(addr).await
    }

    /// Opens an OS kernel `UnixStream` to the TCP 443 listener originating from `peer_addr`
    /// (used to verify trusted vs untrusted PROXY protocol v2 upstream IPs).
    pub async fn connect_tcp_443_from(
        &self,
        peer_addr: SocketAddr,
    ) -> io::Result<tokio::net::UnixStream> {
        self.tcp_connector.connect_from(peer_addr).await
    }

    /// Opens an OS kernel `UnixStream` connected directly to the relay's internal HTTP server
    /// (`/healthz`, `/metrics`, `POST /internal/v1/revoke`, `POST /internal/v1/quota`).
    pub async fn connect_internal_http(&self) -> io::Result<tokio::net::UnixStream> {
        let port = self.next_client_port.fetch_add(1, Ordering::Relaxed);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        self.internal_http_connector.connect_from(addr).await
    }
}

impl RunningRelay {
    /// Starts a complete `velpane-relay` node with the default OS `SystemClock`.
    pub async fn start(config: RelayConfig) -> Result<Self, RelayError> {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let reporter: Arc<dyn UsageReporter> = if let Some(ref url) = config.usage_report_url {
            let http = HttpUsageReporter::from_http_url(url, config.control_token.clone())
                .map_err(|reason| {
                    RelayError::Config(crate::error::ConfigError::InvalidParameter { reason })
                })?;
            Arc::new(http)
        } else {
            Arc::new(NoopUsageReporter)
        };
        Self::start_with_deps(config, clock, reporter).await
    }

    /// Starts a `velpane-relay` node with custom `Clock` and `UsageReporter` dependencies.
    pub async fn start_with_deps(
        config: RelayConfig,
        clock: Arc<dyn Clock>,
        usage_reporter: Arc<dyn UsageReporter>,
    ) -> Result<Self, RelayError> {
        let started_at_mono_ns = clock.now_monotonic_ns();
        let metrics = Arc::new(RelayMetrics::new());
        let table = Arc::new(ShardedAllocationTable::new(
            config.max_allocations,
            config.video_throttle_bps,
            Arc::clone(&clock),
            Arc::clone(&metrics),
        ));
        let authenticator = RelayAuthenticator::new(
            config.realm.clone(),
            config.auth_mode.clone(),
            Arc::clone(&clock),
        );
        let engine = Arc::new(
            RelayProtocolEngine::new(
                authenticator,
                Arc::clone(&table),
                Arc::clone(&metrics),
                Arc::clone(&clock),
                config.region.clone(),
                config.relay_public_ip,
                config.allow_private_peers,
                config.relay_port_range,
            )
            .with_allocate_rate_limit(config.allocate_rate_per_ip, config.allocate_burst_per_ip),
        );

        let tcp_security = TcpListenerSecurityOptions {
            accept_proxy_protocol_v2: config.accept_proxy_protocol_v2,
            trusted_proxy_ips: Arc::from(config.trusted_proxy_ips.into_boxed_slice()),
        };

        let udp_std = bind_tuned_udp_std(config.udp_bind, true)?;
        let udp_socket = Arc::new(RelayUdpSocket::Os(UdpSocket::from_std(udp_std)?));
        let udp_local_addr = udp_socket.local_addr()?;

        let tls_acceptor = match config.tls_config.as_ref() {
            Some(tls_cfg) => Some(build_tls_acceptor(tls_cfg)?),
            None => None,
        };

        let tcp_listener = TcpListener::bind(config.tcp_bind).await?;
        let tcp_local_addr = tcp_listener.local_addr()?;

        let internal_listener = TcpListener::bind(config.internal_bind).await?;
        let internal_local_addr = internal_listener.local_addr()?;

        let shutdown = CancellationToken::new();
        let mut tasks = Vec::with_capacity(4);

        tasks.push(spawn_udp_listener_loop(
            udp_socket,
            Arc::clone(&engine),
            shutdown.clone(),
        ));
        tasks.push(spawn_tcp_listener_loop(
            tcp_listener,
            Arc::clone(&engine),
            tcp_security,
            tls_acceptor,
            shutdown.clone(),
        ));

        let control_state = InternalControlState {
            table: Arc::clone(&table),
            metrics: Arc::clone(&metrics),
            clock: Arc::clone(&clock),
            started_at_mono_ns,
            region: config.region.clone(),
            latest_known_version: config.latest_known_version.clone(),
            control_token: config.control_token.clone(),
        };
        let router = build_internal_router(control_state);
        let internal_cancel = shutdown.clone();
        tasks.push(tokio::spawn(async move {
            let _ = axum::serve(internal_listener, router)
                .with_graceful_shutdown(async move {
                    internal_cancel.cancelled().await;
                })
                .await;
        }));

        tasks.push(spawn_usage_reporter_loop(
            Arc::clone(&table),
            Arc::clone(&metrics),
            Arc::clone(&clock),
            config.region.clone(),
            Duration::from_secs(config.usage_report_interval_secs),
            usage_reporter,
            shutdown.clone(),
        ));

        Ok(Self {
            udp_local_addr,
            tcp_local_addr,
            internal_local_addr,
            engine,
            shutdown,
            tasks,
        })
    }

    /// Starts the complete `velpane-relay` stack over `VirtualUdpNetwork` and OS kernel
    /// `UnixStream::pair()` listeners for sandbox-compatible E2E wire verification.
    #[cfg(unix)]
    pub fn start_virtual_loopback(
        config: RelayConfig,
        clock: Arc<dyn Clock>,
        usage_reporter: Arc<dyn UsageReporter>,
    ) -> Result<VirtualRelayHarness, RelayError> {
        let started_at_mono_ns = clock.now_monotonic_ns();
        let metrics = Arc::new(RelayMetrics::new());
        let table = Arc::new(ShardedAllocationTable::new(
            config.max_allocations,
            config.video_throttle_bps,
            Arc::clone(&clock),
            Arc::clone(&metrics),
        ));
        let authenticator = RelayAuthenticator::new(
            config.realm.clone(),
            config.auth_mode.clone(),
            Arc::clone(&clock),
        );
        let udp_net = Arc::new(VirtualUdpNetwork::new());
        let engine = Arc::new(
            RelayProtocolEngine::with_virtual_udp(
                authenticator,
                Arc::clone(&table),
                Arc::clone(&metrics),
                Arc::clone(&clock),
                config.region.clone(),
                config.relay_public_ip,
                config.allow_private_peers,
                config.relay_port_range,
                Some(Arc::clone(&udp_net)),
            )
            .with_allocate_rate_limit(config.allocate_rate_per_ip, config.allocate_burst_per_ip),
        );

        let tcp_security = TcpListenerSecurityOptions {
            accept_proxy_protocol_v2: config.accept_proxy_protocol_v2,
            trusted_proxy_ips: Arc::from(config.trusted_proxy_ips.into_boxed_slice()),
        };
        let tls_acceptor = match config.tls_config.as_ref() {
            Some(tls_cfg) => Some(build_tls_acceptor(tls_cfg)?),
            None => None,
        };

        let udp_virt = udp_net.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3478))?;
        let udp_local_addr = udp_virt.local_addr();
        let udp_socket = Arc::new(RelayUdpSocket::Virtual(udp_virt));

        let tcp_local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let (mut tcp_vlistener, tcp_connector) = VirtualStreamListener::bind_pair(tcp_local_addr);

        let internal_local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090);
        let (internal_vlistener, internal_http_connector) =
            VirtualStreamListener::bind_pair(internal_local_addr);

        let shutdown = CancellationToken::new();
        let mut tasks = Vec::with_capacity(4);

        tasks.push(spawn_udp_listener_loop(
            udp_socket,
            Arc::clone(&engine),
            shutdown.clone(),
        ));

        let tcp_engine = Arc::clone(&engine);
        let tcp_cancel = shutdown.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = tcp_cancel.cancelled() => break,
                    maybe_conn = tcp_vlistener.accept_stream() => {
                        let Some((unix_stream, client_addr)) = maybe_conn else {
                            break;
                        };
                        let conn_engine = Arc::clone(&tcp_engine);
                        let conn_sec = tcp_security.clone();
                        let conn_cancel = tcp_cancel.clone();
                        let conn_tls = tls_acceptor.clone();
                        tokio::spawn(async move {
                            if let Some(acceptor) = conn_tls {
                                handle_tls_client_connection(
                                    unix_stream,
                                    acceptor,
                                    client_addr,
                                    conn_engine,
                                    conn_sec,
                                    conn_cancel,
                                ).await;
                            } else {
                                let (reader, writer) = unix_stream.into_split();
                                handle_stream_client_connection(
                                    reader,
                                    writer,
                                    client_addr,
                                    conn_engine,
                                    conn_sec,
                                    conn_cancel,
                                ).await;
                            }
                        });
                    }
                }
            }
        }));

        let control_state = InternalControlState {
            table: Arc::clone(&table),
            metrics: Arc::clone(&metrics),
            clock: Arc::clone(&clock),
            started_at_mono_ns,
            region: config.region.clone(),
            latest_known_version: config.latest_known_version.clone(),
            control_token: config.control_token.clone(),
        };
        let router = build_internal_router(control_state);
        let internal_cancel = shutdown.clone();
        tasks.push(tokio::spawn(async move {
            let _ = axum::serve(internal_vlistener, router)
                .with_graceful_shutdown(async move {
                    internal_cancel.cancelled().await;
                })
                .await;
        }));

        tasks.push(spawn_usage_reporter_loop(
            Arc::clone(&table),
            Arc::clone(&metrics),
            Arc::clone(&clock),
            config.region,
            Duration::from_secs(config.usage_report_interval_secs),
            usage_reporter,
            shutdown.clone(),
        ));

        let relay = Self {
            udp_local_addr,
            tcp_local_addr,
            internal_local_addr,
            engine,
            shutdown,
            tasks,
        };
        Ok(VirtualRelayHarness {
            relay,
            udp_net,
            tcp_connector,
            internal_http_connector,
            next_client_port: AtomicU16::new(51_000),
        })
    }

    /// Actual bound UDP listener socket address.
    #[must_use]
    pub const fn udp_local_addr(&self) -> SocketAddr {
        self.udp_local_addr
    }

    /// Actual bound TCP fallback listener socket address.
    #[must_use]
    pub const fn tcp_local_addr(&self) -> SocketAddr {
        self.tcp_local_addr
    }

    /// Actual bound internal HTTP `/healthz`, `/metrics`, and control API socket address.
    #[must_use]
    pub const fn internal_local_addr(&self) -> SocketAddr {
        self.internal_local_addr
    }

    /// Reference to the shared allocation table.
    #[must_use]
    pub fn table(&self) -> &Arc<ShardedAllocationTable> {
        &self.engine.table
    }

    /// Reference to the lock-free metrics registry.
    #[must_use]
    pub fn metrics(&self) -> &Arc<RelayMetrics> {
        &self.engine.metrics
    }

    /// Enters graceful drain mode (`SIGUSR1`): stops accepting new TURN allocations while
    /// allowing existing allocations to continue forwarding smoothly.
    pub fn enter_drain_mode(&self) {
        self.engine.metrics.set_draining(true);
    }

    /// Gracefully stops all listeners, background reporters, and active allocations within `< 2s`.
    pub async fn shutdown(self) {
        self.shutdown.cancel();
        let wait_all = async {
            for handle in self.tasks {
                let _ = handle.await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(2), wait_all).await;
    }
}

fn spawn_udp_listener_loop(
    udp_socket: Arc<RelayUdpSocket>,
    engine: Arc<RelayProtocolEngine>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut recv_buf = vec![0u8; 65_536];
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = udp_socket.recv_from(&mut recv_buf) => {
                    let Ok((n, client_addr)) = res else {
                        continue;
                    };
                    let tuple = ClientTuple {
                        transport: ClientTransport::Udp,
                        client_addr,
                    };
                    let sink = ClientSink::Udp {
                        socket: Arc::clone(&udp_socket),
                        client_addr,
                    };
                    match engine.handle_client_packet(&recv_buf[..n], tuple, &sink).await {
                        EngineReply::None => {}
                        EngineReply::StackBinding(buf, len) => {
                            let _ = udp_socket.send_to(&buf[..len], client_addr).await;
                        }
                        EngineReply::Control(resp) => {
                            let _ = udp_socket.send_to(&resp, client_addr).await;
                        }
                    }
                }
            }
        }
    })
}

fn spawn_tcp_listener_loop(
    tcp_listener: TcpListener,
    engine: Arc<RelayProtocolEngine>,
    tcp_security: TcpListenerSecurityOptions,
    tls_acceptor: Option<TlsAcceptor>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                accept_res = tcp_listener.accept() => {
                    let Ok((stream, client_addr)) = accept_res else {
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let conn_engine = Arc::clone(&engine);
                    let conn_sec = tcp_security.clone();
                    let conn_cancel = cancel.clone();
                    let conn_tls = tls_acceptor.clone();
                    tokio::spawn(async move {
                        match conn_tls {
                            None => {
                                let (reader, writer) = stream.into_split();
                                handle_stream_client_connection(
                                    reader,
                                    writer,
                                    client_addr,
                                    conn_engine,
                                    conn_sec,
                                    conn_cancel,
                                ).await;
                            }
                            Some(acceptor) => {
                                handle_tls_client_connection(
                                    stream,
                                    acceptor,
                                    client_addr,
                                    conn_engine,
                                    conn_sec,
                                    conn_cancel,
                                ).await;
                            }
                        }
                    });
                }
            }
        }
    })
}

/// Serves one connection on a TLS-terminating TCP listener: reads the optional PROXY protocol v2
/// preamble in the clear (it precedes the TLS handshake), completes the TLS handshake within
/// [`TLS_HANDSHAKE_TIMEOUT_SECS`], then runs the regular stream-framed TURN loop inside TLS.
async fn handle_tls_client_connection<S>(
    mut stream: S,
    acceptor: TlsAcceptor,
    peer_addr: SocketAddr,
    engine: Arc<RelayProtocolEngine>,
    tcp_security: TcpListenerSecurityOptions,
    server_cancel: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(effective_client_addr) = resolve_effective_client_addr(
        &mut stream,
        peer_addr,
        &engine,
        &tcp_security,
        &server_cancel,
    )
    .await
    else {
        let _ = stream.shutdown().await;
        return;
    };

    let handshake = tokio::time::timeout(
        Duration::from_secs(TLS_HANDSHAKE_TIMEOUT_SECS),
        acceptor.accept(stream),
    );
    let tls_stream = tokio::select! {
        biased;
        () = server_cancel.cancelled() => return,
        res = handshake => match res {
            Ok(Ok(tls_stream)) => tls_stream,
            Ok(Err(_)) | Err(_) => {
                engine.metrics.inc_dropped(DropReason::TlsHandshakeFailed);
                return;
            }
        },
    };

    let (reader, writer) = tokio::io::split(tls_stream);
    run_stream_frame_loop(reader, writer, effective_client_addr, engine, server_cancel).await;
}

enum TcpFrameReadError {
    UnexpectedTlsRecord,
    Malformed,
}

async fn handle_stream_client_connection<R, W>(
    mut reader: R,
    mut writer: W,
    peer_addr: SocketAddr,
    engine: Arc<RelayProtocolEngine>,
    tcp_security: TcpListenerSecurityOptions,
    server_cancel: CancellationToken,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let Some(effective_client_addr) = resolve_effective_client_addr(
        &mut reader,
        peer_addr,
        &engine,
        &tcp_security,
        &server_cancel,
    )
    .await
    else {
        let _ = writer.shutdown().await;
        return;
    };
    run_stream_frame_loop(reader, writer, effective_client_addr, engine, server_cancel).await;
}

/// Resolves the real client address for a new TCP connection, consuming the PROXY protocol v2
/// preamble when the listener is configured to require one. Returns `None` when the connection
/// must be closed (health check, untrusted upstream, malformed header, or shutdown).
async fn resolve_effective_client_addr<R>(
    reader: &mut R,
    peer_addr: SocketAddr,
    engine: &RelayProtocolEngine,
    tcp_security: &TcpListenerSecurityOptions,
    server_cancel: &CancellationToken,
) -> Option<SocketAddr>
where
    R: AsyncRead + Unpin,
{
    if !tcp_security.accept_proxy_protocol_v2 {
        return Some(peer_addr);
    }
    let proxy_res = tokio::select! {
        biased;
        () = server_cancel.cancelled() => return None,
        r = read_proxy_v2_from_stream(reader, peer_addr, &tcp_security.trusted_proxy_ips) => r,
    };
    match proxy_res {
        Ok(None) => None,
        Ok(Some(ProxyV2Header::Local)) => Some(peer_addr),
        Ok(Some(ProxyV2Header::Proxy { client_addr, .. })) => Some(client_addr),
        Err(ProxyV2Error::UnexpectedTlsRecord) => {
            engine
                .metrics
                .inc_dropped(DropReason::UnexpectedTlsRecordOnPlainTcp);
            tracing::warn!(
                upstream = %peer_addr,
                "rejected raw TLS ClientHello on a listener expecting PROXY protocol v2 first"
            );
            None
        }
        Err(err) => {
            engine
                .metrics
                .inc_dropped(DropReason::ProxyProtocolRejected);
            tracing::warn!(
                upstream = %peer_addr,
                reason = %err,
                "rejected invalid or untrusted PROXY protocol v2 connection"
            );
            None
        }
    }
}

/// Runs the RFC 8656 stream-framed STUN/TURN/`ChannelData` loop for one client over any
/// reliable byte stream (plain TCP, TLS, or the in-process test harness).
async fn run_stream_frame_loop<R, W>(
    mut reader: R,
    mut writer: W,
    effective_client_addr: SocketAddr,
    engine: Arc<RelayProtocolEngine>,
    server_cancel: CancellationToken,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let tuple = ClientTuple {
        transport: ClientTransport::Tcp,
        client_addr: effective_client_addr,
    };
    let (tx, mut rx) = mpsc::channel::<Bytes>(TCP_CLIENT_SEND_QUEUE_DEPTH);
    let sink = ClientSink::Tcp { tx: tx.clone() };
    let conn_done = CancellationToken::new();

    let writer_done = conn_done.clone();
    let writer_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = writer_done.cancelled() => break,
                maybe_frame = rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        break;
                    };
                    if writer.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = writer.shutdown().await;
    });

    let mut frame_buf = vec![0u8; 65_600];
    let mut alloc_cancel: Option<CancellationToken> = None;

    loop {
        let read_res = if let Some(ref ac) = alloc_cancel {
            tokio::select! {
                biased;
                () = server_cancel.cancelled() => break,
                () = ac.cancelled() => break,
                r = read_next_tcp_turn_frame(&mut reader, &mut frame_buf) => r,
            }
        } else {
            tokio::select! {
                biased;
                () = server_cancel.cancelled() => break,
                r = read_next_tcp_turn_frame(&mut reader, &mut frame_buf) => r,
            }
        };

        let frame_len = match read_res {
            Ok(Some(len)) => len,
            Ok(None) => break,
            Err(TcpFrameReadError::UnexpectedTlsRecord) => {
                engine
                    .metrics
                    .inc_dropped(DropReason::UnexpectedTlsRecordOnPlainTcp);
                tracing::warn!(
                    client = %effective_client_addr,
                    "rejected raw TLS ClientHello arriving on unencrypted TCP TURN listener"
                );
                break;
            }
            Err(TcpFrameReadError::Malformed) => {
                engine.metrics.inc_dropped(DropReason::Malformed);
                break;
            }
        };

        match engine
            .handle_client_packet(&frame_buf[..frame_len], tuple, &sink)
            .await
        {
            EngineReply::None => {}
            EngineReply::StackBinding(buf, len) => {
                if tx.send(Bytes::copy_from_slice(&buf[..len])).await.is_err() {
                    break;
                }
            }
            EngineReply::Control(resp) => {
                if alloc_cancel.is_none()
                    && let Some(alloc) = engine.table.get_allocation(tuple)
                {
                    alloc_cancel = Some(alloc.cancel.clone());
                }
                if tx.send(Bytes::from(resp)).await.is_err() {
                    break;
                }
            }
        }
    }

    conn_done.cancel();
    engine.table.remove_allocation(tuple);
    let _ = writer_handle.await;
}

/// Reads a single RFC 8656 / RFC 8489 stream-framed STUN message or 4-byte-padded `ChannelData`
/// packet from `reader` into `buf`, validating header length bounds before reading payload bytes.
async fn read_next_tcp_turn_frame<R>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<Option<usize>, TcpFrameReadError>
where
    R: AsyncRead + Unpin,
{
    let first_byte = match reader.read_u8().await {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(_) => return Err(TcpFrameReadError::Malformed),
    };
    buf[0] = first_byte;
    reader
        .read_exact(&mut buf[1..4])
        .await
        .map_err(|_| TcpFrameReadError::Malformed)?;

    // Detect raw TLS Handshake / ClientHello (`0x16 0x03 0x00..=0x04 <len_hi> <len_lo>`) arriving
    // on an unencrypted TCP listener (e.g. misconfigured upstream L4 TLS passthrough).
    if first_byte == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
        match reader.read_u8().await {
            Ok(len_lo) => {
                buf[4] = len_lo;
                if is_raw_tls_record_prefix(&buf[..5]) {
                    return Err(TcpFrameReadError::UnexpectedTlsRecord);
                }
            }
            Err(_) => return Err(TcpFrameReadError::UnexpectedTlsRecord),
        }
        return Err(TcpFrameReadError::Malformed);
    }

    match first_byte & 0xC0 {
        0x00 => {
            let body_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
            if body_len % 4 != 0 || body_len > MAX_STUN_BODY_LEN {
                return Err(TcpFrameReadError::Malformed);
            }
            reader
                .read_exact(&mut buf[4..STUN_HEADER_LEN])
                .await
                .map_err(|_| TcpFrameReadError::Malformed)?;
            let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if cookie != STUN_MAGIC_COOKIE {
                return Err(TcpFrameReadError::Malformed);
            }
            let total_len = STUN_HEADER_LEN + body_len;
            if total_len > buf.len() {
                return Err(TcpFrameReadError::Malformed);
            }
            if body_len > 0 {
                reader
                    .read_exact(&mut buf[STUN_HEADER_LEN..total_len])
                    .await
                    .map_err(|_| TcpFrameReadError::Malformed)?;
            }
            Ok(Some(total_len))
        }
        0x40 => {
            let channel = u16::from_be_bytes([buf[0], buf[1]]);
            if !is_valid_channel_number(channel) {
                return Err(TcpFrameReadError::Malformed);
            }
            let payload_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
            if payload_len > MAX_CHANNEL_DATA_PAYLOAD_LEN {
                return Err(TcpFrameReadError::Malformed);
            }
            let padded_len = (payload_len + 3) & !3;
            let wire_total = CHANNEL_DATA_HEADER_LEN + padded_len;
            if wire_total > buf.len() {
                return Err(TcpFrameReadError::Malformed);
            }
            if padded_len > 0 {
                reader
                    .read_exact(&mut buf[CHANNEL_DATA_HEADER_LEN..wire_total])
                    .await
                    .map_err(|_| TcpFrameReadError::Malformed)?;
            }
            Ok(Some(CHANNEL_DATA_HEADER_LEN + payload_len))
        }
        _ => Err(TcpFrameReadError::Malformed),
    }
}
