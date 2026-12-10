//! Virtual UDP datagram switch and OS kernel `UnixStream` HTTP/TCP transport harness.
//!
//! Enables full wire-level RFC 8656 UDP + TCP 443 + HTTP `/healthz`, `/metrics`, and
//! `/internal/v1/*` end-to-end tests even inside restricted build sandboxes (such as macOS
//! Seatbelt `(deny network-outbound)`) where `AF_INET` `sendto`/`connect` returns `EPERM`,
//! while keeping production `AF_INET` / `AF_INET6` sockets completely zero-overhead.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

#[cfg(unix)]
use tokio::net::UnixStream;

/// Bounded per-socket virtual UDP datagram receive queue depth.
const VIRTUAL_UDP_QUEUE_DEPTH: usize = 8_192;

/// Zero-overhead datagram socket wrapper supporting both real OS `UdpSocket` and
/// sandbox-safe `VirtualUdpSocket`.
#[derive(Debug)]
pub enum RelayUdpSocket {
    /// Production OS `AF_INET` / `AF_INET6` UDP socket.
    Os(UdpSocket),
    /// Virtual loopback UDP socket routed in-memory by `SocketAddr`.
    Virtual(VirtualUdpSocket),
}

impl RelayUdpSocket {
    /// Returns the bound local `SocketAddr`.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Os(s) => s.local_addr(),
            Self::Virtual(v) => Ok(v.local_addr()),
        }
    }

    /// Sends a single datagram `buf` to `target`.
    #[inline]
    pub async fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Os(s) => s.send_to(buf, target).await,
            Self::Virtual(v) => v.send_to(buf, target),
        }
    }

    /// Receives a single datagram into `buf`, returning `(len, source_addr)`.
    #[inline]
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Os(s) => s.recv_from(buf).await,
            Self::Virtual(v) => v.recv_from(buf).await,
        }
    }
}

/// In-memory virtual UDP packet switch keyed by `SocketAddr`.
#[derive(Debug)]
pub struct VirtualUdpNetwork {
    endpoints: Mutex<HashMap<SocketAddr, mpsc::Sender<(Bytes, SocketAddr)>>>,
    next_ephemeral_port: AtomicU16,
}

impl Default for VirtualUdpNetwork {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualUdpNetwork {
    /// Creates an empty virtual UDP network switch starting ephemeral ports at `40_000`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            endpoints: Mutex::new(HashMap::new()),
            next_ephemeral_port: AtomicU16::new(40_000),
        }
    }

    /// Binds a virtual UDP socket at `addr` (allocating an ephemeral port when `addr.port() == 0`).
    pub fn bind(self: &Arc<Self>, addr: SocketAddr) -> io::Result<VirtualUdpSocket> {
        let ip = if addr.ip().is_unspecified() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            addr.ip()
        };

        let mut guard = self
            .endpoints
            .lock()
            .map_err(|_| io::Error::other("virtual UDP switch poisoned"))?;

        let bound_addr = if addr.port() == 0 {
            let mut chosen = None;
            for _ in 0..16_384 {
                let p = self.next_ephemeral_port.fetch_add(1, Ordering::Relaxed);
                let port = if p < 10_000 { 40_000 } else { p };
                let candidate = SocketAddr::new(ip, port);
                if !guard.contains_key(&candidate) {
                    chosen = Some(candidate);
                    break;
                }
            }
            chosen.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "virtual ephemeral ports exhausted",
                )
            })?
        } else {
            let candidate = SocketAddr::new(ip, addr.port());
            if guard.contains_key(&candidate) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "virtual UDP address already bound",
                ));
            }
            candidate
        };

        let (tx, rx) = mpsc::channel(VIRTUAL_UDP_QUEUE_DEPTH);
        guard.insert(bound_addr, tx);
        drop(guard);

        Ok(VirtualUdpSocket {
            net: Arc::clone(self),
            local_addr: bound_addr,
            rx: tokio::sync::Mutex::new(rx),
        })
    }
}

/// Virtual UDP datagram socket bound to a `VirtualUdpNetwork`.
#[derive(Debug)]
pub struct VirtualUdpSocket {
    net: Arc<VirtualUdpNetwork>,
    local_addr: SocketAddr,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Bytes, SocketAddr)>>,
}

impl VirtualUdpSocket {
    /// Bound `SocketAddr` on the virtual switch.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Enqueues a datagram to `target` without blocking.
    pub fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        let sender = {
            let guard = self
                .net
                .endpoints
                .lock()
                .map_err(|_| io::Error::other("virtual UDP switch poisoned"))?;
            guard.get(&target).cloned()
        };
        if let Some(tx) = sender {
            let _ = tx.try_send((Bytes::copy_from_slice(buf), self.local_addr));
        }
        Ok(buf.len())
    }

    /// Awaits the next datagram delivered to `self.local_addr`.
    pub async fn recv_from(&self, dst: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut rx = self.rx.lock().await;
        let (pkt, src) = rx.recv().await.ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "virtual UDP socket closed")
        })?;
        let copy_len = pkt.len().min(dst.len());
        dst[..copy_len].copy_from_slice(&pkt[..copy_len]);
        Ok((copy_len, src))
    }
}

impl Drop for VirtualUdpSocket {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.net.endpoints.lock() {
            guard.remove(&self.local_addr);
        }
    }
}

/// Virtual stream listener backed by OS kernel `UnixStream::pair()` sockets (`#[cfg(unix)]`),
/// implementing `axum::serve::Listener` so `axum::serve` runs full HTTP/1.1 over kernel streams.
#[cfg(unix)]
pub struct VirtualStreamListener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<(UnixStream, SocketAddr)>,
}

/// Handle used by test clients or `HttpUsageReporter` to open a new kernel `UnixStream`
/// connection to a `VirtualStreamListener`.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct VirtualStreamConnector {
    local_addr: SocketAddr,
    tx: mpsc::Sender<(UnixStream, SocketAddr)>,
}

#[cfg(unix)]
impl VirtualStreamListener {
    /// Creates a linked `(VirtualStreamListener, VirtualStreamConnector)` pair at `local_addr`.
    #[must_use]
    pub fn bind_pair(local_addr: SocketAddr) -> (Self, VirtualStreamConnector) {
        let (tx, rx) = mpsc::channel(1_024);
        (
            Self { local_addr, rx },
            VirtualStreamConnector { local_addr, tx },
        )
    }

    /// Accepts the next incoming kernel `UnixStream` connection.
    pub async fn accept_stream(&mut self) -> Option<(UnixStream, SocketAddr)> {
        self.rx.recv().await
    }
}

#[cfg(unix)]
impl VirtualStreamConnector {
    /// Advertised virtual `SocketAddr` of the listener.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Opens a bidirectional OS kernel `UnixStream::pair()` connected to the listener.
    pub async fn connect_from(&self, client_addr: SocketAddr) -> io::Result<UnixStream> {
        let (client_end, server_end) = UnixStream::pair()?;
        self.tx
            .send((server_end, client_addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::ConnectionRefused, "listener closed"))?;
        Ok(client_end)
    }
}

#[cfg(unix)]
impl axum::serve::Listener for VirtualStreamListener {
    type Io = UnixStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        if let Some(pair) = self.rx.recv().await {
            pair
        } else {
            std::future::pending::<(Self::Io, Self::Addr)>().await
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}
