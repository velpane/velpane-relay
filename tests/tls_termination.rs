//! TLS termination on the TCP TURN listener (`turns://`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]
//!
//! Verifies that a relay started with `tls_cert_pem` + `tls_key_pem`:
//! 1. completes a real TLS handshake and answers stream-framed STUN inside it,
//! 2. reads a trusted PROXY protocol v2 preamble *before* the handshake and reports the real
//!    client address inside TLS,
//! 3. rejects plaintext TURN, garbage, and a client that does not trust the certificate, and
//!    counts each as `tls_handshake_failed`,
//! 4. advertises `tls=true` in the startup URI only when it actually terminates TLS,
//! 5. refuses to start with a certificate and key that do not belong together.

use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use velpane_relay::stun::{
    MSG_BINDING_REQUEST, MSG_BINDING_RESPONSE, STUN_HEADER_LEN, StunMessageBuilder, WireFrame,
    decode_wire_frame,
};
use velpane_relay::{
    DropReason, NoopUsageReporter, RawRelayConfig, RelayError, RunningRelay, SystemClock,
    VirtualRelayHarness, build_proxy_v2_tcp_header,
};

const TEST_STATIC_SECRET: &str = "static_selfhost_secret_9876543210k9Qz";
const TEST_DOMAIN: &str = "relay.example.com";

struct TlsFixture {
    dir: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    cert_der: CertificateDer<'static>,
}

impl TlsFixture {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "vp_tls_term_{tag}_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir_all(&dir).unwrap();
        let generated = rcgen::generate_simple_self_signed(vec![TEST_DOMAIN.to_owned()]).unwrap();
        let cert_path = dir.join("fullchain.pem");
        let key_path = dir.join("privkey.pem");
        fs::write(&cert_path, generated.cert.pem()).unwrap();
        write_private_key(&key_path, &generated.key_pair.serialize_pem());
        Self {
            dir,
            cert_path,
            key_path,
            cert_der: generated.cert.der().clone(),
        }
    }

    fn client_connector(&self) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert_der.clone()).unwrap();
        connector_with_roots(roots)
    }
}

impl Drop for TlsFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn write_private_key(path: &Path, pem: &str) {
    fs::write(path, pem).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[allow(deprecated)] // same provider as the relay; see `velpane_relay::tls`
fn connector_with_roots(roots: RootCertStore) -> TlsConnector {
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

fn raw_config(fixture: Option<&TlsFixture>) -> RawRelayConfig {
    let mut raw = RawRelayConfig::default();
    raw.public_domain = Some(TEST_DOMAIN.to_owned());
    raw.relay_secret = Some(TEST_STATIC_SECRET.to_owned());
    if let Some(fx) = fixture {
        raw.tls_cert_pem = Some(fx.cert_path.clone());
        raw.tls_key_pem = Some(fx.key_path.clone());
    }
    raw
}

fn start_harness(raw: RawRelayConfig) -> Result<VirtualRelayHarness, RelayError> {
    let cfg = raw.validate().unwrap();
    RunningRelay::start_virtual_loopback(
        cfg,
        Arc::new(SystemClock::new()),
        Arc::new(NoopUsageReporter),
    )
}

async fn read_stun_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut hdr = [0u8; STUN_HEADER_LEN];
    stream.read_exact(&mut hdr).await.unwrap();
    let body_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    let mut out = hdr.to_vec();
    out.resize(STUN_HEADER_LEN + body_len, 0);
    stream
        .read_exact(&mut out[STUN_HEADER_LEN..])
        .await
        .unwrap();
    out
}

async fn binding_round_trip<S>(stream: &mut S, txn: [u8; 12]) -> SocketAddr
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut req = StunMessageBuilder::new(MSG_BINDING_REQUEST, txn);
    req.push_fingerprint();
    stream.write_all(&req.build()).await.unwrap();
    stream.flush().await.unwrap();

    let raw = read_stun_frame(stream).await;
    let WireFrame::Stun(pkt) = decode_wire_frame(&raw).unwrap() else {
        panic!("expected a STUN Binding response inside TLS");
    };
    assert_eq!(pkt.msg_type, MSG_BINDING_RESPONSE);
    assert_eq!(pkt.transaction_id, txn);
    pkt.parse_attributes()
        .unwrap()
        .xor_mapped_address
        .expect("Binding response carries XOR-MAPPED-ADDRESS")
}

/// Waits until the relay closes the connection. A close with unread bytes may surface as a reset.
async fn assert_closed_without_reply<S: AsyncRead + Unpin>(stream: &mut S, what: &str) {
    let mut probe = [0u8; 64];
    loop {
        match stream.read(&mut probe).await {
            Ok(0) => return,
            // A TLS alert record is the only acceptable reply; anything STUN-shaped is a failure.
            Ok(n) => assert_eq!(
                probe[0], 0x15,
                "{what}: relay answered {n} non-alert bytes on a TLS listener"
            ),
            Err(err) => {
                assert!(
                    matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::UnexpectedEof
                    ),
                    "{what}: unexpected error instead of close: {err}"
                );
                return;
            }
        }
    }
}

async fn wait_for_tls_failures(harness: &VirtualRelayHarness, at_least: u64) {
    for _ in 0..200 {
        if harness
            .relay
            .metrics()
            .dropped_packets(DropReason::TlsHandshakeFailed)
            >= at_least
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!(
        "expected at least {at_least} tls_handshake_failed drops, saw {}",
        harness
            .relay
            .metrics()
            .dropped_packets(DropReason::TlsHandshakeFailed)
    );
}

#[tokio::test]
async fn tls_listener_serves_stun_inside_a_verified_tls_session() {
    let fixture = TlsFixture::new("ok");
    let harness = start_harness(raw_config(Some(&fixture))).unwrap();
    let connector = fixture.client_connector();
    let server_name = ServerName::try_from(TEST_DOMAIN).unwrap();

    let client_addr: SocketAddr = "198.51.100.23:40123".parse().unwrap();
    let tcp = harness.connect_tcp_443_from(client_addr).await.unwrap();
    let mut tls = connector.connect(server_name.clone(), tcp).await.unwrap();

    // Several requests on one session prove the stream framer keeps running inside TLS.
    for i in 0..3u8 {
        let mapped = binding_round_trip(&mut tls, [0x40 + i; 12]).await;
        assert_eq!(mapped, client_addr);
    }
    assert_eq!(
        harness
            .relay
            .metrics()
            .dropped_packets(DropReason::TlsHandshakeFailed),
        0
    );
    harness.relay.shutdown().await;
}

#[tokio::test]
async fn tls_listener_reads_trusted_proxy_v2_preamble_before_the_handshake() {
    let fixture = TlsFixture::new("proxy");
    let lb_addr: SocketAddr = "10.24.0.8:52000".parse().unwrap();
    let mut raw = raw_config(Some(&fixture));
    raw.accept_proxy_protocol_v2 = true;
    raw.trusted_proxy_ips = vec![lb_addr.ip()];
    let harness = start_harness(raw).unwrap();
    let connector = fixture.client_connector();
    let server_name = ServerName::try_from(TEST_DOMAIN).unwrap();

    let real_client: SocketAddr = "203.0.113.77:51820".parse().unwrap();
    let lb_dest: SocketAddr = "198.51.100.10:443".parse().unwrap();
    let mut tcp = harness.connect_tcp_443_from(lb_addr).await.unwrap();
    let preamble = build_proxy_v2_tcp_header(real_client, lb_dest, &[]).unwrap();
    tcp.write_all(&preamble).await.unwrap();

    let mut tls = connector.connect(server_name, tcp).await.unwrap();
    let mapped = binding_round_trip(&mut tls, [0x51; 12]).await;
    assert_eq!(
        mapped, real_client,
        "the address from the PROXY v2 preamble must be reported inside TLS"
    );
    harness.relay.shutdown().await;
}

#[tokio::test]
async fn tls_listener_rejects_plaintext_garbage_and_untrusting_clients() {
    let fixture = TlsFixture::new("reject");
    let harness = start_harness(raw_config(Some(&fixture))).unwrap();

    // 1. Plaintext TURN on a TLS listener gets no STUN answer.
    {
        let mut tcp = harness.connect_tcp_443().await.unwrap();
        let mut req = StunMessageBuilder::new(MSG_BINDING_REQUEST, [0x61; 12]);
        req.push_fingerprint();
        tcp.write_all(&req.build()).await.unwrap();
        assert_closed_without_reply(&mut tcp, "plaintext STUN").await;
    }
    wait_for_tls_failures(&harness, 1).await;

    // 2. Random bytes that are not a TLS record.
    {
        let mut tcp = harness.connect_tcp_443().await.unwrap();
        tcp.write_all(&[0xFFu8; 96]).await.unwrap();
        assert_closed_without_reply(&mut tcp, "garbage bytes").await;
    }
    wait_for_tls_failures(&harness, 2).await;

    // 3. A client that does not trust the relay certificate aborts the handshake.
    {
        let other = TlsFixture::new("other_ca");
        let wrong_connector = other.client_connector();
        let tcp = harness.connect_tcp_443().await.unwrap();
        let server_name = ServerName::try_from(TEST_DOMAIN).unwrap();
        assert!(wrong_connector.connect(server_name, tcp).await.is_err());
    }
    wait_for_tls_failures(&harness, 3).await;

    // 4. A client that trusts the certificate but asks for another host name is refused too.
    {
        let connector = fixture.client_connector();
        let tcp = harness.connect_tcp_443().await.unwrap();
        let server_name = ServerName::try_from("other.example.net").unwrap();
        assert!(connector.connect(server_name, tcp).await.is_err());
    }
    wait_for_tls_failures(&harness, 4).await;

    // The listener still serves a correct client afterwards.
    let connector = fixture.client_connector();
    let tcp = harness.connect_tcp_443().await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from(TEST_DOMAIN).unwrap(), tcp)
        .await
        .unwrap();
    binding_round_trip(&mut tls, [0x62; 12]).await;
    harness.relay.shutdown().await;
}

#[tokio::test]
async fn plain_listener_still_serves_plaintext_and_startup_uri_tracks_real_tls() {
    // Without certificates the listener stays plaintext, even on port 443.
    let plain_cfg = raw_config(None).validate().unwrap();
    let plain_uri = plain_cfg.startup_uri.clone().unwrap();
    assert!(
        !plain_uri.tls(),
        "a relay without certificates must not advertise TLS"
    );
    let harness = RunningRelay::start_virtual_loopback(
        plain_cfg,
        Arc::new(SystemClock::new()),
        Arc::new(NoopUsageReporter),
    )
    .unwrap();
    let mut tcp = harness.connect_tcp_443().await.unwrap();
    binding_round_trip(&mut tcp, [0x71; 12]).await;
    harness.relay.shutdown().await;

    // With certificates the URI says tls=true on the default port.
    let fixture = TlsFixture::new("uri");
    let tls_cfg = raw_config(Some(&fixture)).validate().unwrap();
    let tls_uri = tls_cfg.startup_uri.clone().unwrap();
    assert!(tls_uri.tls());
    assert_eq!(tls_uri.port(), 443);

    // An upstream TLS terminator is declared with auto_tls and no local certificate.
    let mut fronted = raw_config(None);
    fronted.auto_tls = true;
    let fronted_cfg = fronted.validate().unwrap();
    assert!(fronted_cfg.startup_uri.unwrap().tls());
    assert!(fronted_cfg.tls_config.is_none());
}

#[tokio::test]
async fn relay_refuses_to_start_with_a_mismatched_certificate_and_key() {
    let cert_owner = TlsFixture::new("mismatch_cert");
    let key_owner = TlsFixture::new("mismatch_key");
    let mut raw = raw_config(None);
    raw.tls_cert_pem = Some(cert_owner.cert_path.clone());
    raw.tls_key_pem = Some(key_owner.key_path.clone());

    let Err(err) = start_harness(raw) else {
        panic!("a certificate and key from different pairs must not start a TLS listener");
    };
    assert!(matches!(err, RelayError::Config(_)), "got {err:?}");
}
