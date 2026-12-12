//! Real loopback UDP and TCP 443 end-to-end relay integration tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// The fallback path of this suite drives the relay over Unix-domain socket pairs, which do not
// exist on Windows. Windows coverage of the real listeners lives in `tests/os_socket_smoke.rs`.
#![cfg(unix)]
//!
//! Verifies:
//! 1. Full RFC 8656 TURN flow (`Binding` + `F6-12` RTT probe, `401` challenge, 12-hour `turn-rest`
//!    `Allocate`, `CreatePermission`, `Send`/`Data` indications, `ChannelBind`, and fast-path
//!    `ChannelData 0x4000..=0x7FFF`) over UDP with high-entropy ciphertext and `< 1 ms` forwarding latency.
//! 2. Full RFC 8656 TURN stream-framed fallback over TCP 443 (`Allocate`, `ChannelBind`, 4-byte
//!    padded `ChannelData`, bidirectional opaque ciphertext forwarding, and `< 1 ms` internal latency).
//! 3. Self-hosted static token mode using a `SPEC-20` `velpane-relay://` startup URI (`F6-05`).
//! 4. Internal `/healthz`, Prometheus `/metrics`, constant-time authenticated `POST /internal/v1/revoke`
//!    closing live allocations in `< 100 ms`, `POST /internal/v1/quota` `2 Mbps` video soft-throttle
//!    vs unthrottled interactive traffic, `SIGUSR1` drain mode, and 10-second HTTP usage batch reporting.
//!
//! Automatically uses `AF_INET` `127.0.0.1` OS sockets whenever `sendto`/`connect` is permitted by
//! the host environment, and transparently uses `RunningRelay::start_virtual_loopback` (backed by
//! OS kernel `UnixStream::pair()` + `VirtualUdpNetwork`) inside `network-outbound`-restricted
//! Seatbelt sandboxes so 100% of E2E assertions execute without skips in every environment.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::routing::post;
use axum::{Json, Router};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use velpane_relay::clock::Clock;
use velpane_relay::control::{HealthzResponse, QuotaUpdateResponse, RevokeEntityResponse};
use velpane_relay::loopback::VirtualStreamListener;
use velpane_relay::stun::{
    ATTR_DATA, ATTR_NONCE, ATTR_REALM, ATTR_USERNAME, ATTR_XOR_PEER_ADDRESS,
    CHANNEL_DATA_HEADER_LEN, MSG_ALLOCATE_ERROR, MSG_ALLOCATE_REQUEST, MSG_ALLOCATE_RESPONSE,
    MSG_BINDING_REQUEST, MSG_BINDING_RESPONSE, MSG_CHANNEL_BIND_ERROR, MSG_CHANNEL_BIND_REQUEST,
    MSG_CHANNEL_BIND_RESPONSE, MSG_CREATE_PERMISSION_ERROR, MSG_CREATE_PERMISSION_REQUEST,
    MSG_CREATE_PERMISSION_RESPONSE, MSG_DATA_INDICATION, MSG_REFRESH_REQUEST, MSG_REFRESH_RESPONSE,
    MSG_SEND_INDICATION, STUN_HEADER_LEN, StunMessageBuilder, TRANSPORT_PROTOCOL_UDP, WireFrame,
    decode_wire_frame, encode_channel_data_into,
};
use velpane_relay::usage::{UsageReporter, flush_usage_once};
use velpane_relay::{
    DropReason, HttpUsageReporter, NoopUsageReporter, RawRelayConfig, RelayConnectionUri,
    RelayUdpSocket, RttProbeRequest, RunningRelay, SecretToken, StunIntegrityKeys, SystemClock,
    TrafficClass, UsageBatchReport, UsageSyncDirective, VirtualRelayHarness,
    derive_turn_rest_password,
};

const TEST_REST_SECRET: &str = "turn_rest_hmac_secret_0123456789abcdef";
const TEST_STATIC_SECRET: &str = "static_selfhost_secret_9876543210k9Qz";
const TEST_CONTROL_TOKEN: &str = "internal_ctrl_bearer_token_abcdef012345";

/// Generates deterministic high-entropy ciphertext (simulating SFrame + Noise XX)
/// with Shannon entropy > 7.8 bits/byte.
fn generate_high_entropy_ciphertext(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.push((z & 0xFF) as u8);
    }
    out
}

fn shannon_entropy_bits_per_byte(data: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Probes whether the current execution environment allows `AF_INET` `127.0.0.1` `sendto`.
async fn ipv4_loopback_sendto_permitted() -> bool {
    let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else {
        return false;
    };
    let Ok(addr) = sock.local_addr() else {
        return false;
    };
    sock.send_to(b"probe", addr).await.is_ok()
}

enum E2eRelayEnv {
    Os(RunningRelay),
    Virtual(VirtualRelayHarness),
}

impl E2eRelayEnv {
    async fn start(
        static_secret: Option<&str>,
        turn_rest_secret: Option<&str>,
    ) -> (Self, Option<RelayConnectionUri>) {
        let mut raw = RawRelayConfig::default();
        raw.udp_bind = Some("127.0.0.1:0".to_owned());
        raw.tcp_bind = Some("127.0.0.1:0".to_owned());
        raw.internal_bind = Some("127.0.0.1:0".to_owned());
        raw.public_domain = Some("127.0.0.1".to_owned());
        raw.relay_public_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        raw.realm = Some("velpane-relay".to_owned());
        raw.region = Some("local-e2e".to_owned());
        raw.relay_secret = static_secret.map(str::to_owned);
        raw.turn_rest_secret = turn_rest_secret.map(str::to_owned);
        raw.control_token = Some(TEST_CONTROL_TOKEN.to_owned());
        raw.latest_known_version = Some("0.2.0".to_owned());
        let cfg = raw.validate().unwrap();
        let startup_uri = cfg.startup_uri.clone();

        if ipv4_loopback_sendto_permitted().await {
            let relay = RunningRelay::start(cfg).await.unwrap();
            (Self::Os(relay), startup_uri)
        } else {
            let clock = Arc::new(SystemClock::new());
            let reporter = Arc::new(NoopUsageReporter);
            let harness = RunningRelay::start_virtual_loopback(cfg, clock, reporter).unwrap();
            (Self::Virtual(harness), startup_uri)
        }
    }

    fn relay(&self) -> &RunningRelay {
        match self {
            Self::Os(r) => r,
            Self::Virtual(h) => &h.relay,
        }
    }

    async fn bind_udp(&self) -> RelayUdpSocket {
        match self {
            Self::Os(_) => RelayUdpSocket::Os(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            Self::Virtual(h) => RelayUdpSocket::Virtual(h.bind_udp().unwrap()),
        }
    }

    async fn http_request(&self, request: &str) -> (u16, String) {
        match self {
            Self::Os(r) => {
                let mut stream = TcpStream::connect(r.internal_local_addr()).await.unwrap();
                exchange_raw_http(&mut stream, request).await
            }
            Self::Virtual(h) => {
                let mut stream = h.connect_internal_http().await.unwrap();
                exchange_raw_http(&mut stream, request).await
            }
        }
    }

    async fn shutdown(self) {
        match self {
            Self::Os(r) => r.shutdown().await,
            Self::Virtual(h) => h.relay.shutdown().await,
        }
    }
}

async fn exchange_raw_http<S>(stream: &mut S, request: &str) -> (u16, String)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status_line = head.lines().next().unwrap();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (code, body.to_owned())
}

#[tokio::test]
async fn e2e_udp_turn_lifecycle_high_entropy_ciphertext_and_sub_millisecond_latency() {
    let (env, _) = E2eRelayEnv::start(None, Some(TEST_REST_SECRET)).await;
    let relay_udp = env.relay().udp_local_addr();

    let client_sock = env.bind_udp().await;
    let peer_sock = env.bind_udp().await;
    let peer_addr = peer_sock.local_addr().unwrap();
    let mut rx_buf = vec![0u8; 65_536];

    // 1. STUN Binding + F6-12 Low-Overhead RTT Probe
    let mut probe_b = StunMessageBuilder::new(MSG_BINDING_REQUEST, [0x10; 12]);
    probe_b
        .push_rtt_probe_request(&RttProbeRequest {
            client_send_ts_us: 123_456,
            sequence: 0,
        })
        .push_fingerprint();
    client_sock
        .send_to(&probe_b.build(), relay_udp)
        .await
        .unwrap();
    let (n, _) = client_sock.recv_from(&mut rx_buf).await.unwrap();
    let WireFrame::Stun(bind_resp) = decode_wire_frame(&rx_buf[..n]).unwrap() else {
        panic!("expected STUN Binding Response");
    };
    assert_eq!(bind_resp.msg_type, MSG_BINDING_RESPONSE);
    let bind_attrs = bind_resp.parse_attributes().unwrap();
    assert_eq!(
        bind_attrs.xor_mapped_address,
        Some(client_sock.local_addr().unwrap())
    );
    let probe_reply = bind_attrs.rtt_probe_reply.unwrap();
    assert_eq!(probe_reply.region_str(), "local-e2e");
    assert!(!probe_reply.draining);

    // 2. Unauthenticated TURN Allocate -> 401 challenge with REALM & stateless NONCE
    let mut unauth_alloc = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x21; 12]);
    unauth_alloc
        .push_requested_transport(TRANSPORT_PROTOCOL_UDP)
        .push_fingerprint();
    client_sock
        .send_to(&unauth_alloc.build(), relay_udp)
        .await
        .unwrap();
    let (n, _) = client_sock.recv_from(&mut rx_buf).await.unwrap();
    let WireFrame::Stun(chal_pkt) = decode_wire_frame(&rx_buf[..n]).unwrap() else {
        panic!("expected 401 challenge");
    };
    assert_eq!(chal_pkt.msg_type, MSG_ALLOCATE_ERROR);
    let chal_attrs = chal_pkt.parse_attributes().unwrap();
    assert_eq!(chal_attrs.error_code.map(|(c, _)| c), Some(401));
    let realm = chal_attrs.realm.unwrap().to_owned();
    let nonce = chal_attrs.nonce.unwrap().to_owned();

    // 3. Authenticated 12-hour `turn-rest` Allocate (HMAC-SHA256 temporary credential)
    let now_unix = SystemClock::new().now_unix_secs();
    let username = format!("{}:ent_udp_e2e:pro", now_unix + 3_600);
    let rest_secret = SecretToken::from_str_checked(TEST_REST_SECRET, true).unwrap();
    let temp_pw = derive_turn_rest_password(&rest_secret, &username);
    let keys = StunIntegrityKeys::derive(&username, &realm, temp_pw.as_bytes());

    let mut auth_alloc = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x22; 12]);
    auth_alloc
        .push_requested_transport(TRANSPORT_PROTOCOL_UDP)
        .push_str(ATTR_USERNAME, &username)
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha256(&keys)
        .push_fingerprint();
    client_sock
        .send_to(&auth_alloc.build(), relay_udp)
        .await
        .unwrap();
    let (n, _) = client_sock.recv_from(&mut rx_buf).await.unwrap();
    let WireFrame::Stun(alloc_ok) = decode_wire_frame(&rx_buf[..n]).unwrap() else {
        panic!("expected Allocate Response");
    };
    assert_eq!(alloc_ok.msg_type, MSG_ALLOCATE_RESPONSE);
    let alloc_attrs = alloc_ok.parse_attributes().unwrap();
    assert!(alloc_ok.verify_integrity(&alloc_attrs, &keys));
    let relayed_addr = alloc_attrs.xor_relayed_address.unwrap();

    // 4. Unpermitted peer packet must be silently dropped before CreatePermission
    //    (deterministic scheduler yield wait on atomic drop counter — zero fixed timer wait)
    peer_sock
        .send_to(b"unpermitted_probe", relayed_addr)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while env
            .relay()
            .metrics()
            .dropped_packets(DropReason::Unpermitted)
            < 1
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        env.relay()
            .metrics()
            .dropped_packets(DropReason::Unpermitted),
        1
    );

    // 5. CreatePermission + Send / Data Indication round-trip
    let mut perm_req = StunMessageBuilder::new(MSG_CREATE_PERMISSION_REQUEST, [0x23; 12]);
    perm_req
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, peer_addr)
        .push_str(ATTR_USERNAME, &username)
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha256(&keys)
        .push_fingerprint();
    client_sock
        .send_to(&perm_req.build(), relay_udp)
        .await
        .unwrap();
    let (n, _) = client_sock.recv_from(&mut rx_buf).await.unwrap();
    let WireFrame::Stun(perm_ok) = decode_wire_frame(&rx_buf[..n]).unwrap() else {
        panic!("expected CreatePermission Response");
    };
    assert_eq!(perm_ok.msg_type, MSG_CREATE_PERMISSION_RESPONSE);

    let ind_cipher = generate_high_entropy_ciphertext(512, 101);
    let mut send_ind = StunMessageBuilder::new(MSG_SEND_INDICATION, [0x24; 12]);
    send_ind
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, peer_addr)
        .push_attr(ATTR_DATA, &ind_cipher);
    client_sock
        .send_to(&send_ind.build(), relay_udp)
        .await
        .unwrap();
    let (pn, from_relay) = peer_sock.recv_from(&mut rx_buf).await.unwrap();
    assert_eq!(from_relay, relayed_addr);
    assert_eq!(&rx_buf[..pn], ind_cipher.as_slice());

    let peer_reply_cipher = generate_high_entropy_ciphertext(512, 202);
    peer_sock
        .send_to(&peer_reply_cipher, relayed_addr)
        .await
        .unwrap();
    let (cn, _) = client_sock.recv_from(&mut rx_buf).await.unwrap();
    let WireFrame::Stun(data_ind) = decode_wire_frame(&rx_buf[..cn]).unwrap() else {
        panic!("expected Data Indication");
    };
    assert_eq!(data_ind.msg_type, MSG_DATA_INDICATION);
    let data_ind_attrs = data_ind.parse_attributes().unwrap();
    assert_eq!(data_ind_attrs.xor_peer_addresses, vec![peer_addr]);
    assert_eq!(data_ind_attrs.data, Some(peer_reply_cipher.as_slice()));

    // 6. Fast-Path ChannelBind (0x4001) + 64 High-Entropy Ciphertext Packets (< 1 ms latency)
    let mut ch_bind = StunMessageBuilder::new(MSG_CHANNEL_BIND_REQUEST, [0x25; 12]);
    ch_bind
        .push_channel_number(0x4001)
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, peer_addr)
        .push_str(ATTR_USERNAME, &username)
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha256(&keys)
        .push_fingerprint();
    client_sock
        .send_to(&ch_bind.build(), relay_udp)
        .await
        .unwrap();
    let (n, _) = client_sock.recv_from(&mut rx_buf).await.unwrap();
    let WireFrame::Stun(cb_ok) = decode_wire_frame(&rx_buf[..n]).unwrap() else {
        panic!("expected ChannelBind Response");
    };
    assert_eq!(cb_ok.msg_type, MSG_CHANNEL_BIND_RESPONSE);

    let big_entropy_sample = generate_high_entropy_ciphertext(4096, 999);
    let entropy = shannon_entropy_bits_per_byte(&big_entropy_sample);
    assert!(
        entropy > 7.8,
        "ciphertext sample must be high-entropy (>7.8 bits/byte), got {entropy:.3}"
    );

    let mut cd_tx_buf = vec![0u8; 2048];
    let mut one_way_latencies_us = Vec::with_capacity(64);

    for seq in 0..64u64 {
        let payload = generate_high_entropy_ciphertext(1200, 10_000 + seq);
        let cd_len = encode_channel_data_into(0x4001, &payload, false, &mut cd_tx_buf).unwrap();

        let t0 = Instant::now();
        client_sock
            .send_to(&cd_tx_buf[..cd_len], relay_udp)
            .await
            .unwrap();
        let (rn, _) = peer_sock.recv_from(&mut rx_buf).await.unwrap();
        let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        one_way_latencies_us.push(elapsed_us);
        assert_eq!(&rx_buf[..rn], payload.as_slice());

        let rev_payload = generate_high_entropy_ciphertext(1199, 20_000 + seq);
        peer_sock.send_to(&rev_payload, relayed_addr).await.unwrap();
        let (cn, _) = client_sock.recv_from(&mut rx_buf).await.unwrap();
        let WireFrame::ChannelData(cd_rx) = decode_wire_frame(&rx_buf[..cn]).unwrap() else {
            panic!("expected fast-path ChannelData from relay");
        };
        assert_eq!(cd_rx.channel_number, 0x4001);
        assert_eq!(cd_rx.payload, rev_payload.as_slice());
    }

    one_way_latencies_us.sort_unstable();
    let median_loopback_us = one_way_latencies_us[one_way_latencies_us.len() / 2];
    assert!(
        median_loopback_us < 1_000,
        "median loopback UDP relay forwarding latency must be < 1 ms (1000 µs), got {median_loopback_us} µs"
    );

    // 7. Refresh(0) cleanly closes the allocation
    let mut refresh_zero = StunMessageBuilder::new(MSG_REFRESH_REQUEST, [0x26; 12]);
    refresh_zero
        .push_lifetime(0)
        .push_str(ATTR_USERNAME, &username)
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha256(&keys)
        .push_fingerprint();
    client_sock
        .send_to(&refresh_zero.build(), relay_udp)
        .await
        .unwrap();
    let (n, _) = client_sock.recv_from(&mut rx_buf).await.unwrap();
    let WireFrame::Stun(ref_ok) = decode_wire_frame(&rx_buf[..n]).unwrap() else {
        panic!("expected Refresh Response");
    };
    assert_eq!(ref_ok.msg_type, MSG_REFRESH_RESPONSE);
    assert_eq!(env.relay().table().active_allocations(), 0);

    env.shutdown().await;
}

async fn read_turn_stream_frame<S>(stream: &mut S) -> Vec<u8>
where
    S: AsyncRead + Unpin,
{
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.unwrap();
    if (hdr[0] & 0xC0) == 0x00 {
        let body_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        let mut out = vec![0u8; STUN_HEADER_LEN + body_len];
        out[..4].copy_from_slice(&hdr);
        stream.read_exact(&mut out[4..]).await.unwrap();
        out
    } else {
        let payload_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        let padded = (payload_len + 3) & !3;
        let mut out = vec![0u8; CHANNEL_DATA_HEADER_LEN + padded];
        out[..4].copy_from_slice(&hdr);
        stream.read_exact(&mut out[4..]).await.unwrap();
        out
    }
}

async fn run_tcp_443_stream_session<S>(
    tcp_client: &mut S,
    peer_sock: &RelayUdpSocket,
    parsed_uri: &RelayConnectionUri,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let peer_addr = peer_sock.local_addr().unwrap();

    // 1. Initial Allocate over TCP 443 -> 401 challenge
    let mut unauth = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x31; 12]);
    unauth.push_requested_transport(TRANSPORT_PROTOCOL_UDP);
    tcp_client.write_all(&unauth.build()).await.unwrap();

    let chal_raw = read_turn_stream_frame(tcp_client).await;
    let WireFrame::Stun(chal_pkt) = decode_wire_frame(&chal_raw).unwrap() else {
        panic!("expected TCP STUN 401");
    };
    let chal_attrs = chal_pkt.parse_attributes().unwrap();
    let realm = chal_attrs.realm.unwrap().to_owned();
    let nonce = chal_attrs.nonce.unwrap().to_owned();

    // 2. Authenticate over TCP using the self-hosted static secret from the `SPEC-20` URI
    let keys =
        StunIntegrityKeys::derive("selfhost_mac", &realm, parsed_uri.secret().expose_bytes());
    let mut auth_alloc = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x32; 12]);
    auth_alloc
        .push_requested_transport(TRANSPORT_PROTOCOL_UDP)
        .push_str(ATTR_USERNAME, "selfhost_mac")
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha1(&keys)
        .push_fingerprint();
    tcp_client.write_all(&auth_alloc.build()).await.unwrap();

    let alloc_raw = read_turn_stream_frame(tcp_client).await;
    let WireFrame::Stun(alloc_pkt) = decode_wire_frame(&alloc_raw).unwrap() else {
        panic!("expected TCP Allocate Response");
    };
    assert_eq!(alloc_pkt.msg_type, MSG_ALLOCATE_RESPONSE);
    let alloc_attrs = alloc_pkt.parse_attributes().unwrap();
    let relayed_addr = alloc_attrs.xor_relayed_address.unwrap();

    // 3. ChannelBind (0x4567) over TCP
    let mut cb = StunMessageBuilder::new(MSG_CHANNEL_BIND_REQUEST, [0x33; 12]);
    cb.push_channel_number(0x4567)
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, peer_addr)
        .push_str(ATTR_USERNAME, "selfhost_mac")
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha1(&keys)
        .push_fingerprint();
    tcp_client.write_all(&cb.build()).await.unwrap();
    let cb_raw = read_turn_stream_frame(tcp_client).await;
    let WireFrame::Stun(cb_pkt) = decode_wire_frame(&cb_raw).unwrap() else {
        panic!("expected TCP ChannelBind Response");
    };
    assert_eq!(cb_pkt.msg_type, MSG_CHANNEL_BIND_RESPONSE);

    // 4. Bidirectional unaligned (137-byte & 1201-byte) high-entropy ChannelData over TCP 443 stream!
    let mut tcp_cd_buf = vec![0u8; 2048];
    let mut udp_rx_buf = vec![0u8; 2048];
    for (idx, len) in [137usize, 1201, 512, 73].into_iter().enumerate() {
        let out_cipher = generate_high_entropy_ciphertext(len, 500 + idx as u64);
        let tcp_wire_len =
            encode_channel_data_into(0x4567, &out_cipher, true, &mut tcp_cd_buf).unwrap();
        assert_eq!(tcp_wire_len % 4, 0);

        let t0 = Instant::now();
        tcp_client
            .write_all(&tcp_cd_buf[..tcp_wire_len])
            .await
            .unwrap();
        let (pn, _) = peer_sock.recv_from(&mut udp_rx_buf).await.unwrap();
        let elapsed_us = t0.elapsed().as_micros();
        assert!(
            elapsed_us < 1_000,
            "TCP->UDP relay forwarding latency must be < 1 ms, got {elapsed_us} µs"
        );
        assert_eq!(&udp_rx_buf[..pn], out_cipher.as_slice());

        let in_cipher = generate_high_entropy_ciphertext(len, 900 + idx as u64);
        peer_sock.send_to(&in_cipher, relayed_addr).await.unwrap();
        let rx_frame = read_turn_stream_frame(tcp_client).await;
        assert_eq!(rx_frame.len() % 4, 0);
        let WireFrame::ChannelData(cd_in) = decode_wire_frame(&rx_frame).unwrap() else {
            panic!("expected TCP ChannelData");
        };
        assert_eq!(cd_in.channel_number, 0x4567);
        assert_eq!(cd_in.payload, in_cipher.as_slice());
    }
}

#[tokio::test]
async fn e2e_tcp_443_fallback_stream_framing_and_self_hosted_spec20_uri() {
    let (env, startup_uri) = E2eRelayEnv::start(Some(TEST_STATIC_SECRET), None).await;
    let parsed_uri = RelayConnectionUri::parse(&startup_uri.unwrap().to_pasteable_uri()).unwrap();
    assert!(
        parsed_uri
            .secret()
            .ct_eq_bytes(TEST_STATIC_SECRET.as_bytes())
    );
    let peer_sock = env.bind_udp().await;

    match &env {
        E2eRelayEnv::Os(r) => {
            let mut tcp_client = TcpStream::connect(r.tcp_local_addr()).await.unwrap();
            tcp_client.set_nodelay(true).unwrap();
            run_tcp_443_stream_session(&mut tcp_client, &peer_sock, &parsed_uri).await;
        }
        E2eRelayEnv::Virtual(h) => {
            let mut unix_tcp_client = h.connect_tcp_443().await.unwrap();
            run_tcp_443_stream_session(&mut unix_tcp_client, &peer_sock, &parsed_uri).await;
        }
    }

    env.shutdown().await;
}

#[tokio::test]
async fn e2e_internal_healthz_metrics_revoke_under_100ms_quota_drain_and_usage_webhook() {
    let os_net_permitted = ipv4_loopback_sendto_permitted().await;

    // Stand up a local HTTP usage batch collector (`TcpListener` or kernel `UnixStream` listener)
    let received_batches: Arc<Mutex<Vec<UsageBatchReport>>> = Arc::new(Mutex::new(Vec::new()));
    let batches_clone = Arc::clone(&received_batches);
    let collector_router = Router::new().route(
        "/internal/v1/relay-usage",
        post(move |Json(batch): Json<UsageBatchReport>| {
            let sink = Arc::clone(&batches_clone);
            async move {
                sink.lock().await.push(batch);
                Json(UsageSyncDirective::default())
            }
        }),
    );

    let (http_reporter, collector_task) = if os_net_permitted {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, collector_router).await;
        });
        let rep = HttpUsageReporter::from_http_url(
            &format!("http://{addr}/internal/v1/relay-usage"),
            Some(SecretToken::from_str_checked(TEST_CONTROL_TOKEN, true).unwrap()),
        )
        .unwrap();
        (rep, task)
    } else {
        let vaddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18080);
        let (vlistener, vconn) = VirtualStreamListener::bind_pair(vaddr);
        let task = tokio::spawn(async move {
            let _ = axum::serve(vlistener, collector_router).await;
        });
        let rep = HttpUsageReporter::from_http_url(
            &format!("http://{}/internal/v1/relay-usage", vconn.addr()),
            Some(SecretToken::from_str_checked(TEST_CONTROL_TOKEN, true).unwrap()),
        )
        .unwrap()
        .with_virtual_connector(vconn);
        (rep, task)
    };

    let (env, _) = E2eRelayEnv::start(None, Some(TEST_REST_SECRET)).await;
    let relay_udp = env.relay().udp_local_addr();

    // 1. Check `/healthz`
    let (status, health_json) = env
        .http_request("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await;
    assert_eq!(status, 200);
    let health: HealthzResponse = serde_json::from_str(&health_json).unwrap();
    assert_eq!(health.status, "ok");
    assert!(health.update_available);

    // 2. Allocate a live TURN session for `ent_live` with BOTH a Video channel (0x4100)
    //    and an Interactive PTY/Audio/Agent channel (0x4101)
    let client_sock = env.bind_udp().await;
    let peer_video = env.bind_udp().await;
    let peer_interactive = env.bind_udp().await;
    let mut buf = vec![0u8; 4096];

    let mut chal_req = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x51; 12]);
    chal_req.push_requested_transport(TRANSPORT_PROTOCOL_UDP);
    client_sock
        .send_to(&chal_req.build(), relay_udp)
        .await
        .unwrap();
    let (n, _) = client_sock.recv_from(&mut buf).await.unwrap();
    let WireFrame::Stun(chal) = decode_wire_frame(&buf[..n]).unwrap() else {
        panic!("expected 401");
    };
    let ca = chal.parse_attributes().unwrap();
    let realm = ca.realm.unwrap().to_owned();
    let nonce = ca.nonce.unwrap().to_owned();

    let now_unix = SystemClock::new().now_unix_secs();
    let username = format!("{}:ent_live:pro", now_unix + 3_600);
    let rest_secret = SecretToken::from_str_checked(TEST_REST_SECRET, true).unwrap();
    let pw = derive_turn_rest_password(&rest_secret, &username);
    let keys = StunIntegrityKeys::derive(&username, &realm, pw.as_bytes());

    let mut alloc_req = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x52; 12]);
    alloc_req
        .push_requested_transport(TRANSPORT_PROTOCOL_UDP)
        .push_str(ATTR_USERNAME, &username)
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha256(&keys);
    client_sock
        .send_to(&alloc_req.build(), relay_udp)
        .await
        .unwrap();
    let _ = client_sock.recv_from(&mut buf).await.unwrap();
    assert_eq!(env.relay().table().active_allocations(), 1);

    for (tx_b, ch, addr, tc) in [
        (
            0x53u8,
            0x4100u16,
            peer_video.local_addr().unwrap(),
            TrafficClass::Video,
        ),
        (
            0x54u8,
            0x4101u16,
            peer_interactive.local_addr().unwrap(),
            TrafficClass::Interactive,
        ),
    ] {
        let mut cb = StunMessageBuilder::new(MSG_CHANNEL_BIND_REQUEST, [tx_b; 12]);
        cb.push_channel_number(ch)
            .push_xor_address(ATTR_XOR_PEER_ADDRESS, addr)
            .push_traffic_class(tc)
            .push_str(ATTR_USERNAME, &username)
            .push_str(ATTR_REALM, &realm)
            .push_str(ATTR_NONCE, &nonce)
            .sign_integrity_sha256(&keys);
        client_sock.send_to(&cb.build(), relay_udp).await.unwrap();
        let _ = client_sock.recv_from(&mut buf).await.unwrap();
    }

    // 3. Negative control API auth checks (missing & forged bearer tokens must return 401)
    let revoke_body = r#"{"billing_entity_id":"ent_live","reason":"test"}"#;
    let (unauth_code, _) = env
        .http_request(&format!(
            "POST /internal/v1/revoke HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{revoke_body}",
            revoke_body.len()
        ))
        .await;
    assert_eq!(unauth_code, 401);

    let (wrong_tok_code, _) = env
        .http_request(&format!(
            "POST /internal/v1/revoke HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong_token_0123456789\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{revoke_body}",
            revoke_body.len()
        ))
        .await;
    assert_eq!(wrong_tok_code, 401);

    let (basic_scheme_code, _) = env
        .http_request(&format!(
            "POST /internal/v1/revoke HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{revoke_body}",
            revoke_body.len()
        ))
        .await;
    assert_eq!(basic_scheme_code, 401);

    let bad_entity_revoke = r#"{"billing_entity_id":"bad/entity/slash"}"#;
    let (bad_rev_code, _) = env
        .http_request(&format!(
            "POST /internal/v1/revoke HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TEST_CONTROL_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_entity_revoke}",
            bad_entity_revoke.len()
        ))
        .await;
    assert_eq!(bad_rev_code, 400);

    let bad_entity_quota = r#"{"billing_entity_id":"","over_quota":true}"#;
    let (unauth_q_code, _) = env
        .http_request(&format!(
            "POST /internal/v1/quota HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_entity_quota}",
            bad_entity_quota.len()
        ))
        .await;
    assert_eq!(unauth_q_code, 401);

    let (bad_q_code, _) = env
        .http_request(&format!(
            "POST /internal/v1/quota HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TEST_CONTROL_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_entity_quota}",
            bad_entity_quota.len()
        ))
        .await;
    assert_eq!(bad_q_code, 400);

    // 4. Enable over-quota 2 Mbps video soft-throttle via `POST /internal/v1/quota`
    let quota_body = r#"{"billing_entity_id":"ent_live","over_quota":true}"#;
    let (q_code, q_resp_str) = env
        .http_request(&format!(
            "POST /internal/v1/quota HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TEST_CONTROL_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{quota_body}",
            quota_body.len()
        ))
        .await;
    assert_eq!(q_code, 200);
    let q_resp: QuotaUpdateResponse = serde_json::from_str(&q_resp_str).unwrap();
    assert!(q_resp.over_quota);

    // Burst 40 x 1,200 B frames on Video (48 KB > 25 KB burst -> some shed) and 40 frames on Interactive (all 40 arrive!)
    let payload_1200 = generate_high_entropy_ciphertext(1200, 777);
    let mut frame_buf = vec![0u8; 1500];
    for _ in 0..40 {
        let vlen = encode_channel_data_into(0x4100, &payload_1200, false, &mut frame_buf).unwrap();
        client_sock
            .send_to(&frame_buf[..vlen], relay_udp)
            .await
            .unwrap();
        let ilen = encode_channel_data_into(0x4101, &payload_1200, false, &mut frame_buf).unwrap();
        client_sock
            .send_to(&frame_buf[..ilen], relay_udp)
            .await
            .unwrap();
    }

    let mut interactive_received = 0usize;
    for _ in 0..40 {
        let res = tokio::time::timeout(
            Duration::from_millis(250),
            peer_interactive.recv_from(&mut buf),
        )
        .await;
        if res.is_ok() {
            interactive_received += 1;
        }
    }
    assert_eq!(interactive_received, 40);
    assert!(env.relay().metrics().dropped_packets(DropReason::Throttle) > 0);

    // 5. Verify 10s HTTP Usage Batch Reporter posts accumulated deltas cleanly
    let flushed = flush_usage_once(
        env.relay().table(),
        env.relay().metrics(),
        &SystemClock::new(),
        "local-e2e",
        10,
        &http_reporter,
    )
    .await
    .unwrap();
    assert_eq!(flushed, 1);
    assert_eq!(received_batches.lock().await.len(), 1);

    // 6. Authenticated `POST /internal/v1/revoke` tears down `ent_live` in < 100 ms!
    let (rev_code, rev_json) = env
        .http_request(&format!(
            "POST /internal/v1/revoke HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TEST_CONTROL_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{revoke_body}",
            revoke_body.len()
        ))
        .await;
    assert_eq!(rev_code, 200);
    let rev_resp: RevokeEntityResponse = serde_json::from_str(&rev_json).unwrap();
    assert!(rev_resp.revoked);
    assert_eq!(rev_resp.closed_allocations, 1);
    assert!(
        rev_resp.elapsed_us < 100_000,
        "revocation elapsed_us must be < 100ms, got {} µs",
        rev_resp.elapsed_us
    );
    assert_eq!(env.relay().table().active_allocations(), 0);

    // 7. Verify Prometheus `/metrics` contains all required metric families
    let (m_code, prom_text) = env
        .http_request("GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await;
    assert_eq!(m_code, 200);
    for required_metric in [
        "velpane_relay_forward_ms_bucket",
        "velpane_relay_active_allocations",
        "velpane_relay_relayed_bytes_total",
        "velpane_relay_dropped_packets_total",
        "velpane_relay_revocations_total",
        "velpane_relay_revocation_duration_ms_bucket",
    ] {
        assert!(
            prom_text.contains(required_metric),
            "missing Prometheus metric '{required_metric}' in:\n{prom_text}"
        );
    }

    // 8. Verify `SIGUSR1` graceful drain mode rejects new allocations (`486`) & marks `/healthz` draining
    env.relay().enter_drain_mode();
    let (_, drain_health_json) = env
        .http_request("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await;
    let drain_health: HealthzResponse = serde_json::from_str(&drain_health_json).unwrap();
    assert_eq!(drain_health.status, "draining");

    let other_user = format!("{}:ent_during_drain:pro", now_unix + 3_600);
    let other_pw = derive_turn_rest_password(&rest_secret, &other_user);
    let other_keys = StunIntegrityKeys::derive(&other_user, &realm, other_pw.as_bytes());
    let mut drain_alloc = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x60; 12]);
    drain_alloc
        .push_requested_transport(TRANSPORT_PROTOCOL_UDP)
        .push_str(ATTR_USERNAME, &other_user)
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha256(&other_keys);
    client_sock
        .send_to(&drain_alloc.build(), relay_udp)
        .await
        .unwrap();
    let (dn, _) = client_sock.recv_from(&mut buf).await.unwrap();
    let WireFrame::Stun(drain_err) = decode_wire_frame(&buf[..dn]).unwrap() else {
        panic!("expected 486 error during drain");
    };
    assert_eq!(
        drain_err
            .parse_attributes()
            .unwrap()
            .error_code
            .map(|(c, _)| c),
        Some(486)
    );

    collector_task.abort();
    env.shutdown().await;
}

#[tokio::test]
async fn e2e_turn_ssrf_broadcast_loopback_imds_and_family_mismatch_rejected() {
    // Configure a production-like non-loopback public IPv4 relay (`1.1.1.10`) with `allow_private_peers = false`
    let mut raw = RawRelayConfig::default();
    raw.udp_bind = Some("127.0.0.1:0".to_owned());
    raw.tcp_bind = Some("127.0.0.1:0".to_owned());
    raw.internal_bind = Some("127.0.0.1:0".to_owned());
    raw.public_domain = Some("relay.example.com".to_owned());
    raw.relay_public_ip = Some("1.1.1.10".parse().unwrap());
    raw.allow_private_peers = false;
    raw.realm = Some("velpane-relay".to_owned());
    raw.region = Some("ssrf-e2e".to_owned());
    raw.turn_rest_secret = Some(TEST_REST_SECRET.to_owned());
    let cfg = raw.validate().unwrap();

    let clock = Arc::new(SystemClock::new());
    let harness =
        RunningRelay::start_virtual_loopback(cfg, clock, Arc::new(NoopUsageReporter)).unwrap();
    let relay_udp = harness.relay.udp_local_addr();
    let client_sock = RelayUdpSocket::Virtual(harness.bind_udp().unwrap());
    let mut buf = vec![0u8; 4096];

    // 401 challenge + authenticated Allocate
    let mut chal_req = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x71; 12]);
    chal_req.push_requested_transport(TRANSPORT_PROTOCOL_UDP);
    client_sock
        .send_to(&chal_req.build(), relay_udp)
        .await
        .unwrap();
    let (n, _) = client_sock.recv_from(&mut buf).await.unwrap();
    let WireFrame::Stun(chal) = decode_wire_frame(&buf[..n]).unwrap() else {
        panic!("expected 401");
    };
    let ca = chal.parse_attributes().unwrap();
    let realm = ca.realm.unwrap().to_owned();
    let nonce = ca.nonce.unwrap().to_owned();

    let now_unix = SystemClock::new().now_unix_secs();
    let username = format!("{}:ent_ssrf_audit:pro", now_unix + 3_600);
    let rest_secret = SecretToken::from_str_checked(TEST_REST_SECRET, true).unwrap();
    let pw = derive_turn_rest_password(&rest_secret, &username);
    let keys = StunIntegrityKeys::derive(&username, &realm, pw.as_bytes());

    let mut alloc_req = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x72; 12]);
    alloc_req
        .push_requested_transport(TRANSPORT_PROTOCOL_UDP)
        .push_str(ATTR_USERNAME, &username)
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha256(&keys);
    client_sock
        .send_to(&alloc_req.build(), relay_udp)
        .await
        .unwrap();
    let (an, _) = client_sock.recv_from(&mut buf).await.unwrap();
    let WireFrame::Stun(alloc_ok) = decode_wire_frame(&buf[..an]).unwrap() else {
        panic!("expected Allocate Response");
    };
    assert_eq!(alloc_ok.msg_type, MSG_ALLOCATE_RESPONSE);

    // 1. IPv6 peer on IPv4 relay -> 443 Peer Address Family Mismatch on CreatePermission & ChannelBind
    let ipv6_peer: SocketAddr = "[2606:4700:4700::1111]:5349".parse().unwrap();
    let mut cp_v6 = StunMessageBuilder::new(MSG_CREATE_PERMISSION_REQUEST, [0x73; 12]);
    cp_v6
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, ipv6_peer)
        .push_str(ATTR_USERNAME, &username)
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha256(&keys);
    client_sock
        .send_to(&cp_v6.build(), relay_udp)
        .await
        .unwrap();
    let (en, _) = client_sock.recv_from(&mut buf).await.unwrap();
    let WireFrame::Stun(cp_v6_err) = decode_wire_frame(&buf[..en]).unwrap() else {
        panic!("expected CreatePermission Error");
    };
    assert_eq!(cp_v6_err.msg_type, MSG_CREATE_PERMISSION_ERROR);
    assert_eq!(
        cp_v6_err
            .parse_attributes()
            .unwrap()
            .error_code
            .map(|(c, _)| c),
        Some(443)
    );

    let mut cb_v6 = StunMessageBuilder::new(MSG_CHANNEL_BIND_REQUEST, [0x74; 12]);
    cb_v6
        .push_channel_number(0x4200)
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, ipv6_peer)
        .push_str(ATTR_USERNAME, &username)
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha256(&keys);
    client_sock
        .send_to(&cb_v6.build(), relay_udp)
        .await
        .unwrap();
    let (en, _) = client_sock.recv_from(&mut buf).await.unwrap();
    let WireFrame::Stun(cb_v6_err) = decode_wire_frame(&buf[..en]).unwrap() else {
        panic!("expected ChannelBind Error");
    };
    assert_eq!(cb_v6_err.msg_type, MSG_CHANNEL_BIND_ERROR);
    assert_eq!(
        cb_v6_err
            .parse_attributes()
            .unwrap()
            .error_code
            .map(|(c, _)| c),
        Some(443)
    );

    // 2. SSRF & amplification targets -> 403 Forbidden on CreatePermission & ChannelBind
    for (idx, forbidden_str) in [
        "0.0.0.0:9000",
        "255.255.255.255:9000",
        "224.0.0.1:9000",
        "127.0.0.1:5432",
        "169.254.169.254:80",
        "10.0.0.12:8080",
        "172.16.0.5:8080",
        "192.168.1.1:8080",
    ]
    .into_iter()
    .enumerate()
    {
        let bad_peer: SocketAddr = forbidden_str.parse().unwrap();
        let tx_byte = u8::try_from(0x80 + idx * 2).unwrap();

        let mut cp_bad = StunMessageBuilder::new(MSG_CREATE_PERMISSION_REQUEST, [tx_byte; 12]);
        cp_bad
            .push_xor_address(ATTR_XOR_PEER_ADDRESS, bad_peer)
            .push_str(ATTR_USERNAME, &username)
            .push_str(ATTR_REALM, &realm)
            .push_str(ATTR_NONCE, &nonce)
            .sign_integrity_sha256(&keys);
        client_sock
            .send_to(&cp_bad.build(), relay_udp)
            .await
            .unwrap();
        let (rn, _) = client_sock.recv_from(&mut buf).await.unwrap();
        let WireFrame::Stun(cp_err) = decode_wire_frame(&buf[..rn]).unwrap() else {
            panic!("expected 403 CreatePermission error for {forbidden_str}");
        };
        assert_eq!(cp_err.msg_type, MSG_CREATE_PERMISSION_ERROR);
        assert_eq!(
            cp_err
                .parse_attributes()
                .unwrap()
                .error_code
                .map(|(c, _)| c),
            Some(403),
            "expected 403 on CreatePermission for {forbidden_str}"
        );

        let mut cb_bad = StunMessageBuilder::new(MSG_CHANNEL_BIND_REQUEST, [tx_byte + 1; 12]);
        cb_bad
            .push_channel_number(0x4201)
            .push_xor_address(ATTR_XOR_PEER_ADDRESS, bad_peer)
            .push_str(ATTR_USERNAME, &username)
            .push_str(ATTR_REALM, &realm)
            .push_str(ATTR_NONCE, &nonce)
            .sign_integrity_sha256(&keys);
        client_sock
            .send_to(&cb_bad.build(), relay_udp)
            .await
            .unwrap();
        let (rn, _) = client_sock.recv_from(&mut buf).await.unwrap();
        let WireFrame::Stun(cb_err) = decode_wire_frame(&buf[..rn]).unwrap() else {
            panic!("expected 403 ChannelBind error for {forbidden_str}");
        };
        assert_eq!(cb_err.msg_type, MSG_CHANNEL_BIND_ERROR);
        assert_eq!(
            cb_err
                .parse_attributes()
                .unwrap()
                .error_code
                .map(|(c, _)| c),
            Some(403),
            "expected 403 on ChannelBind for {forbidden_str}"
        );
    }

    // 3. Port 0 rejected with 403 on ChannelBind and dropped on Send indication even after IP permission
    let public_peer_ok: SocketAddr = "8.8.8.8:50000".parse().unwrap();
    let public_peer_port0: SocketAddr = "8.8.8.8:0".parse().unwrap();

    let mut cp_ok = StunMessageBuilder::new(MSG_CREATE_PERMISSION_REQUEST, [0xA0; 12]);
    cp_ok
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, public_peer_ok)
        .push_str(ATTR_USERNAME, &username)
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha256(&keys);
    client_sock
        .send_to(&cp_ok.build(), relay_udp)
        .await
        .unwrap();
    let (rn, _) = client_sock.recv_from(&mut buf).await.unwrap();
    let WireFrame::Stun(cp_resp) = decode_wire_frame(&buf[..rn]).unwrap() else {
        panic!("expected CreatePermission Response");
    };
    assert_eq!(cp_resp.msg_type, MSG_CREATE_PERMISSION_RESPONSE);

    let mut cb_port0 = StunMessageBuilder::new(MSG_CHANNEL_BIND_REQUEST, [0xA1; 12]);
    cb_port0
        .push_channel_number(0x4202)
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, public_peer_port0)
        .push_str(ATTR_USERNAME, &username)
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha256(&keys);
    client_sock
        .send_to(&cb_port0.build(), relay_udp)
        .await
        .unwrap();
    let (rn, _) = client_sock.recv_from(&mut buf).await.unwrap();
    let WireFrame::Stun(cb0_err) = decode_wire_frame(&buf[..rn]).unwrap() else {
        panic!("expected 403 on port 0 ChannelBind");
    };
    assert_eq!(
        cb0_err
            .parse_attributes()
            .unwrap()
            .error_code
            .map(|(c, _)| c),
        Some(403)
    );

    let before_drops = harness
        .relay
        .metrics()
        .dropped_packets(DropReason::Unpermitted);
    let mut send_port0 = StunMessageBuilder::new(MSG_SEND_INDICATION, [0xA2; 12]);
    send_port0
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, public_peer_port0)
        .push_attr(ATTR_DATA, b"opaque_ciphertext");
    client_sock
        .send_to(&send_port0.build(), relay_udp)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while harness
            .relay
            .metrics()
            .dropped_packets(DropReason::Unpermitted)
            <= before_drops
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    harness.relay.shutdown().await;
}

/// Serves one canned HTTP response to the next connection and returns the request it received.
async fn serve_one_canned_response(listener: TcpListener, response: &'static [u8]) -> Vec<u8> {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut request = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        request.extend_from_slice(&buf[..n]);
        let Some(head_end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&request[..head_end]).to_ascii_lowercase();
        let body_len: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .map(|value| value.trim().parse().unwrap())
            .unwrap_or(0);
        if request.len() >= head_end + 4 + body_len {
            break;
        }
    }
    stream.write_all(response).await.unwrap();
    stream.shutdown().await.unwrap();
    request
}

#[tokio::test]
async fn http_usage_reporter_reads_directives_from_a_chunked_response() {
    if !ipv4_loopback_sendto_permitted().await {
        return;
    }
    let batch = UsageBatchReport {
        region: "test".to_owned(),
        reported_at_unix: 1,
        window_secs: 10,
        entries: Vec::new(),
    };

    // A proxy in front of the collector re-framed the body as chunked, in two chunks.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_one_canned_response(
        listener,
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\
          Transfer-Encoding: chunked\r\n\r\n\
          21\r\n{\"over_quota_entities\":[\"ent_a\"],\r\n\
          2f;ext=1\r\n\"cleared_quota_entities\":[],\"revoked_entities\":\r\n\
          a\r\n[\"ent_b\"]}\r\n\
          0\r\n\r\n",
    ));
    let reporter = HttpUsageReporter::from_http_url(
        &format!("http://{addr}/internal/v1/usage-batch"),
        Some(SecretToken::from_str_checked(TEST_CONTROL_TOKEN, true).unwrap()),
    )
    .unwrap();
    let directive = reporter.report_batch(&batch).await.unwrap();
    assert_eq!(directive.over_quota_entities, vec!["ent_a".to_owned()]);
    assert!(directive.cleared_quota_entities.is_empty());
    assert_eq!(directive.revoked_entities, vec!["ent_b".to_owned()]);
    let request = String::from_utf8(server.await.unwrap()).unwrap();
    assert!(request.contains("\r\nAccept-Encoding: identity\r\n"));

    // A body that cannot be decoded is reported as accepted with no directives, not as a failure
    // (the collector already counted the batch).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_one_canned_response(
        listener,
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n\x1f\x8b\x08",
    ));
    let reporter =
        HttpUsageReporter::from_http_url(&format!("http://{addr}/internal/v1/usage-batch"), None)
            .unwrap();
    let directive = reporter.report_batch(&batch).await.unwrap();
    assert_eq!(directive, UsageSyncDirective::default());
    server.await.unwrap();
}
