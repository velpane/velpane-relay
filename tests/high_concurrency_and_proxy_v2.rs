//! Integration, security, property-based fuzzing, and 256-allocation stress tests for:
//! 1. HAProxy PROXY Protocol v2 (`TCP4`, `TCP6`, `LOCAL`, TLVs) real client IP extraction into
//!    STUN `XOR-MAPPED-ADDRESS`, untrusted upstream spoofing rejection, and malformed/truncated framing.
//! 2. Startup TLS X.509 PEM chain & `0600` private key validation + live raw TLS `ClientHello`
//!    (`0x16 0x03 ...`) detection on plain TCP surfaced in `/metrics` and `/healthz`.
//! 3. Per-source-IP token-bucket TURN `Allocate` flood protection isolating active `ChannelData` media.
//! 4. High-concurrency stress test driving 256 concurrent TURN allocations and 4,096 `ChannelData`
//!    (`0x4000`) media packets through `VirtualRelayHarness` with zero `sleep()` calls.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// The socket-level tests below drive the in-memory virtual listener harness, which only exists on
// Unix. On other platforms the parser, PEM-validation and property tests in this file still run,
// and the helpers shared with the gated tests are simply unused.
#![cfg_attr(not(unix), allow(unused_imports, dead_code))]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use proptest::prelude::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use velpane_relay::control::HealthzResponse;
use velpane_relay::stun::{
    ATTR_NONCE, ATTR_REALM, ATTR_USERNAME, ATTR_XOR_PEER_ADDRESS, CHANNEL_DATA_HEADER_LEN,
    MSG_ALLOCATE_ERROR, MSG_ALLOCATE_REQUEST, MSG_ALLOCATE_RESPONSE, MSG_BINDING_REQUEST,
    MSG_BINDING_RESPONSE, MSG_CHANNEL_BIND_REQUEST, MSG_CHANNEL_BIND_RESPONSE, STUN_HEADER_LEN,
    StunMessageBuilder, TRANSPORT_PROTOCOL_UDP, WireFrame, decode_wire_frame,
    encode_channel_data_into,
};
use velpane_relay::{
    Clock, ConfigError, DropReason, MAX_PROXY_V2_PAYLOAD_LEN, NoopUsageReporter,
    PROXY_V2_SIGNATURE, ProxyV2Error, ProxyV2Header, RawRelayConfig, RunningRelay, SecretToken,
    StunIntegrityKeys, SystemClock, TestClock, TrafficClass, build_proxy_v2_local_header,
    build_proxy_v2_tcp_header, derive_turn_rest_password, parse_proxy_v2_header,
};

const TEST_REST_SECRET: &str = "turn_rest_hmac_secret_0123456789abcdef";
const TEST_STATIC_SECRET: &str = "static_selfhost_secret_9876543210k9Qz";

fn generate_ciphertext(len: usize, seed: u64) -> Vec<u8> {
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

async fn read_turn_tcp_frame<S>(stream: &mut S) -> Vec<u8>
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

async fn raw_http_get<S>(stream: &mut S, path: &str) -> (u16, String)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (code, body.to_owned())
}

/// Builds a synthetic ASN.1 DER SEQUENCE (`0x30 <len> ...`) encoded inside PEM markers.
fn make_asn1_pem_block(label: &str, payload_seed: u8) -> String {
    let mut der = vec![0x30, 0x20];
    for i in 0..32u8 {
        der.push(payload_seed.wrapping_add(i));
    }
    let b64 = BASE64_STANDARD.encode(&der);
    format!("-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n")
}

// ============================================================================
// 1. Startup TLS PEM & Unix 0600 Private Key Permission Validation
// ============================================================================

#[test]
fn startup_tls_pem_validation_enforces_valid_blocks_and_unix_0600_key_permissions() {
    let temp_dir = std::env::temp_dir().join(format!(
        "vp_tls_cfg_test_{}_{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    fs::create_dir_all(&temp_dir).unwrap();

    let cert_path: PathBuf = temp_dir.join("fullchain.pem");
    let key_path: PathBuf = temp_dir.join("privkey.pem");

    let valid_chain = format!(
        "{}{}",
        make_asn1_pem_block("CERTIFICATE", 0x11),
        make_asn1_pem_block("CERTIFICATE", 0x22)
    );
    let valid_key = make_asn1_pem_block("PRIVATE KEY", 0x55);

    fs::write(&cert_path, &valid_chain).unwrap();
    fs::write(&key_path, &valid_key).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    let base_raw = || {
        let mut r = RawRelayConfig::default();
        r.relay_secret = Some(TEST_STATIC_SECRET.to_owned());
        r
    };

    // 1. Positive: valid 2-cert chain + 0600 PKCS#8 private key succeeds
    let mut ok_cfg = base_raw();
    ok_cfg.tls_cert_pem = Some(cert_path.clone());
    ok_cfg.tls_key_pem = Some(key_path.clone());
    let validated = ok_cfg.validate().unwrap();
    let tls_meta = validated.tls_config.unwrap();
    assert_eq!(tls_meta.certificate_count, 2);
    assert_eq!(tls_meta.cert_pem_path, cert_path);
    assert_eq!(tls_meta.key_pem_path, key_path);

    // 2. Negative: providing only cert or only key fails
    let mut only_cert = base_raw();
    only_cert.tls_cert_pem = Some(cert_path.clone());
    assert!(matches!(
        only_cert.validate(),
        Err(ConfigError::InvalidTlsConfig { .. })
    ));

    let mut only_key = base_raw();
    only_key.tls_key_pem = Some(key_path.clone());
    assert!(matches!(
        only_key.validate(),
        Err(ConfigError::InvalidTlsConfig { .. })
    ));

    // 3. Negative (Unix): 0644, 0640, 0666, and 0700 private key permissions are rejected
    #[cfg(unix)]
    {
        for insecure_mode in [0o644u32, 0o640, 0o666, 0o700] {
            fs::set_permissions(&key_path, fs::Permissions::from_mode(insecure_mode)).unwrap();
            let mut bad_perm = base_raw();
            bad_perm.tls_cert_pem = Some(cert_path.clone());
            bad_perm.tls_key_pem = Some(key_path.clone());
            assert!(
                matches!(
                    bad_perm.validate(),
                    Err(ConfigError::InvalidTlsConfig { .. })
                ),
                "must reject TLS private key mode 0{insecure_mode:o}"
            );
        }
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        // Symlink private key must be rejected
        let symlink_key = temp_dir.join("symlink_privkey.pem");
        std::os::unix::fs::symlink(&key_path, &symlink_key).unwrap();
        let mut sym_cfg = base_raw();
        sym_cfg.tls_cert_pem = Some(cert_path.clone());
        sym_cfg.tls_key_pem = Some(symlink_key);
        assert!(matches!(
            sym_cfg.validate(),
            Err(ConfigError::InvalidTlsConfig { .. })
        ));
    }

    // 4. Negative: encrypted key, corrupted base64, and non-ASN.1 PEM payloads are rejected
    let bad_key_path = temp_dir.join("bad_key.pem");
    let pk_begin = format!("-----BEGIN {}-----", "PRIVATE KEY");
    let pk_end = format!("-----END {}-----", "PRIVATE KEY");
    let enc_begin = format!("-----BEGIN ENCRYPTED {}-----", "PRIVATE KEY");
    let enc_end = format!("-----END ENCRYPTED {}-----", "PRIVATE KEY");
    for invalid_key_content in [
        format!("{enc_begin}\nYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=\n{enc_end}\n"),
        format!("{pk_begin}\n***NOT_BASE64***\n{pk_end}\n"),
        format!("{pk_begin}\nYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=\n{pk_end}\n"),
        format!("{pk_begin}\nunclosed\n"),
    ] {
        fs::write(&bad_key_path, &invalid_key_content).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&bad_key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut bad_cfg = base_raw();
        bad_cfg.tls_cert_pem = Some(cert_path.clone());
        bad_cfg.tls_key_pem = Some(bad_key_path.clone());
        assert!(matches!(
            bad_cfg.validate(),
            Err(ConfigError::InvalidTlsConfig { .. })
        ));
    }

    let _ = fs::remove_dir_all(&temp_dir);
}

// ============================================================================
// 2. PROXY Protocol v2 TCP4/TCP6 Extraction, Spoofing Rejection & TLS Detection
// ============================================================================

#[cfg(unix)]
/// Asserts that the relay closed the connection without answering.
///
/// When the relay drops a socket that still has unread bytes queued, the kernel reports the close
/// to the peer either as a clean EOF or as a connection reset, depending on timing. Both mean
/// "closed without a reply", which is what these negative tests are about.
async fn assert_peer_closed<S: AsyncReadExt + Unpin>(stream: &mut S, what: &str) {
    let mut probe = [0u8; 32];
    match stream.read(&mut probe).await {
        Ok(n) => assert_eq!(n, 0, "{what}: expected close, got {n} reply bytes"),
        Err(err) => assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ),
            "{what}: unexpected error instead of close: {err}"
        ),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn proxy_v2_tcp4_tcp6_real_ip_extraction_spoofing_rejection_and_tls_client_hello_detection() {
    let trusted_public_lb = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

    let mut raw = RawRelayConfig::default();
    raw.relay_secret = Some(TEST_STATIC_SECRET.to_owned());
    raw.turn_rest_secret = Some(TEST_REST_SECRET.to_owned());
    raw.relay_public_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    raw.region = Some("eu-central".to_owned());
    raw.accept_proxy_protocol_v2 = true;
    raw.trusted_proxy_ips = vec![trusted_public_lb];
    let cfg = raw.validate().unwrap();

    let clock = Arc::new(SystemClock::new());
    let harness =
        RunningRelay::start_virtual_loopback(cfg, clock, Arc::new(NoopUsageReporter)).unwrap();

    // 1. PROXY v2 `LOCAL` health-check connection from loopback LB closes cleanly without error
    {
        let mut lb_health_conn = harness.connect_tcp_443().await.unwrap();
        lb_health_conn
            .write_all(&build_proxy_v2_local_header())
            .await
            .unwrap();
        lb_health_conn.shutdown().await.unwrap();
        let mut eof_buf = [0u8; 8];
        let n = lb_health_conn.read(&mut eof_buf).await.unwrap();
        assert_eq!(n, 0);
        assert_eq!(
            harness
                .relay
                .metrics()
                .dropped_packets(DropReason::ProxyProtocolRejected),
            0
        );
    }

    // 2. PROXY v2 `TCP4` (+ ALPN TLV) from allowlisted L4 terminator `198.51.100.10:44000`
    //    carrying real client `203.0.113.77:54321` -> reflected in STUN & TURN XOR-MAPPED-ADDRESS!
    let real_v4_client: SocketAddr = "203.0.113.77:54321".parse().unwrap();
    let lb_v4_dest: SocketAddr = "198.51.100.10:443".parse().unwrap();
    {
        let mut stream = harness
            .connect_tcp_443_from(SocketAddr::new(trusted_public_lb, 44_000))
            .await
            .unwrap();
        let proxy_hdr =
            build_proxy_v2_tcp_header(real_v4_client, lb_v4_dest, &[(0x01, b"stun.turn")]).unwrap();
        stream.write_all(&proxy_hdr).await.unwrap();

        // STUN Binding over proxied TCP4
        let mut bind_req = StunMessageBuilder::new(MSG_BINDING_REQUEST, [0x41; 12]);
        bind_req.push_fingerprint();
        stream.write_all(&bind_req.build()).await.unwrap();

        let bind_raw = read_turn_tcp_frame(&mut stream).await;
        let WireFrame::Stun(bind_pkt) = decode_wire_frame(&bind_raw).unwrap() else {
            panic!("expected STUN Binding Response");
        };
        assert_eq!(bind_pkt.msg_type, MSG_BINDING_RESPONSE);
        let bind_attrs = bind_pkt.parse_attributes().unwrap();
        assert_eq!(bind_attrs.xor_mapped_address, Some(real_v4_client));

        // Authenticated TURN Allocate over proxied TCP4 also stamps real_v4_client
        let mut chal_req = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x42; 12]);
        chal_req.push_requested_transport(TRANSPORT_PROTOCOL_UDP);
        stream.write_all(&chal_req.build()).await.unwrap();
        let chal_raw = read_turn_tcp_frame(&mut stream).await;
        let WireFrame::Stun(chal_pkt) = decode_wire_frame(&chal_raw).unwrap() else {
            panic!("expected 401 challenge");
        };
        let chal_attrs = chal_pkt.parse_attributes().unwrap();
        let realm = chal_attrs.realm.unwrap().to_owned();
        let nonce = chal_attrs.nonce.unwrap().to_owned();

        let keys =
            StunIntegrityKeys::derive("proxy_v4_user", &realm, TEST_STATIC_SECRET.as_bytes());
        let mut alloc_req = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x43; 12]);
        alloc_req
            .push_requested_transport(TRANSPORT_PROTOCOL_UDP)
            .push_str(ATTR_USERNAME, "proxy_v4_user")
            .push_str(ATTR_REALM, &realm)
            .push_str(ATTR_NONCE, &nonce)
            .sign_integrity_sha1(&keys)
            .push_fingerprint();
        stream.write_all(&alloc_req.build()).await.unwrap();

        let alloc_raw = read_turn_tcp_frame(&mut stream).await;
        let WireFrame::Stun(alloc_pkt) = decode_wire_frame(&alloc_raw).unwrap() else {
            panic!("expected Allocate Response");
        };
        assert_eq!(alloc_pkt.msg_type, MSG_ALLOCATE_RESPONSE);
        let alloc_attrs = alloc_pkt.parse_attributes().unwrap();
        assert_eq!(alloc_attrs.xor_mapped_address, Some(real_v4_client));
    }

    // 3. PROXY v2 `TCP6` from private VPC terminator `10.24.0.8:52000` carrying real IPv6 client
    //    `[2001:db8:85a3::7334]:61234` -> reflected accurately in STUN XOR-MAPPED-ADDRESS!
    let real_v6_client = SocketAddr::new(
        IpAddr::V6("2001:db8:85a3::7334".parse::<Ipv6Addr>().unwrap()),
        61_234,
    );
    let lb_v6_dest = SocketAddr::new(
        IpAddr::V6("2001:db8:85a3::1".parse::<Ipv6Addr>().unwrap()),
        443,
    );
    {
        let mut stream = harness
            .connect_tcp_443_from("10.24.0.8:52000".parse().unwrap())
            .await
            .unwrap();
        let proxy_hdr =
            build_proxy_v2_tcp_header(real_v6_client, lb_v6_dest, &[(0x20, &[0x01, 0, 0, 0, 0])])
                .unwrap();
        stream.write_all(&proxy_hdr).await.unwrap();

        let mut bind_req = StunMessageBuilder::new(MSG_BINDING_REQUEST, [0x61; 12]);
        bind_req.push_fingerprint();
        stream.write_all(&bind_req.build()).await.unwrap();

        let bind_raw = read_turn_tcp_frame(&mut stream).await;
        let WireFrame::Stun(bind_pkt) = decode_wire_frame(&bind_raw).unwrap() else {
            panic!("expected IPv6 STUN Binding Response");
        };
        let bind_attrs = bind_pkt.parse_attributes().unwrap();
        assert_eq!(bind_attrs.xor_mapped_address, Some(real_v6_client));
    }

    // 4. Untrusted non-private, non-allowlisted public IP attempting to forge PROXY v2 header is REJECTED!
    {
        let attacker_peer: SocketAddr = "203.0.113.250:55555".parse().unwrap();
        let mut stream = harness.connect_tcp_443_from(attacker_peer).await.unwrap();
        let forged_hdr =
            build_proxy_v2_tcp_header("198.51.100.99:12345".parse().unwrap(), lb_v4_dest, &[])
                .unwrap();
        let _ = stream.write_all(&forged_hdr).await;
        let mut bind_req = StunMessageBuilder::new(MSG_BINDING_REQUEST, [0x62; 12]);
        bind_req.push_fingerprint();
        let _ = stream.write_all(&bind_req.build()).await;

        assert_peer_closed(&mut stream, "untrusted PROXY v2 connection").await;
    }

    // 5. Truncated & malformed PROXY v2 headers from trusted proxy are rejected cleanly
    for bad_payload in [
        PROXY_V2_SIGNATURE[..7].to_vec(),
        // Valid signature, version 1 instead of 2
        {
            let mut v = PROXY_V2_SIGNATURE.to_vec();
            v.extend_from_slice(&[0x11, 0x11, 0x00, 0x0C]);
            v
        },
        // Truncated TCP4 payload (declares 12 bytes, sends 6)
        {
            let mut v = PROXY_V2_SIGNATURE.to_vec();
            v.extend_from_slice(&[0x21, 0x11, 0x00, 0x0C, 203, 0, 113, 5, 198, 51]);
            v
        },
        // Oversized length (> MAX_PROXY_V2_PAYLOAD_LEN)
        {
            let mut v = PROXY_V2_SIGNATURE.to_vec();
            let over = u16::try_from(MAX_PROXY_V2_PAYLOAD_LEN + 64).unwrap();
            v.push(0x21);
            v.push(0x11);
            v.extend_from_slice(&over.to_be_bytes());
            v
        },
        // Malformed TLV trailing valid 12-byte TCP4 address block (declares 14 bytes -> only 2 bytes left for TLV)
        {
            let mut v = PROXY_V2_SIGNATURE.to_vec();
            v.extend_from_slice(&[
                0x21, 0x11, 0x00, 0x0E, 203, 0, 113, 9, 198, 51, 100, 10, 0x30, 0x39, 0x01, 0xBB,
                0x01, 0x05,
            ]);
            v
        },
    ] {
        let mut s = harness.connect_tcp_443().await.unwrap();
        let _ = s.write_all(&bad_payload).await;
        let _ = s.shutdown().await;
        assert_peer_closed(&mut s, "malformed PROXY v2 preamble").await;
    }

    assert!(
        harness
            .relay
            .metrics()
            .dropped_packets(DropReason::ProxyProtocolRejected)
            >= 6
    );

    // 6. Raw TLS 1.3 ClientHello arriving on plain TCP (both directly AND after PROXY v2 header)
    //    is caught and surfaced in `/metrics` and `/healthz`!
    let tls_client_hello = [
        0x16u8, 0x03, 0x01, 0x00, 0x20, // TLS record header: Handshake, legacy 3.1, length 32
        0x01, 0x00, 0x00, 0x1C, 0x03, 0x03, // ClientHello v1.2/1.3
        0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xAA,
        0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    ];

    // Case 6a: Direct TLS ClientHello sent where PROXY v2 was expected
    {
        let mut s = harness.connect_tcp_443().await.unwrap();
        s.write_all(&tls_client_hello).await.unwrap();
        assert_peer_closed(&mut s, "TLS record on a plain TCP listener").await;
    }

    // Case 6b: Valid PROXY v2 header followed by passthrough TLS ClientHello (LB forgot TLS termination!)
    {
        let mut s = harness.connect_tcp_443().await.unwrap();
        let hdr = build_proxy_v2_tcp_header(real_v4_client, lb_v4_dest, &[]).unwrap();
        s.write_all(&hdr).await.unwrap();
        s.write_all(&tls_client_hello).await.unwrap();
        assert_peer_closed(&mut s, "TLS record on a plain TCP listener").await;
    }

    assert_eq!(
        harness
            .relay
            .metrics()
            .dropped_packets(DropReason::UnexpectedTlsRecordOnPlainTcp),
        2
    );

    // Verify both `/healthz` and `/metrics` report `unexpected_tls_on_plain_tcp = 2`
    let mut http_s1 = harness.connect_internal_http().await.unwrap();
    let (h_code, h_body) = raw_http_get(&mut http_s1, "/healthz").await;
    assert_eq!(h_code, 200);
    let health: HealthzResponse = serde_json::from_str(&h_body).unwrap();
    assert_eq!(health.unexpected_tls_on_plain_tcp, 2);

    let mut http_s2 = harness.connect_internal_http().await.unwrap();
    let (m_code, m_body) = raw_http_get(&mut http_s2, "/metrics").await;
    assert_eq!(m_code, 200);
    assert!(m_body.contains(
        "velpane_relay_dropped_packets_total{region=\"eu-central\",reason=\"unexpected_tls_on_plain_tcp\"} 2"
    ));

    harness.relay.shutdown().await;

    // Case 6c: Plain TCP listener (`accept_proxy_protocol_v2 = false`) also detects raw TLS ClientHello
    let mut plain_raw = RawRelayConfig::default();
    plain_raw.relay_secret = Some(TEST_STATIC_SECRET.to_owned());
    let plain_harness = RunningRelay::start_virtual_loopback(
        plain_raw.validate().unwrap(),
        Arc::new(SystemClock::new()),
        Arc::new(NoopUsageReporter),
    )
    .unwrap();
    {
        let mut s = plain_harness.connect_tcp_443().await.unwrap();
        s.write_all(&tls_client_hello).await.unwrap();
        assert_peer_closed(&mut s, "TLS record on a plain TCP listener").await;
    }
    assert_eq!(
        plain_harness
            .relay
            .metrics()
            .dropped_packets(DropReason::UnexpectedTlsRecordOnPlainTcp),
        1
    );
    plain_harness.relay.shutdown().await;
}

// ============================================================================
// 3. Property-Based Fuzzing of PROXY Protocol v2 Binary Parser
// ============================================================================

proptest! {
    #[test]
    fn fuzz_proxy_v2_parser_never_panics_on_arbitrary_bytes(raw in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = parse_proxy_v2_header(&raw);
    }

    #[test]
    fn prop_proxy_v2_tcp4_and_tcp6_roundtrip(
        a in 1u8..223u8,
        b in any::<u8>(),
        c in any::<u8>(),
        d in 1u8..254u8,
        src_port in 1u16..65535u16,
        dst_port in 1u16..65535u16,
        v6_seg in 1u16..0xff00u16,
    ) {
        let src_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), src_port);
        let dst_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), dst_port);
        let wire_v4 = build_proxy_v2_tcp_header(src_v4, dst_v4, &[(0x02, b"velpane.app")]).unwrap();
        let (parsed_v4, len_v4) = parse_proxy_v2_header(&wire_v4).unwrap();
        prop_assert_eq!(len_v4, wire_v4.len());
        prop_assert_eq!(
            parsed_v4,
            ProxyV2Header::Proxy {
                client_addr: src_v4,
                destination_addr: dst_v4,
            }
        );

        let src_v6 = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, v6_seg, 1, 0, 0, 0, 42)),
            src_port,
        );
        let dst_v6 = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            dst_port,
        );
        let wire_v6 = build_proxy_v2_tcp_header(src_v6, dst_v6, &[]).unwrap();
        let (parsed_v6, len_v6) = parse_proxy_v2_header(&wire_v6).unwrap();
        prop_assert_eq!(len_v6, wire_v6.len());
        prop_assert_eq!(
            parsed_v6,
            ProxyV2Header::Proxy {
                client_addr: src_v6,
                destination_addr: dst_v6,
            }
        );
    }
}

#[test]
fn proxy_v2_rejects_unspecified_multicast_broadcast_and_zero_port_addresses() {
    let valid_dst: SocketAddr = "198.51.100.1:443".parse().unwrap();
    for bad_src in [
        "0.0.0.0:12345",
        "0.1.2.3:12345",
        "224.0.0.1:12345",
        "255.255.255.255:12345",
        "203.0.113.10:0",
    ] {
        let addr: SocketAddr = bad_src.parse().unwrap();
        assert_eq!(
            build_proxy_v2_tcp_header(addr, valid_dst, &[]),
            Err(ProxyV2Error::InvalidClientAddress)
        );
    }
}

// ============================================================================
// 4. Per-IP Token-Bucket Allocate Flood Protection (Zero Impact on ChannelData)
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn per_ip_allocate_flood_limiter_blocks_burst_floods_without_affecting_active_channel_data() {
    let clock = Arc::new(TestClock::at_unix_secs(1_850_000_000));

    let mut raw = RawRelayConfig::default();
    raw.relay_secret = Some(TEST_STATIC_SECRET.to_owned());
    raw.relay_public_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    raw.accept_proxy_protocol_v2 = true;
    raw.allocate_rate_per_ip = Some(4);
    raw.allocate_burst_per_ip = Some(6);
    let cfg = raw.validate().unwrap();

    let harness = RunningRelay::start_virtual_loopback(
        cfg,
        Arc::clone(&clock) as Arc<dyn velpane_relay::Clock>,
        Arc::new(NoopUsageReporter),
    )
    .unwrap();

    let peer_sock = harness.bind_udp().unwrap();
    let peer_addr = peer_sock.local_addr();
    let lb_dst: SocketAddr = "10.0.0.10:443".parse().unwrap();
    let flooded_client_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));

    // Step 1: Establish an active TURN allocation + ChannelBind (0x4000) from `203.0.113.55:40001`.
    //         Consumes 2 of the 6 burst tokens (1 unauthenticated 401 + 1 authenticated Allocate).
    let mut active_stream = harness.connect_tcp_443().await.unwrap();
    let hdr_active =
        build_proxy_v2_tcp_header(SocketAddr::new(flooded_client_ip, 40_001), lb_dst, &[]).unwrap();
    active_stream.write_all(&hdr_active).await.unwrap();

    let mut unauth = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x71; 12]);
    unauth.push_requested_transport(TRANSPORT_PROTOCOL_UDP);
    active_stream.write_all(&unauth.build()).await.unwrap();
    let chal_raw = read_turn_tcp_frame(&mut active_stream).await;
    let WireFrame::Stun(chal_pkt) = decode_wire_frame(&chal_raw).unwrap() else {
        panic!("expected 401");
    };
    let ca = chal_pkt.parse_attributes().unwrap();
    let realm = ca.realm.unwrap().to_owned();
    let nonce = ca.nonce.unwrap().to_owned();
    let keys = StunIntegrityKeys::derive("active_user", &realm, TEST_STATIC_SECRET.as_bytes());

    let mut auth_alloc = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x72; 12]);
    auth_alloc
        .push_requested_transport(TRANSPORT_PROTOCOL_UDP)
        .push_str(ATTR_USERNAME, "active_user")
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha1(&keys)
        .push_fingerprint();
    active_stream.write_all(&auth_alloc.build()).await.unwrap();
    let alloc_raw = read_turn_tcp_frame(&mut active_stream).await;
    let WireFrame::Stun(alloc_ok) = decode_wire_frame(&alloc_raw).unwrap() else {
        panic!("expected Allocate Response");
    };
    assert_eq!(alloc_ok.msg_type, MSG_ALLOCATE_RESPONSE);

    let mut cb = StunMessageBuilder::new(MSG_CHANNEL_BIND_REQUEST, [0x73; 12]);
    cb.push_channel_number(0x4000)
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, peer_addr)
        .push_str(ATTR_USERNAME, "active_user")
        .push_str(ATTR_REALM, &realm)
        .push_str(ATTR_NONCE, &nonce)
        .sign_integrity_sha1(&keys)
        .push_fingerprint();
    active_stream.write_all(&cb.build()).await.unwrap();
    let cb_raw = read_turn_tcp_frame(&mut active_stream).await;
    let WireFrame::Stun(cb_ok) = decode_wire_frame(&cb_raw).unwrap() else {
        panic!("expected ChannelBind Response");
    };
    assert_eq!(cb_ok.msg_type, MSG_CHANNEL_BIND_RESPONSE);

    // Step 2: Launch a 40-packet Allocate flood (20 unauthenticated + 20 authenticated) from the
    //         same IP `203.0.113.55:49999`. Only 4 tokens remain in the burst bucket -> 36 shed!
    let mut flood_stream = harness.connect_tcp_443().await.unwrap();
    let hdr_flood =
        build_proxy_v2_tcp_header(SocketAddr::new(flooded_client_ip, 49_999), lb_dst, &[]).unwrap();
    flood_stream.write_all(&hdr_flood).await.unwrap();

    for idx in 0..40u8 {
        let tx_id = [0x80u8.wrapping_add(idx); 12];
        if idx % 2 == 0 {
            let mut req = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, tx_id);
            req.push_requested_transport(TRANSPORT_PROTOCOL_UDP);
            flood_stream.write_all(&req.build()).await.unwrap();
        } else {
            let mut req = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, tx_id);
            req.push_requested_transport(TRANSPORT_PROTOCOL_UDP)
                .push_str(ATTR_USERNAME, "active_user")
                .push_str(ATTR_REALM, &realm)
                .push_str(ATTR_NONCE, &nonce)
                .sign_integrity_sha1(&keys)
                .push_fingerprint();
            flood_stream.write_all(&req.build()).await.unwrap();
        }
    }
    // Send a STUN Binding Request barrier at the end of `flood_stream` so we know deterministically
    // (with zero sleep!) when all 40 preceding Allocate packets have been processed.
    let mut barrier = StunMessageBuilder::new(MSG_BINDING_REQUEST, [0xEE; 12]);
    barrier.push_fingerprint();
    flood_stream.write_all(&barrier.build()).await.unwrap();

    let mut flood_replies = 0usize;
    loop {
        let frame = read_turn_tcp_frame(&mut flood_stream).await;
        let WireFrame::Stun(pkt) = decode_wire_frame(&frame).unwrap() else {
            panic!("expected STUN frame");
        };
        if pkt.msg_type == MSG_BINDING_RESPONSE {
            break;
        }
        flood_replies += 1;
    }
    assert_eq!(
        flood_replies, 4,
        "only remaining 4 burst tokens may produce Allocate responses"
    );
    assert_eq!(
        harness
            .relay
            .metrics()
            .dropped_packets(DropReason::AllocateRateLimited),
        36
    );

    // Step 3: Active `ChannelData` (`0x4000`) media on `active_stream` from `203.0.113.55` is 100% unaffected!
    let mut cd_wire = vec![0u8; 1600];
    let mut rx_buf = vec![0u8; 1600];
    for seq in 0..64u64 {
        let payload = generate_ciphertext(512, 9_000 + seq);
        let n = encode_channel_data_into(0x4000, &payload, true, &mut cd_wire).unwrap();
        active_stream.write_all(&cd_wire[..n]).await.unwrap();
        let (pn, _) = peer_sock.recv_from(&mut rx_buf).await.unwrap();
        assert_eq!(&rx_buf[..pn], payload.as_slice());
    }

    // Step 4: An innocent client on a different IP `203.0.113.200:41111` allocates immediately!
    let mut other_stream = harness.connect_tcp_443().await.unwrap();
    let hdr_other =
        build_proxy_v2_tcp_header("203.0.113.200:41111".parse().unwrap(), lb_dst, &[]).unwrap();
    other_stream.write_all(&hdr_other).await.unwrap();
    let mut other_unauth = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x91; 12]);
    other_unauth.push_requested_transport(TRANSPORT_PROTOCOL_UDP);
    other_stream.write_all(&other_unauth.build()).await.unwrap();
    let other_resp = read_turn_tcp_frame(&mut other_stream).await;
    let WireFrame::Stun(other_pkt) = decode_wire_frame(&other_resp).unwrap() else {
        panic!("expected 401 challenge for isolated IP");
    };
    assert_eq!(other_pkt.msg_type, MSG_ALLOCATE_ERROR);

    // Step 5: Advancing deterministic `TestClock` by 1 second refills 4 Allocate tokens for `203.0.113.55`!
    clock.advance_secs(1);
    let mut refilled_req = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0x92; 12]);
    refilled_req.push_requested_transport(TRANSPORT_PROTOCOL_UDP);
    flood_stream.write_all(&refilled_req.build()).await.unwrap();
    let refilled_raw = read_turn_tcp_frame(&mut flood_stream).await;
    let WireFrame::Stun(refilled_pkt) = decode_wire_frame(&refilled_raw).unwrap() else {
        panic!("expected Allocate 401 challenge after token refill");
    };
    assert_eq!(refilled_pkt.msg_type, MSG_ALLOCATE_ERROR);

    harness.relay.shutdown().await;
}

// ============================================================================
// 5. High-Concurrency Stress Test: 256 Concurrent Allocations & 4,096 ChannelData Packets
// ============================================================================

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stress_256_concurrent_turn_allocations_and_4096_zero_alloc_channel_data_packets() {
    let mut raw = RawRelayConfig::default();
    raw.turn_rest_secret = Some(TEST_REST_SECRET.to_owned());
    raw.relay_public_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    raw.region = Some("us-west-stress".to_owned());
    raw.max_allocations = Some(512);
    raw.accept_proxy_protocol_v2 = true;
    raw.allocate_rate_per_ip = Some(2_048);
    raw.allocate_burst_per_ip = Some(2_048);
    let cfg = raw.validate().unwrap();

    let clock = Arc::new(SystemClock::new());
    let now_unix = clock.now_unix_secs();
    let harness = Arc::new(
        RunningRelay::start_virtual_loopback(cfg, clock, Arc::new(NoopUsageReporter)).unwrap(),
    );
    let rest_secret = Arc::new(SecretToken::from_str_checked(TEST_REST_SECRET, true).unwrap());

    // Phase 1: Establish 256 concurrent allocations (128 UDP + 128 PROXY-v2 TCP 443) and bind `0x4000`
    let (ready_tx, mut ready_rx) = tokio::sync::mpsc::channel::<()>(256);
    let (phase_tx, phase_rx_root) = tokio::sync::watch::channel::<u8>(0);

    let mut worker_handles = Vec::with_capacity(256);
    for session_id in 0..256usize {
        let h = Arc::clone(&harness);
        let secret = Arc::clone(&rest_secret);
        let r_tx = ready_tx.clone();
        let mut phase_rx = phase_rx_root.clone();

        worker_handles.push(tokio::spawn(async move {
            let peer_sock = h.bind_udp().unwrap();
            let peer_addr = peer_sock.local_addr();
            let username = format!("{}:ent_stress_{:03}:pro", now_unix + 3_600, session_id % 64);
            let pw = derive_turn_rest_password(&secret, &username);

            if session_id < 128 {
                // UDP TURN allocation + 8 bidirectional `0x4000` ChannelData frames (16 packets)
                let client_sock = h.bind_udp().unwrap();
                let relay_udp = h.relay.udp_local_addr();
                let mut buf = vec![0u8; 2048];

                let mut unauth = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0xA1; 12]);
                unauth.push_requested_transport(TRANSPORT_PROTOCOL_UDP);
                client_sock.send_to(&unauth.build(), relay_udp).unwrap();
                let (n, _) = client_sock.recv_from(&mut buf).await.unwrap();
                let WireFrame::Stun(chal) = decode_wire_frame(&buf[..n]).unwrap() else {
                    panic!("expected UDP 401");
                };
                let ca = chal.parse_attributes().unwrap();
                let realm = ca.realm.unwrap().to_owned();
                let nonce = ca.nonce.unwrap().to_owned();
                let keys = StunIntegrityKeys::derive(&username, &realm, pw.as_bytes());

                let mut alloc_req = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0xA2; 12]);
                alloc_req
                    .push_requested_transport(TRANSPORT_PROTOCOL_UDP)
                    .push_str(ATTR_USERNAME, &username)
                    .push_str(ATTR_REALM, &realm)
                    .push_str(ATTR_NONCE, &nonce)
                    .sign_integrity_sha256(&keys);
                client_sock.send_to(&alloc_req.build(), relay_udp).unwrap();
                let (n, _) = client_sock.recv_from(&mut buf).await.unwrap();
                let WireFrame::Stun(alloc_ok) = decode_wire_frame(&buf[..n]).unwrap() else {
                    panic!("expected UDP Allocate Response");
                };
                assert_eq!(alloc_ok.msg_type, MSG_ALLOCATE_RESPONSE);
                let relayed_addr = alloc_ok
                    .parse_attributes()
                    .unwrap()
                    .xor_relayed_address
                    .unwrap();

                let mut cb = StunMessageBuilder::new(MSG_CHANNEL_BIND_REQUEST, [0xA3; 12]);
                cb.push_channel_number(0x4000)
                    .push_xor_address(ATTR_XOR_PEER_ADDRESS, peer_addr)
                    .push_traffic_class(TrafficClass::Interactive)
                    .push_str(ATTR_USERNAME, &username)
                    .push_str(ATTR_REALM, &realm)
                    .push_str(ATTR_NONCE, &nonce)
                    .sign_integrity_sha256(&keys);
                client_sock.send_to(&cb.build(), relay_udp).unwrap();
                let (n, _) = client_sock.recv_from(&mut buf).await.unwrap();
                let WireFrame::Stun(cb_ok) = decode_wire_frame(&buf[..n]).unwrap() else {
                    panic!("expected UDP ChannelBind Response");
                };
                assert_eq!(cb_ok.msg_type, MSG_CHANNEL_BIND_RESPONSE);

                // Signal allocation ready and wait for all 256 concurrent allocations to be live
                r_tx.send(()).await.unwrap();
                drop(r_tx);
                while *phase_rx.borrow_and_update() < 1 {
                    phase_rx.changed().await.unwrap();
                }

                let mut tx_cd = vec![0u8; 1024];
                let mut peer_rx = vec![0u8; 1024];
                for pkt_idx in 0..8u64 {
                    let seed = (session_id as u64) * 1_000 + pkt_idx;
                    let out_payload = generate_ciphertext(256, seed);
                    let cd_len =
                        encode_channel_data_into(0x4000, &out_payload, false, &mut tx_cd).unwrap();
                    client_sock.send_to(&tx_cd[..cd_len], relay_udp).unwrap();
                    let (pn, _) = peer_sock.recv_from(&mut peer_rx).await.unwrap();
                    assert_eq!(&peer_rx[..pn], out_payload.as_slice());

                    let back_payload = generate_ciphertext(243, seed ^ 0x55AA);
                    peer_sock.send_to(&back_payload, relayed_addr).unwrap();
                    let (cn, _) = client_sock.recv_from(&mut buf).await.unwrap();
                    let WireFrame::ChannelData(cd_in) = decode_wire_frame(&buf[..cn]).unwrap()
                    else {
                        panic!("expected UDP ChannelData");
                    };
                    assert_eq!(cd_in.channel_number, 0x4000);
                    assert_eq!(cd_in.payload, back_payload.as_slice());
                }

                // Wait for main assertion before dropping socket
                while *phase_rx.borrow_and_update() < 2 {
                    phase_rx.changed().await.unwrap();
                }
            } else {
                // PROXY-v2 TCP 443 TURN allocation + 8 bidirectional `0x4000` ChannelData frames (16 packets)
                let mut tcp_stream = h.connect_tcp_443().await.unwrap();
                let oct3 = u8::try_from((session_id >> 8) & 0xFF).unwrap_or(1);
                let oct4 = u8::try_from((session_id & 0xFE) | 1).unwrap_or(1);
                let client_v4 = SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(198, 18, oct3, oct4)),
                    30_000 + u16::try_from(session_id).unwrap(),
                );
                let proxy_hdr =
                    build_proxy_v2_tcp_header(client_v4, "10.0.0.1:443".parse().unwrap(), &[])
                        .unwrap();
                tcp_stream.write_all(&proxy_hdr).await.unwrap();

                let mut unauth = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0xB1; 12]);
                unauth.push_requested_transport(TRANSPORT_PROTOCOL_UDP);
                tcp_stream.write_all(&unauth.build()).await.unwrap();
                let chal_raw = read_turn_tcp_frame(&mut tcp_stream).await;
                let WireFrame::Stun(chal) = decode_wire_frame(&chal_raw).unwrap() else {
                    panic!("expected TCP 401");
                };
                let ca = chal.parse_attributes().unwrap();
                let realm = ca.realm.unwrap().to_owned();
                let nonce = ca.nonce.unwrap().to_owned();
                let keys = StunIntegrityKeys::derive(&username, &realm, pw.as_bytes());

                let mut alloc_req = StunMessageBuilder::new(MSG_ALLOCATE_REQUEST, [0xB2; 12]);
                alloc_req
                    .push_requested_transport(TRANSPORT_PROTOCOL_UDP)
                    .push_str(ATTR_USERNAME, &username)
                    .push_str(ATTR_REALM, &realm)
                    .push_str(ATTR_NONCE, &nonce)
                    .sign_integrity_sha256(&keys);
                tcp_stream.write_all(&alloc_req.build()).await.unwrap();
                let alloc_raw = read_turn_tcp_frame(&mut tcp_stream).await;
                let WireFrame::Stun(alloc_ok) = decode_wire_frame(&alloc_raw).unwrap() else {
                    panic!("expected TCP Allocate Response");
                };
                assert_eq!(alloc_ok.msg_type, MSG_ALLOCATE_RESPONSE);
                let alloc_attrs = alloc_ok.parse_attributes().unwrap();
                assert_eq!(alloc_attrs.xor_mapped_address, Some(client_v4));
                let relayed_addr = alloc_attrs.xor_relayed_address.unwrap();

                let mut cb = StunMessageBuilder::new(MSG_CHANNEL_BIND_REQUEST, [0xB3; 12]);
                cb.push_channel_number(0x4000)
                    .push_xor_address(ATTR_XOR_PEER_ADDRESS, peer_addr)
                    .push_traffic_class(TrafficClass::Interactive)
                    .push_str(ATTR_USERNAME, &username)
                    .push_str(ATTR_REALM, &realm)
                    .push_str(ATTR_NONCE, &nonce)
                    .sign_integrity_sha256(&keys);
                tcp_stream.write_all(&cb.build()).await.unwrap();
                let cb_raw = read_turn_tcp_frame(&mut tcp_stream).await;
                let WireFrame::Stun(cb_ok) = decode_wire_frame(&cb_raw).unwrap() else {
                    panic!("expected TCP ChannelBind Response");
                };
                assert_eq!(cb_ok.msg_type, MSG_CHANNEL_BIND_RESPONSE);

                r_tx.send(()).await.unwrap();
                drop(r_tx);
                while *phase_rx.borrow_and_update() < 1 {
                    phase_rx.changed().await.unwrap();
                }

                let mut tx_cd = vec![0u8; 1024];
                let mut peer_rx = vec![0u8; 1024];
                for pkt_idx in 0..8u64 {
                    let seed = (session_id as u64) * 1_000 + pkt_idx;
                    let out_payload = generate_ciphertext(257, seed);
                    let cd_len =
                        encode_channel_data_into(0x4000, &out_payload, true, &mut tx_cd).unwrap();
                    tcp_stream.write_all(&tx_cd[..cd_len]).await.unwrap();
                    let (pn, _) = peer_sock.recv_from(&mut peer_rx).await.unwrap();
                    assert_eq!(&peer_rx[..pn], out_payload.as_slice());

                    let back_payload = generate_ciphertext(241, seed ^ 0xAA55);
                    peer_sock.send_to(&back_payload, relayed_addr).unwrap();
                    let rx_frame = read_turn_tcp_frame(&mut tcp_stream).await;
                    let WireFrame::ChannelData(cd_in) = decode_wire_frame(&rx_frame).unwrap()
                    else {
                        panic!("expected TCP ChannelData");
                    };
                    assert_eq!(cd_in.channel_number, 0x4000);
                    assert_eq!(cd_in.payload, back_payload.as_slice());
                }

                while *phase_rx.borrow_and_update() < 2 {
                    phase_rx.changed().await.unwrap();
                }
            }
        }));
    }
    drop(ready_tx);

    // Wait until all 256 concurrent TURN allocations are established simultaneously
    let mut ready_count = 0usize;
    while ready_rx.recv().await.is_some() {
        ready_count += 1;
    }
    assert_eq!(ready_count, 256);
    assert_eq!(harness.relay.table().active_allocations(), 256);
    assert_eq!(harness.relay.metrics().active_allocations(), 256);

    // Unleash all 256 sessions to exchange 16 ChannelData packets each = 4,096 packets!
    phase_tx.send(1).unwrap();

    // Wait deterministically until all 4,096 packets are recorded by lock-free metrics
    while harness.relay.metrics().relayed_packets() < 4_096 {
        tokio::task::yield_now().await;
    }
    phase_tx.send(2).unwrap();

    for handle in worker_handles {
        handle.await.unwrap();
    }

    assert_eq!(harness.relay.metrics().relayed_packets(), 4_096);
    assert_eq!(
        harness
            .relay
            .metrics()
            .dropped_packets(DropReason::Malformed),
        0
    );
    assert_eq!(
        harness
            .relay
            .metrics()
            .dropped_packets(DropReason::Unpermitted),
        0
    );

    if let Ok(owned) = Arc::try_unwrap(harness) {
        owned.relay.shutdown().await;
    }
}
