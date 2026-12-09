//! Unit, negative, and property-based tests for STUN / RFC 8656 TURN wire framing
//! and `F6-12` low-overhead RTT probe / dual-peer optimal region selection.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use proptest::prelude::*;
use velpane_relay::stun::{
    ATTR_DATA, ATTR_XOR_MAPPED_ADDRESS, ATTR_XOR_PEER_ADDRESS, ATTR_XOR_RELAYED_ADDRESS,
    CHANNEL_MAX, CHANNEL_MIN, MSG_ALLOCATE_RESPONSE, MSG_BINDING_REQUEST, MSG_BINDING_RESPONSE,
    MSG_CHANNEL_BIND_REQUEST, MSG_DATA_INDICATION, MSG_SEND_INDICATION, STUN_MAGIC_COOKIE,
    StunMessageBuilder, WireFrame, decode_wire_frame, encode_binding_response_into,
    encode_channel_data_into, encode_data_indication_into,
};
use velpane_relay::{
    DualPeerRegionCandidate, FrameError, PeerAddressRejection, RttProbeReply, RttProbeRequest,
    TrafficClass, median_of_three_us, select_optimal_region, should_migrate_relay_node,
    validate_peer_address,
};

#[test]
fn stun_ipv4_and_ipv6_xor_addresses_roundtrip() {
    let tx_id = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
    ];
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), 54321);
    let v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 0x85a3, 0, 0, 0x8a2e, 0x0370, 0x7334,
        )),
        443,
    );

    let mut b = StunMessageBuilder::new(MSG_ALLOCATE_RESPONSE, tx_id);
    b.push_xor_address(ATTR_XOR_MAPPED_ADDRESS, v4)
        .push_xor_address(ATTR_XOR_RELAYED_ADDRESS, v6)
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, v4)
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, v6)
        .push_lifetime(600)
        .push_fingerprint();
    let raw = b.build();

    let WireFrame::Stun(pkt) = decode_wire_frame(&raw).unwrap() else {
        panic!("expected STUN frame");
    };
    assert_eq!(pkt.msg_type, MSG_ALLOCATE_RESPONSE);
    assert_eq!(pkt.transaction_id, tx_id);

    let attrs = pkt.parse_attributes().unwrap();
    assert_eq!(attrs.xor_mapped_address, Some(v4));
    assert_eq!(attrs.xor_relayed_address, Some(v6));
    assert_eq!(attrs.xor_peer_addresses, vec![v4, v6]);
    assert_eq!(attrs.lifetime, Some(600));
}

#[test]
fn channel_data_udp_and_tcp_padded_roundtrip_across_full_range() {
    let ciphertext = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA]; // 7 bytes (non-multiple of 4)
    let mut dst = [0u8; 64];

    for ch in [CHANNEL_MIN, 0x4567, CHANNEL_MAX] {
        // Unpadded UDP framing: 4 + 7 = 11 bytes
        let udp_len = encode_channel_data_into(ch, &ciphertext, false, &mut dst).unwrap();
        assert_eq!(udp_len, 11);
        let WireFrame::ChannelData(cd_udp) = decode_wire_frame(&dst[..udp_len]).unwrap() else {
            panic!("expected ChannelData");
        };
        assert_eq!(cd_udp.channel_number, ch);
        assert_eq!(cd_udp.payload, &ciphertext);

        // 4-byte padded TCP stream framing: 4 + 8 = 12 bytes, exact payload length preserved as 7!
        let tcp_len = encode_channel_data_into(ch, &ciphertext, true, &mut dst).unwrap();
        assert_eq!(tcp_len, 12);
        let WireFrame::ChannelData(cd_tcp) = decode_wire_frame(&dst[..tcp_len]).unwrap() else {
            panic!("expected ChannelData");
        };
        assert_eq!(cd_tcp.channel_number, ch);
        assert_eq!(cd_tcp.payload, &ciphertext);
    }
}

#[test]
fn send_and_data_indications_preserve_opaque_ciphertext() {
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 49155);
    let payload = [0x9A, 0xBC, 0xDF, 0x01, 0x23];
    let tx_id = [0x42; 12];

    let mut dst = [0u8; 128];
    let n = encode_data_indication_into(&tx_id, peer, &payload, &mut dst).unwrap();

    let WireFrame::Stun(pkt) = decode_wire_frame(&dst[..n]).unwrap() else {
        panic!("expected STUN Data indication");
    };
    assert_eq!(pkt.msg_type, MSG_DATA_INDICATION);
    let attrs = pkt.parse_attributes().unwrap();
    assert_eq!(attrs.xor_peer_addresses, vec![peer]);
    assert_eq!(attrs.data, Some(payload.as_slice()));

    let mut send_b = StunMessageBuilder::new(MSG_SEND_INDICATION, tx_id);
    send_b
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, peer)
        .push_attr(ATTR_DATA, &payload);
    let raw_send = send_b.build();
    let WireFrame::Stun(send_pkt) = decode_wire_frame(&raw_send).unwrap() else {
        panic!("expected STUN Send indication");
    };
    let send_attrs = send_pkt.parse_attributes().unwrap();
    assert_eq!(send_attrs.data, Some(payload.as_slice()));
}

#[test]
fn channel_bind_traffic_class_attribute_roundtrip() {
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000);
    let mut b = StunMessageBuilder::new(MSG_CHANNEL_BIND_REQUEST, [5u8; 12]);
    b.push_channel_number(0x4100)
        .push_xor_address(ATTR_XOR_PEER_ADDRESS, peer)
        .push_traffic_class(TrafficClass::Interactive);
    let raw = b.build();

    let WireFrame::Stun(pkt) = decode_wire_frame(&raw).unwrap() else {
        panic!("expected STUN");
    };
    let attrs = pkt.parse_attributes().unwrap();
    assert_eq!(attrs.channel_number, Some(0x4100));
    assert_eq!(attrs.traffic_class, Some(TrafficClass::Interactive));
}

#[test]
fn rtt_probe_binding_response_and_dual_peer_region_selection() {
    let tx_id = [0xAA; 12];
    let req = RttProbeRequest {
        client_send_ts_us: 10_000,
        sequence: 2,
    };
    let mut req_builder = StunMessageBuilder::new(MSG_BINDING_REQUEST, tx_id);
    req_builder.push_rtt_probe_request(&req).push_fingerprint();
    let req_bytes = req_builder.build();

    let WireFrame::Stun(req_pkt) = decode_wire_frame(&req_bytes).unwrap() else {
        panic!("expected STUN Binding Request");
    };
    let req_attrs = req_pkt.parse_attributes().unwrap();
    assert_eq!(req_attrs.rtt_probe_request, Some(req));

    let reply = RttProbeReply {
        client_send_ts_us: req.client_send_ts_us,
        server_recv_ts_us: 18_500,
        server_send_ts_us: 18_520, // 20 µs internal relay turnaround
        sequence: req.sequence,
        load_permille: 240,
        draining: false,
        region_tag: RttProbeReply::pack_region_tag("eu-central"),
    };
    let mapped = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 61234);
    let mut resp_buf = [0u8; 128];
    let resp_len = encode_binding_response_into(&tx_id, mapped, Some(&reply), &mut resp_buf);

    let WireFrame::Stun(resp_pkt) = decode_wire_frame(&resp_buf[..resp_len]).unwrap() else {
        panic!("expected STUN Binding Response");
    };
    assert_eq!(resp_pkt.msg_type, MSG_BINDING_RESPONSE);
    let resp_attrs = resp_pkt.parse_attributes().unwrap();
    assert_eq!(resp_attrs.xor_mapped_address, Some(mapped));
    let decoded_reply = resp_attrs.rtt_probe_reply.unwrap();
    assert_eq!(decoded_reply.region_str(), "eu-central");
    assert_eq!(decoded_reply.measured_rtt_us(27_020), 17_000); // (27020 - 10000) - 20 = 17000 µs

    assert_eq!(median_of_three_us([24_000, 17_000, 19_000]), 19_000);

    let candidates = vec![
        DualPeerRegionCandidate {
            region: "region-a-draining".to_owned(),
            host_rtt_us: 5_000,
            client_rtt_us: 5_000,
            load_permille: 100,
            draining: true, // must be skipped!
        },
        DualPeerRegionCandidate {
            region: "region-b".to_owned(),
            host_rtt_us: 12_000,
            client_rtt_us: 28_000, // sum = 40 ms
            load_permille: 200,
            draining: false,
        },
        DualPeerRegionCandidate {
            region: "region-c-optimal".to_owned(),
            host_rtt_us: 18_000,
            client_rtt_us: 17_000, // sum = 35 ms
            load_permille: 310,
            draining: false,
        },
    ];
    let picked = select_optimal_region(&candidates).unwrap();
    assert_eq!(picked.region, "region-c-optimal");

    // Hysteresis check: 15 ms improvement for >= 10 s triggers live session migration
    assert!(!should_migrate_relay_node(50_000, 38_000, 12_000)); // only 12 ms better
    assert!(!should_migrate_relay_node(55_000, 35_000, 9_500)); // only 9.5 s sustained
    assert!(should_migrate_relay_node(55_000, 35_000, 10_000)); // 20 ms better for 10 s
}

// --- Negative Wire Framing Tests ---

#[test]
fn framing_negative_rejects_truncated_and_invalid_mux_headers() {
    assert!(matches!(
        decode_wire_frame(&[0x00, 0x01, 0x00]),
        Err(FrameError::Truncated { .. })
    ));
    assert!(matches!(
        decode_wire_frame(&[0x80, 0x00, 0x00, 0x00]),
        Err(FrameError::InvalidMuxBits { first_byte: 0x80 })
    ));
    assert!(matches!(
        decode_wire_frame(&[0xC0, 0x00, 0x00, 0x00]),
        Err(FrameError::InvalidMuxBits { first_byte: 0xC0 })
    ));
    assert!(matches!(
        decode_wire_frame(&[0x00, 0x01, 0x00, 0x00, 0x21, 0x12]),
        Err(FrameError::Truncated { needed: 20, .. })
    ));
}

#[test]
fn framing_negative_rejects_unaligned_length_bad_cookie_and_truncated_body() {
    let mut bad_align = [0u8; 24];
    bad_align[0..2].copy_from_slice(&MSG_BINDING_REQUEST.to_be_bytes());
    bad_align[2..4].copy_from_slice(&3u16.to_be_bytes());
    bad_align[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    assert_eq!(
        decode_wire_frame(&bad_align),
        Err(FrameError::UnalignedStunLength { length: 3 })
    );

    let mut bad_cookie = [0u8; 20];
    bad_cookie[0..2].copy_from_slice(&MSG_BINDING_REQUEST.to_be_bytes());
    bad_cookie[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    assert_eq!(
        decode_wire_frame(&bad_cookie),
        Err(FrameError::InvalidMagicCookie)
    );

    let mut truncated_body = [0u8; 20];
    truncated_body[0..2].copy_from_slice(&MSG_BINDING_REQUEST.to_be_bytes());
    truncated_body[2..4].copy_from_slice(&8u16.to_be_bytes());
    truncated_body[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    assert!(matches!(
        decode_wire_frame(&truncated_body),
        Err(FrameError::Truncated {
            needed: 28,
            actual: 20
        })
    ));
}

#[test]
fn framing_negative_rejects_corrupted_fingerprint_and_overflowing_attributes() {
    let mut b = StunMessageBuilder::new(MSG_BINDING_REQUEST, [1u8; 12]);
    b.push_fingerprint();
    let mut raw = b.build();
    let last = raw.len() - 1;
    raw[last] ^= 0xFF;

    let WireFrame::Stun(pkt) = decode_wire_frame(&raw).unwrap() else {
        panic!("expected STUN header");
    };
    assert_eq!(pkt.parse_attributes(), Err(FrameError::InvalidFingerprint));

    // Craft attribute declaring length 40 inside a 8-byte body
    let mut overflow_pkt = Vec::from([0u8; 28]);
    overflow_pkt[0..2].copy_from_slice(&MSG_BINDING_REQUEST.to_be_bytes());
    overflow_pkt[2..4].copy_from_slice(&8u16.to_be_bytes());
    overflow_pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    overflow_pkt[20..22].copy_from_slice(&ATTR_DATA.to_be_bytes());
    overflow_pkt[22..24].copy_from_slice(&40u16.to_be_bytes());

    let WireFrame::Stun(ov_view) = decode_wire_frame(&overflow_pkt).unwrap() else {
        panic!("expected STUN");
    };
    assert_eq!(
        ov_view.parse_attributes(),
        Err(FrameError::MalformedAttribute)
    );
}

#[test]
fn framing_negative_rejects_invalid_channel_numbers_and_small_buffers() {
    let mut small = [0u8; 6];
    assert_eq!(
        encode_channel_data_into(0x3FFF, &[1, 2], false, &mut small),
        Err(FrameError::InvalidChannelNumber { channel: 0x3FFF })
    );
    assert_eq!(
        encode_channel_data_into(0x8000, &[1, 2], false, &mut small),
        Err(FrameError::InvalidChannelNumber { channel: 0x8000 })
    );
    assert_eq!(
        encode_channel_data_into(0x4000, &[1, 2, 3, 4], false, &mut small),
        Err(FrameError::BufferTooSmall)
    );
    // Truncated ChannelData packet declaring 10 bytes with only 2 payload bytes present
    assert_eq!(
        decode_wire_frame(&[0x40, 0x01, 0x00, 0x0A, 0xAA, 0xBB]),
        Err(FrameError::Truncated {
            needed: 14,
            actual: 6
        })
    );
}

#[test]
fn framing_negative_attribute_boundaries_and_large_integrity_frame() {
    use velpane_relay::StunIntegrityKeys;
    use velpane_relay::stun::{
        ATTR_CHANNEL_NUMBER, ATTR_ERROR_CODE, ATTR_FINGERPRINT, ATTR_LIFETIME,
        ATTR_MESSAGE_INTEGRITY, ATTR_MESSAGE_INTEGRITY_SHA256, ATTR_REQUESTED_TRANSPORT,
        MAX_CHANNEL_DATA_PAYLOAD_LEN, MAX_STUN_BODY_LEN,
    };

    // Oversized ChannelData header (> 65_531) and oversized STUN header (> 65_512)
    assert!(matches!(
        decode_wire_frame(&[0x40, 0x01, 0xFF, 0xFF]),
        Err(FrameError::Oversized { .. })
    ));
    let mut over_stun = [0u8; 20];
    over_stun[0..2].copy_from_slice(&MSG_BINDING_REQUEST.to_be_bytes());
    over_stun[2..4].copy_from_slice(&65_516u16.to_be_bytes());
    over_stun[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    assert!(matches!(
        decode_wire_frame(&over_stun),
        Err(FrameError::Oversized { .. })
    ));

    // Oversized payload encoding checks
    let huge = vec![0u8; MAX_CHANNEL_DATA_PAYLOAD_LEN + 1];
    let mut dst = vec![0u8; 32];
    assert!(matches!(
        encode_channel_data_into(0x4000, &huge, false, &mut dst),
        Err(FrameError::Oversized { .. })
    ));
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9000);
    assert!(matches!(
        encode_data_indication_into(&[0; 12], peer, &vec![0u8; MAX_STUN_BODY_LEN], &mut dst),
        Err(FrameError::Oversized { .. })
    ));
    assert_eq!(
        encode_data_indication_into(&[0; 12], peer, &[1, 2, 3], &mut dst[..10]),
        Err(FrameError::BufferTooSmall)
    );

    // Helper to build a single-attribute STUN packet and assert parse_attributes error
    let check_bad_attr = |attr_type: u16, val: &[u8]| -> FrameError {
        let mut b = StunMessageBuilder::new(MSG_BINDING_REQUEST, [2u8; 12]);
        b.push_attr(attr_type, val);
        let raw = b.build();
        let WireFrame::Stun(v) = decode_wire_frame(&raw).unwrap() else {
            panic!("stun");
        };
        v.parse_attributes().unwrap_err()
    };

    assert_eq!(
        check_bad_attr(ATTR_LIFETIME, &[1, 2]),
        FrameError::MalformedAttribute
    );
    assert_eq!(
        check_bad_attr(ATTR_CHANNEL_NUMBER, &[1, 2]),
        FrameError::MalformedAttribute
    );
    assert_eq!(
        check_bad_attr(ATTR_CHANNEL_NUMBER, &[0x3F, 0xFF, 0, 0]),
        FrameError::InvalidChannelNumber { channel: 0x3FFF }
    );
    assert_eq!(
        check_bad_attr(ATTR_REQUESTED_TRANSPORT, &[17, 0]),
        FrameError::MalformedAttribute
    );
    assert_eq!(
        check_bad_attr(ATTR_ERROR_CODE, &[0, 0]),
        FrameError::MalformedAttribute
    );
    assert_eq!(
        check_bad_attr(ATTR_ERROR_CODE, &[0, 0, 4, 120]),
        FrameError::MalformedAttribute
    );
    assert_eq!(
        check_bad_attr(ATTR_MESSAGE_INTEGRITY, &[0u8; 8]),
        FrameError::MalformedAttribute
    );
    assert_eq!(
        check_bad_attr(ATTR_MESSAGE_INTEGRITY_SHA256, &[0u8; 8]),
        FrameError::MalformedAttribute
    );
    assert_eq!(
        check_bad_attr(ATTR_FINGERPRINT, &[0, 1]),
        FrameError::InvalidFingerprint
    );
    assert_eq!(
        check_bad_attr(ATTR_XOR_MAPPED_ADDRESS, &[0, 1, 0, 0]),
        FrameError::MalformedAttribute
    );
    assert_eq!(
        check_bad_attr(
            ATTR_XOR_MAPPED_ADDRESS,
            &[0, 1, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]
        ),
        FrameError::MalformedAttribute
    );
    assert_eq!(
        check_bad_attr(ATTR_XOR_MAPPED_ADDRESS, &[0, 2, 0, 0, 1, 2, 3, 4]),
        FrameError::MalformedAttribute
    );
    assert_eq!(
        check_bad_attr(ATTR_XOR_MAPPED_ADDRESS, &[0, 0x03, 0, 0, 1, 2, 3, 4]),
        FrameError::UnsupportedAddressFamily { family: 0x03 }
    );

    // Unknown comprehension-optional attribute (0x8099) ignored + >1024B integrity verification + missing integrity false
    let keys = StunIntegrityKeys::derive("u", "r", b"0123456789abcdef");
    let mut unsigned_b = StunMessageBuilder::new(MSG_BINDING_REQUEST, [3u8; 12]);
    unsigned_b.push_attr(0x8099, &[1, 2, 3, 4]);
    let unsigned_raw = unsigned_b.build();
    let WireFrame::Stun(uv) = decode_wire_frame(&unsigned_raw).unwrap() else {
        panic!("stun");
    };
    let ua = uv.parse_attributes().unwrap();
    assert!(!uv.verify_integrity(&ua, &keys));

    let mut large_b = StunMessageBuilder::new(MSG_BINDING_REQUEST, [4u8; 12]);
    large_b
        .push_attr(ATTR_DATA, &[0x55u8; 1200])
        .sign_integrity_sha256(&keys)
        .push_fingerprint();
    let large_raw = large_b.build();
    let WireFrame::Stun(lv) = decode_wire_frame(&large_raw).unwrap() else {
        panic!("stun");
    };
    let la = lv.parse_attributes().unwrap();
    assert!(lv.verify_integrity(&la, &keys));
}

#[test]
fn peer_address_validation_blocks_ssrf_broadcast_multicast_port0_and_family_mismatch() {
    let public_v4: IpAddr = "1.1.1.1".parse().unwrap();
    let loopback_v4: IpAddr = "127.0.0.1".parse().unwrap();
    let public_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();

    // Valid public IPv4 & IPv6 peers pass
    assert_eq!(
        validate_peer_address("8.8.8.8:5349".parse().unwrap(), public_v4, false, true),
        Ok(())
    );
    assert_eq!(
        validate_peer_address(
            "[2620:fe::fe]:5349".parse().unwrap(),
            public_v6,
            false,
            true
        ),
        Ok(())
    );

    // 443 Peer Address Family Mismatch (IPv6 on IPv4 relay and IPv4 on IPv6 relay)
    assert_eq!(
        validate_peer_address(
            "[2620:fe::fe]:5349".parse().unwrap(),
            public_v4,
            false,
            true
        ),
        Err(PeerAddressRejection::AddressFamilyMismatch)
    );
    assert_eq!(
        validate_peer_address("8.8.8.8:5349".parse().unwrap(), public_v6, false, true),
        Err(PeerAddressRejection::AddressFamilyMismatch)
    );

    // Port 0 rejected for ChannelBind/Send (require_nonzero_port=true), ignored for CreatePermission
    assert_eq!(
        validate_peer_address("8.8.8.8:0".parse().unwrap(), public_v4, false, true),
        Err(PeerAddressRejection::Forbidden)
    );
    assert_eq!(
        validate_peer_address("8.8.8.8:0".parse().unwrap(), public_v4, false, false),
        Ok(())
    );

    // Unconditionally forbidden IPv4 targets (even on loopback dev relay & even with allow_private_peers=true!)
    for always_bad_v4 in [
        "0.0.0.0:9000",
        "0.1.2.3:9000",
        "224.0.0.1:9000",
        "239.255.255.250:1900",
        "240.0.0.1:9000",
        "255.255.255.255:9000",
    ] {
        let addr: SocketAddr = always_bad_v4.parse().unwrap();
        assert_eq!(
            validate_peer_address(addr, loopback_v4, true, false),
            Err(PeerAddressRejection::Forbidden),
            "expected 403 Forbidden for {always_bad_v4} on loopback relay"
        );
        assert_eq!(
            validate_peer_address(addr, public_v4, true, false),
            Err(PeerAddressRejection::Forbidden),
            "expected 403 Forbidden for {always_bad_v4} on public relay"
        );
    }

    // Loopback & Cloud IMDS / link-local blocked on non-loopback relay even with allow_private_peers=true!
    for imds_or_loopback in [
        "127.0.0.1:8080",
        "127.0.1.1:6379",
        "169.254.169.254:80",
        "169.254.0.1:80",
    ] {
        let addr: SocketAddr = imds_or_loopback.parse().unwrap();
        assert_eq!(
            validate_peer_address(addr, public_v4, true, false),
            Err(PeerAddressRejection::Forbidden),
            "expected 403 Forbidden for {imds_or_loopback}"
        );
    }

    // Private RFC1918 / CGNAT / Documentation / Benchmarking blocked by default, permitted when allow_private_peers=true
    for private_v4 in [
        "10.0.0.5:5000",
        "172.16.10.2:5000",
        "192.168.1.20:5000",
        "100.64.0.10:5000",
        "192.0.0.1:5000",
        "192.0.2.1:5000",
        "198.18.0.1:5000",
        "198.51.100.1:5000",
        "203.0.113.1:5000",
    ] {
        let addr: SocketAddr = private_v4.parse().unwrap();
        assert_eq!(
            validate_peer_address(addr, public_v4, false, true),
            Err(PeerAddressRejection::Forbidden),
            "expected default 403 Forbidden for {private_v4}"
        );
        assert_eq!(
            validate_peer_address(addr, public_v4, true, true),
            Ok(()),
            "expected enterprise LAN allow_private_peers=true to accept {private_v4}"
        );
    }

    // IPv6 SSRF, unspecified, multicast, IPv4-mapped, NAT64, link-local, loopback, ULA, and doc ranges
    for always_bad_v6 in [
        "[::]:9000",
        "[ff02::1]:9000",
        "[::ffff:127.0.0.1]:8080",
        "[::ffff:169.254.169.254]:80",
        "[64:ff9b::a9fe:a9fe]:80",
        "[::1]:8080",
        "[fe80::1]:8080",
    ] {
        let addr: SocketAddr = always_bad_v6.parse().unwrap();
        assert_eq!(
            validate_peer_address(addr, public_v6, true, false),
            Err(PeerAddressRejection::Forbidden),
            "expected 403 Forbidden for IPv6 {always_bad_v6}"
        );
    }
    for private_v6 in [
        "[fc00::42]:9000",
        "[fd12:3456::1]:9000",
        "[2001:db8::1]:9000",
    ] {
        let addr: SocketAddr = private_v6.parse().unwrap();
        assert_eq!(
            validate_peer_address(addr, public_v6, false, true),
            Err(PeerAddressRejection::Forbidden)
        );
        assert_eq!(validate_peer_address(addr, public_v6, true, true), Ok(()));
    }
}

proptest! {
    #[test]
    fn proptest_wire_decoder_never_panics_on_arbitrary_bytes(
        bytes in proptest::collection::vec(any::<u8>(), 0..512)
    ) {
        if let Ok(WireFrame::Stun(pkt)) = decode_wire_frame(&bytes) {
            let _ = pkt.parse_attributes();
        }
    }
}
