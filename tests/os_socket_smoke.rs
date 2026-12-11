//! Cross-platform smoke test of the real OS listeners (UDP and TCP), including Windows.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//!
//! Starts a relay on loopback with ephemeral ports and checks that a STUN Binding request is
//! answered with the client's own address over both transports. Environments that forbid
//! loopback datagrams (some sandboxes) skip the body after reporting why.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use velpane_relay::stun::{
    MSG_BINDING_REQUEST, MSG_BINDING_RESPONSE, STUN_HEADER_LEN, StunMessageBuilder, WireFrame,
    decode_wire_frame,
};
use velpane_relay::{RawRelayConfig, RunningRelay};

const TEST_STATIC_SECRET: &str = "static_selfhost_secret_9876543210k9Qz";
const IO_TIMEOUT: Duration = Duration::from_secs(5);

async fn loopback_datagrams_permitted() -> bool {
    let Ok(a) = UdpSocket::bind("127.0.0.1:0").await else {
        return false;
    };
    let Ok(b) = UdpSocket::bind("127.0.0.1:0").await else {
        return false;
    };
    let Ok(b_addr) = b.local_addr() else {
        return false;
    };
    a.send_to(b"probe", b_addr).await.is_ok()
}

fn binding_request(txn: [u8; 12]) -> Vec<u8> {
    let mut req = StunMessageBuilder::new(MSG_BINDING_REQUEST, txn);
    req.push_fingerprint();
    req.build()
}

fn mapped_address(raw: &[u8], txn: [u8; 12]) -> SocketAddr {
    let WireFrame::Stun(pkt) = decode_wire_frame(raw).unwrap() else {
        panic!("expected a STUN Binding response");
    };
    assert_eq!(pkt.msg_type, MSG_BINDING_RESPONSE);
    assert_eq!(pkt.transaction_id, txn);
    pkt.parse_attributes()
        .unwrap()
        .xor_mapped_address
        .expect("Binding response carries XOR-MAPPED-ADDRESS")
}

#[tokio::test]
async fn real_udp_and_tcp_listeners_answer_stun_binding() {
    if !loopback_datagrams_permitted().await {
        eprintln!("skipping: this environment does not permit loopback datagrams");
        return;
    }

    let mut raw = RawRelayConfig::default();
    raw.udp_bind = Some("127.0.0.1:0".to_owned());
    raw.tcp_bind = Some("127.0.0.1:0".to_owned());
    raw.internal_bind = Some("127.0.0.1:0".to_owned());
    raw.public_domain = Some("127.0.0.1".to_owned());
    raw.relay_public_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    raw.relay_secret = Some(TEST_STATIC_SECRET.to_owned());
    let relay = RunningRelay::start(raw.validate().unwrap()).await.unwrap();

    // UDP
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_local = udp.local_addr().unwrap();
    udp.send_to(&binding_request([0x11; 12]), relay.udp_local_addr())
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let (n, from) = tokio::time::timeout(IO_TIMEOUT, udp.recv_from(&mut buf))
        .await
        .expect("UDP Binding response in time")
        .unwrap();
    assert_eq!(from, relay.udp_local_addr());
    assert_eq!(mapped_address(&buf[..n], [0x11; 12]), udp_local);

    // TCP (stream-framed)
    let mut tcp = TcpStream::connect(relay.tcp_local_addr()).await.unwrap();
    let tcp_local = tcp.local_addr().unwrap();
    tcp.write_all(&binding_request([0x22; 12])).await.unwrap();
    let mut hdr = [0u8; STUN_HEADER_LEN];
    tokio::time::timeout(IO_TIMEOUT, tcp.read_exact(&mut hdr))
        .await
        .expect("TCP Binding response in time")
        .unwrap();
    let body_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    let mut frame = hdr.to_vec();
    frame.resize(STUN_HEADER_LEN + body_len, 0);
    tcp.read_exact(&mut frame[STUN_HEADER_LEN..]).await.unwrap();
    assert_eq!(mapped_address(&frame, [0x22; 12]), tcp_local);

    relay.shutdown().await;
}
