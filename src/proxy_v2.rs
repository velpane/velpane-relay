//! Strict, fuzz-hardened HAProxy PROXY Protocol v2 binary header parser, builder,
//! upstream trust validator, and raw TLS `ClientHello` detector for TCP 443 listeners.
//!
//! When an external L4 TLS 1.3 terminator (HAProxy, Envoy, Cloudflare Spectrum, AWS NLB TLS)
//! terminates `turns:443` and forwards TCP frames to `velpane-relay`, PROXY protocol v2 conveys
//! the real client `SocketAddr` so STUN `XOR-MAPPED-ADDRESS` and per-IP rate limiters see the
//! true client endpoint rather than the load balancer's internal IP.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::ProxyV2Error;

/// Canonical 12-byte HAProxy PROXY Protocol v2 binary signature (`\r\n\r\n\0\r\nQUIT\n`).
pub const PROXY_V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Fixed 16-byte binary header length preceding variable address and TLV payload bytes.
pub const PROXY_V2_FIXED_HEADER_LEN: usize = 16;

/// Fuzz-hardened upper bound on the address + TLV payload length (`536` bytes -> `552` bytes total)
/// preventing slowloris or memory-amplification attacks on newly accepted TCP streams.
pub const MAX_PROXY_V2_PAYLOAD_LEN: usize = 536;

/// Version + command byte for `LOCAL` health-check connections (`version 2`, `command 0`).
pub const PROXY_V2_VER_CMD_LOCAL: u8 = 0x20;

/// Version + command byte for `PROXY` relayed connections (`version 2`, `command 1`).
pub const PROXY_V2_VER_CMD_PROXY: u8 = 0x21;

/// Family + protocol byte for `UNSPEC` (`AF_UNSPEC` + `UNSPEC`).
pub const PROXY_V2_FAM_PROTO_UNSPEC: u8 = 0x00;

/// Family + protocol byte for `TCP4` (`AF_INET` + `STREAM`).
pub const PROXY_V2_FAM_PROTO_TCP4: u8 = 0x11;

/// Family + protocol byte for `TCP6` (`AF_INET6` + `STREAM`).
pub const PROXY_V2_FAM_PROTO_TCP6: u8 = 0x21;

/// Parsed HAProxy PROXY Protocol v2 connection preamble.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyV2Header {
    /// `LOCAL` command (`0x20`): connection originated by the proxy itself (e.g. L4 health probe);
    /// receiver retains the direct socket endpoint addresses.
    Local,
    /// `PROXY` command (`0x21`): connection relayed on behalf of `client_addr` targeting `destination_addr`.
    Proxy {
        /// Real remote client source `SocketAddr` (`TCP4` or `TCP6`).
        client_addr: SocketAddr,
        /// Original load-balancer destination `SocketAddr`.
        destination_addr: SocketAddr,
    },
}

/// Returns `true` if `buf` begins with a raw TLS Handshake record header (`0x16 0x03 0x00..=0x04`),
/// such as an unencrypted TLS 1.2 / 1.3 `ClientHello` sent directly to a plain TCP TURN listener.
#[inline]
#[must_use]
pub const fn is_raw_tls_record_prefix(buf: &[u8]) -> bool {
    if buf.len() < 3 {
        return false;
    }
    // ContentType::Handshake (22 = 0x16), legacy major version 3 (0x03), minor 0x00..=0x04
    if buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 {
        return false;
    }
    if buf.len() >= 5 {
        let record_len = u16::from_be_bytes([buf[3], buf[4]]);
        // RFC 8446 §5.1 / §5.2: TLS record payload is non-empty and <= 16384 + 2048 bytes.
        if record_len == 0 || record_len > 18_432 {
            return false;
        }
    }
    true
}

/// Checks whether an upstream TCP peer IP is authorized to supply a PROXY protocol v2 header.
///
/// To prevent external clients from spoofing arbitrary source IPs in `XOR-MAPPED-ADDRESS` or
/// bypassing per-IP rate limiters, only loopback/RFC1918/ULA/link-local proxies or IPs explicitly
/// listed in `trusted_proxy_ips` are trusted.
#[must_use]
pub fn is_trusted_proxy_upstream(upstream_ip: IpAddr, trusted_proxy_ips: &[IpAddr]) -> bool {
    let normalized = normalize_ip(upstream_ip);
    if trusted_proxy_ips
        .iter()
        .any(|&allowed| normalize_ip(allowed) == normalized)
    {
        return true;
    }
    is_private_or_loopback_ip(normalized)
}

const fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

const fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Parses a single HAProxy PROXY Protocol v2 binary header from `buf`, returning the parsed
/// `ProxyV2Header` and total consumed byte length (`16 + payload_len`).
pub fn parse_proxy_v2_header(buf: &[u8]) -> Result<(ProxyV2Header, usize), ProxyV2Error> {
    if is_raw_tls_record_prefix(buf) && !buf.starts_with(&PROXY_V2_SIGNATURE[..buf.len().min(12)]) {
        return Err(ProxyV2Error::UnexpectedTlsRecord);
    }
    if buf.len() < PROXY_V2_FIXED_HEADER_LEN {
        return Err(ProxyV2Error::Truncated {
            needed: PROXY_V2_FIXED_HEADER_LEN,
            actual: buf.len(),
        });
    }
    if buf[..12] != PROXY_V2_SIGNATURE {
        return Err(ProxyV2Error::InvalidSignature);
    }

    let ver_cmd = buf[12];
    let version = ver_cmd >> 4;
    if version != 0x02 {
        return Err(ProxyV2Error::UnsupportedVersion { version });
    }
    let command = ver_cmd & 0x0F;
    let fam_proto = buf[13];
    let payload_len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    if payload_len > MAX_PROXY_V2_PAYLOAD_LEN {
        return Err(ProxyV2Error::PayloadTooLarge {
            length: payload_len,
            max: MAX_PROXY_V2_PAYLOAD_LEN,
        });
    }

    let total_len = PROXY_V2_FIXED_HEADER_LEN + payload_len;
    if buf.len() < total_len {
        return Err(ProxyV2Error::Truncated {
            needed: total_len,
            actual: buf.len(),
        });
    }
    let payload = &buf[PROXY_V2_FIXED_HEADER_LEN..total_len];

    match command {
        0x00 => {
            // LOCAL command: validate known family/protocol nibble combinations and optional TLVs.
            let addr_skip = match fam_proto {
                PROXY_V2_FAM_PROTO_UNSPEC => 0usize,
                0x11 | 0x12 => {
                    if payload_len < 12 {
                        return Err(ProxyV2Error::InvalidAddressLength {
                            fam_proto,
                            length: payload_len,
                        });
                    }
                    12
                }
                0x21 | 0x22 => {
                    if payload_len < 36 {
                        return Err(ProxyV2Error::InvalidAddressLength {
                            fam_proto,
                            length: payload_len,
                        });
                    }
                    36
                }
                0x31 | 0x32 => {
                    if payload_len < 216 {
                        return Err(ProxyV2Error::InvalidAddressLength {
                            fam_proto,
                            length: payload_len,
                        });
                    }
                    216
                }
                _ => {
                    return Err(ProxyV2Error::UnsupportedFamilyOrProtocol { fam_proto });
                }
            };
            validate_tlv_vector(&payload[addr_skip..])?;
            Ok((ProxyV2Header::Local, total_len))
        }
        0x01 => match fam_proto {
            PROXY_V2_FAM_PROTO_TCP4 => {
                if payload_len < 12 {
                    return Err(ProxyV2Error::InvalidAddressLength {
                        fam_proto,
                        length: payload_len,
                    });
                }
                let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                let dst_ip = Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
                let src_port = u16::from_be_bytes([payload[8], payload[9]]);
                let dst_port = u16::from_be_bytes([payload[10], payload[11]]);

                validate_client_ipv4(src_ip, src_port)?;
                if dst_port == 0 {
                    return Err(ProxyV2Error::InvalidClientAddress);
                }
                validate_tlv_vector(&payload[12..])?;

                Ok((
                    ProxyV2Header::Proxy {
                        client_addr: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                        destination_addr: SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
                    },
                    total_len,
                ))
            }
            PROXY_V2_FAM_PROTO_TCP6 => {
                if payload_len < 36 {
                    return Err(ProxyV2Error::InvalidAddressLength {
                        fam_proto,
                        length: payload_len,
                    });
                }
                let mut src_octets = [0u8; 16];
                let mut dst_octets = [0u8; 16];
                src_octets.copy_from_slice(&payload[0..16]);
                dst_octets.copy_from_slice(&payload[16..32]);
                let src_ip = Ipv6Addr::from(src_octets);
                let dst_ip = Ipv6Addr::from(dst_octets);
                let src_port = u16::from_be_bytes([payload[32], payload[33]]);
                let dst_port = u16::from_be_bytes([payload[34], payload[35]]);

                validate_client_ipv6(src_ip, src_port)?;
                if dst_port == 0 {
                    return Err(ProxyV2Error::InvalidClientAddress);
                }
                validate_tlv_vector(&payload[36..])?;

                Ok((
                    ProxyV2Header::Proxy {
                        client_addr: SocketAddr::new(IpAddr::V6(src_ip), src_port),
                        destination_addr: SocketAddr::new(IpAddr::V6(dst_ip), dst_port),
                    },
                    total_len,
                ))
            }
            _ => Err(ProxyV2Error::UnsupportedFamilyOrProtocol { fam_proto }),
        },
        _ => Err(ProxyV2Error::UnsupportedCommand { command }),
    }
}

fn validate_client_ipv4(ip: Ipv4Addr, port: u16) -> Result<(), ProxyV2Error> {
    let octets = ip.octets();
    if port == 0
        || ip.is_unspecified()
        || octets[0] == 0
        || ip.is_multicast()
        || ip.is_broadcast()
        || octets[0] >= 240
    {
        return Err(ProxyV2Error::InvalidClientAddress);
    }
    Ok(())
}

fn validate_client_ipv6(ip: Ipv6Addr, port: u16) -> Result<(), ProxyV2Error> {
    if port == 0 || ip.is_unspecified() || ip.is_multicast() {
        return Err(ProxyV2Error::InvalidClientAddress);
    }
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        validate_client_ipv4(mapped_v4, port)?;
    }
    Ok(())
}

/// Validates optional HAProxy PROXY v2 Type-Length-Value (`[type: u8, len_hi: u8, len_lo: u8, val...]`)
/// extensions trailing the address block so truncated or overflowing TLVs are deterministically rejected.
fn validate_tlv_vector(mut rest: &[u8]) -> Result<(), ProxyV2Error> {
    while !rest.is_empty() {
        if rest.len() < 3 {
            return Err(ProxyV2Error::MalformedTlv);
        }
        let tlv_len = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
        if rest.len() < 3 + tlv_len {
            return Err(ProxyV2Error::MalformedTlv);
        }
        rest = &rest[3 + tlv_len..];
    }
    Ok(())
}

/// Reads and validates a single PROXY Protocol v2 binary preamble from an accepted TCP stream.
///
/// Returns `Ok(None)` if the peer closed the TCP stream cleanly (`EOF`) before sending any byte.
pub async fn read_proxy_v2_from_stream<R>(
    reader: &mut R,
    upstream_peer: SocketAddr,
    trusted_proxy_ips: &[IpAddr],
) -> Result<Option<ProxyV2Header>, ProxyV2Error>
where
    R: AsyncRead + Unpin,
{
    if !is_trusted_proxy_upstream(upstream_peer.ip(), trusted_proxy_ips) {
        return Err(ProxyV2Error::UntrustedUpstream {
            upstream_ip: upstream_peer.ip(),
        });
    }

    let mut stack_buf = [0u8; PROXY_V2_FIXED_HEADER_LEN + MAX_PROXY_V2_PAYLOAD_LEN];
    match reader.read_u8().await {
        Ok(first) => {
            stack_buf[0] = first;
        }
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(_) => {
            return Err(ProxyV2Error::Truncated {
                needed: PROXY_V2_FIXED_HEADER_LEN,
                actual: 0,
            });
        }
    }

    // Read up to byte 5 first so a 5-byte TLS record header (`0x16 0x03 ...`) is detected
    // immediately even on short TLS ClientHello probes.
    let mut cursor = 1usize;
    while cursor < 5 {
        match reader.read(&mut stack_buf[cursor..5]).await {
            Ok(0) => {
                if is_raw_tls_record_prefix(&stack_buf[..cursor]) {
                    return Err(ProxyV2Error::UnexpectedTlsRecord);
                }
                return Err(ProxyV2Error::Truncated {
                    needed: PROXY_V2_FIXED_HEADER_LEN,
                    actual: cursor,
                });
            }
            Ok(n) => cursor += n,
            Err(_) => {
                return Err(ProxyV2Error::Truncated {
                    needed: PROXY_V2_FIXED_HEADER_LEN,
                    actual: cursor,
                });
            }
        }
    }

    if is_raw_tls_record_prefix(&stack_buf[..5]) {
        return Err(ProxyV2Error::UnexpectedTlsRecord);
    }

    while cursor < PROXY_V2_FIXED_HEADER_LEN {
        match reader
            .read(&mut stack_buf[cursor..PROXY_V2_FIXED_HEADER_LEN])
            .await
        {
            Ok(0) => {
                return Err(ProxyV2Error::Truncated {
                    needed: PROXY_V2_FIXED_HEADER_LEN,
                    actual: cursor,
                });
            }
            Ok(n) => cursor += n,
            Err(_) => {
                return Err(ProxyV2Error::Truncated {
                    needed: PROXY_V2_FIXED_HEADER_LEN,
                    actual: cursor,
                });
            }
        }
    }

    if stack_buf[..12] != PROXY_V2_SIGNATURE {
        return Err(ProxyV2Error::InvalidSignature);
    }
    let ver_cmd = stack_buf[12];
    let version = ver_cmd >> 4;
    if version != 0x02 {
        return Err(ProxyV2Error::UnsupportedVersion { version });
    }
    let payload_len = usize::from(u16::from_be_bytes([stack_buf[14], stack_buf[15]]));
    if payload_len > MAX_PROXY_V2_PAYLOAD_LEN {
        return Err(ProxyV2Error::PayloadTooLarge {
            length: payload_len,
            max: MAX_PROXY_V2_PAYLOAD_LEN,
        });
    }

    let total_len = PROXY_V2_FIXED_HEADER_LEN + payload_len;
    while cursor < total_len {
        match reader.read(&mut stack_buf[cursor..total_len]).await {
            Ok(0) => {
                return Err(ProxyV2Error::Truncated {
                    needed: total_len,
                    actual: cursor,
                });
            }
            Ok(n) => cursor += n,
            Err(_) => {
                return Err(ProxyV2Error::Truncated {
                    needed: total_len,
                    actual: cursor,
                });
            }
        }
    }

    let (parsed, _) = parse_proxy_v2_header(&stack_buf[..total_len])?;
    Ok(Some(parsed))
}

/// Encodes a 16-byte PROXY Protocol v2 `LOCAL` health-check header (`0x20`, `UNSPEC`, `len = 0`).
#[must_use]
pub const fn build_proxy_v2_local_header() -> [u8; PROXY_V2_FIXED_HEADER_LEN] {
    let mut out = [0u8; PROXY_V2_FIXED_HEADER_LEN];
    let mut i = 0;
    while i < 12 {
        out[i] = PROXY_V2_SIGNATURE[i];
        i += 1;
    }
    out[12] = PROXY_V2_VER_CMD_LOCAL;
    out[13] = PROXY_V2_FAM_PROTO_UNSPEC;
    out[14] = 0;
    out[15] = 0;
    out
}

/// Encodes an RFC-compliant PROXY Protocol v2 `PROXY` (`TCP4` or `TCP6`) binary header with
/// optional `(tlv_type, tlv_value)` extensions.
pub fn build_proxy_v2_tcp_header(
    client_addr: SocketAddr,
    destination_addr: SocketAddr,
    tlvs: &[(u8, &[u8])],
) -> Result<Vec<u8>, ProxyV2Error> {
    let tlv_bytes_len: usize = tlvs
        .iter()
        .map(|(_, v)| 3usize.saturating_add(v.len()))
        .sum();

    match (client_addr, destination_addr) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            validate_client_ipv4(*src.ip(), src.port())?;
            if dst.port() == 0 {
                return Err(ProxyV2Error::InvalidClientAddress);
            }
            let payload_len = 12usize.saturating_add(tlv_bytes_len);
            if payload_len > MAX_PROXY_V2_PAYLOAD_LEN {
                return Err(ProxyV2Error::PayloadTooLarge {
                    length: payload_len,
                    max: MAX_PROXY_V2_PAYLOAD_LEN,
                });
            }
            let len_u16 =
                u16::try_from(payload_len).map_err(|_| ProxyV2Error::PayloadTooLarge {
                    length: payload_len,
                    max: MAX_PROXY_V2_PAYLOAD_LEN,
                })?;

            let mut out = Vec::with_capacity(PROXY_V2_FIXED_HEADER_LEN + payload_len);
            out.extend_from_slice(&PROXY_V2_SIGNATURE);
            out.push(PROXY_V2_VER_CMD_PROXY);
            out.push(PROXY_V2_FAM_PROTO_TCP4);
            out.extend_from_slice(&len_u16.to_be_bytes());
            out.extend_from_slice(&src.ip().octets());
            out.extend_from_slice(&dst.ip().octets());
            out.extend_from_slice(&src.port().to_be_bytes());
            out.extend_from_slice(&dst.port().to_be_bytes());
            append_tlvs(&mut out, tlvs)?;
            Ok(out)
        }
        (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
            validate_client_ipv6(*src.ip(), src.port())?;
            if dst.port() == 0 {
                return Err(ProxyV2Error::InvalidClientAddress);
            }
            let payload_len = 36usize.saturating_add(tlv_bytes_len);
            if payload_len > MAX_PROXY_V2_PAYLOAD_LEN {
                return Err(ProxyV2Error::PayloadTooLarge {
                    length: payload_len,
                    max: MAX_PROXY_V2_PAYLOAD_LEN,
                });
            }
            let len_u16 =
                u16::try_from(payload_len).map_err(|_| ProxyV2Error::PayloadTooLarge {
                    length: payload_len,
                    max: MAX_PROXY_V2_PAYLOAD_LEN,
                })?;

            let mut out = Vec::with_capacity(PROXY_V2_FIXED_HEADER_LEN + payload_len);
            out.extend_from_slice(&PROXY_V2_SIGNATURE);
            out.push(PROXY_V2_VER_CMD_PROXY);
            out.push(PROXY_V2_FAM_PROTO_TCP6);
            out.extend_from_slice(&len_u16.to_be_bytes());
            out.extend_from_slice(&src.ip().octets());
            out.extend_from_slice(&dst.ip().octets());
            out.extend_from_slice(&src.port().to_be_bytes());
            out.extend_from_slice(&dst.port().to_be_bytes());
            append_tlvs(&mut out, tlvs)?;
            Ok(out)
        }
        _ => Err(ProxyV2Error::UnsupportedFamilyOrProtocol { fam_proto: 0x00 }),
    }
}

fn append_tlvs(out: &mut Vec<u8>, tlvs: &[(u8, &[u8])]) -> Result<(), ProxyV2Error> {
    for &(tlv_type, val) in tlvs {
        let len_u16 = u16::try_from(val.len()).map_err(|_| ProxyV2Error::MalformedTlv)?;
        out.push(tlv_type);
        out.extend_from_slice(&len_u16.to_be_bytes());
        out.extend_from_slice(val);
    }
    Ok(())
}
