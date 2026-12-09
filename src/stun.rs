//! STUN (RFC 5389 / RFC 8489) and TURN (RFC 8656) zero-unsafe wire codec.
//!
//! - Fast-path `ChannelData` (`0x4000..=0x7FFF`) decoding and encoding operate directly on stack
//!   or pre-allocated byte slices with zero heap allocations and zero payload inspection.
//! - Every network length field is bounds-checked before slicing or allocating.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::auth::StunIntegrityKeys;
use crate::error::FrameError;
use crate::probe::{RttProbeReply, RttProbeRequest};
use crate::throttle::TrafficClass;

/// Fixed 32-bit STUN magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

/// Fixed STUN header size in bytes.
pub const STUN_HEADER_LEN: usize = 20;

/// Fixed TURN `ChannelData` header size in bytes.
pub const CHANNEL_DATA_HEADER_LEN: usize = 4;

/// Lowest valid TURN `ChannelData` channel number (`0x4000`).
pub const CHANNEL_MIN: u16 = 0x4000;

/// Highest valid TURN `ChannelData` channel number (`0x7FFF`).
pub const CHANNEL_MAX: u16 = 0x7FFF;

/// Maximum permitted STUN body length (4-byte aligned, fits inside 65,535-byte UDP datagram).
pub const MAX_STUN_BODY_LEN: usize = 65_512;

/// Maximum permitted `ChannelData` payload length (`65535 - 4` header).
pub const MAX_CHANNEL_DATA_PAYLOAD_LEN: usize = 65_531;

/// STUN `FINGERPRINT` XOR mask per RFC 5389 §15.5 (`0x5354554e`).
pub const STUN_FINGERPRINT_XOR: u32 = 0x5354_554E;

/// UDP transport protocol number (`17`) for `REQUESTED-TRANSPORT`.
pub const TRANSPORT_PROTOCOL_UDP: u8 = 17;

// STUN / TURN Message Types
/// STUN `Binding` Request (`0x0001`).
pub const MSG_BINDING_REQUEST: u16 = 0x0001;
/// STUN `Binding` Success Response (`0x0101`).
pub const MSG_BINDING_RESPONSE: u16 = 0x0101;
/// STUN `Binding` Error Response (`0x0111`).
pub const MSG_BINDING_ERROR: u16 = 0x0111;

/// TURN `Allocate` Request (`0x0003`).
pub const MSG_ALLOCATE_REQUEST: u16 = 0x0003;
/// TURN `Allocate` Success Response (`0x0103`).
pub const MSG_ALLOCATE_RESPONSE: u16 = 0x0103;
/// TURN `Allocate` Error Response (`0x0113`).
pub const MSG_ALLOCATE_ERROR: u16 = 0x0113;

/// TURN `Refresh` Request (`0x0004`).
pub const MSG_REFRESH_REQUEST: u16 = 0x0004;
/// TURN `Refresh` Success Response (`0x0104`).
pub const MSG_REFRESH_RESPONSE: u16 = 0x0104;
/// TURN `Refresh` Error Response (`0x0114`).
pub const MSG_REFRESH_ERROR: u16 = 0x0114;

/// TURN `CreatePermission` Request (`0x0008`).
pub const MSG_CREATE_PERMISSION_REQUEST: u16 = 0x0008;
/// TURN `CreatePermission` Success Response (`0x0108`).
pub const MSG_CREATE_PERMISSION_RESPONSE: u16 = 0x0108;
/// TURN `CreatePermission` Error Response (`0x0118`).
pub const MSG_CREATE_PERMISSION_ERROR: u16 = 0x0118;

/// TURN `ChannelBind` Request (`0x0009`).
pub const MSG_CHANNEL_BIND_REQUEST: u16 = 0x0009;
/// TURN `ChannelBind` Success Response (`0x0109`).
pub const MSG_CHANNEL_BIND_RESPONSE: u16 = 0x0109;
/// TURN `ChannelBind` Error Response (`0x0119`).
pub const MSG_CHANNEL_BIND_ERROR: u16 = 0x0119;

/// TURN `Send` Indication (`0x0016`, Client -> Relay).
pub const MSG_SEND_INDICATION: u16 = 0x0016;
/// TURN `Data` Indication (`0x0017`, Relay -> Client).
pub const MSG_DATA_INDICATION: u16 = 0x0017;

// STUN / TURN Attribute Types
/// `USERNAME` (`0x0006`).
pub const ATTR_USERNAME: u16 = 0x0006;
/// `MESSAGE-INTEGRITY` (`0x0008`, HMAC-SHA1).
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
/// `ERROR-CODE` (`0x0009`).
pub const ATTR_ERROR_CODE: u16 = 0x0009;
/// `CHANNEL-NUMBER` (`0x000C`).
pub const ATTR_CHANNEL_NUMBER: u16 = 0x000C;
/// `LIFETIME` (`0x000D`).
pub const ATTR_LIFETIME: u16 = 0x000D;
/// `XOR-PEER-ADDRESS` (`0x0012`).
pub const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
/// `DATA` (`0x0013`).
pub const ATTR_DATA: u16 = 0x0013;
/// `REALM` (`0x0014`).
pub const ATTR_REALM: u16 = 0x0014;
/// `NONCE` (`0x0015`).
pub const ATTR_NONCE: u16 = 0x0015;
/// `XOR-RELAYED-ADDRESS` (`0x0016`).
pub const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
/// `REQUESTED-TRANSPORT` (`0x0019`).
pub const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
/// `MESSAGE-INTEGRITY-SHA256` (`0x001C`, HMAC-SHA256).
pub const ATTR_MESSAGE_INTEGRITY_SHA256: u16 = 0x001C;
/// `XOR-MAPPED-ADDRESS` (`0x0020`).
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// `SOFTWARE` (`0x8022`).
pub const ATTR_SOFTWARE: u16 = 0x8022;
/// `FINGERPRINT` (`0x8028`).
pub const ATTR_FINGERPRINT: u16 = 0x8028;
/// Comprehension-optional low-overhead RTT probe attribute (`0x8056`, `F6-12`).
pub const ATTR_VELPANE_RTT_PROBE: u16 = 0x8056;
/// Comprehension-optional traffic class hint on `ChannelBind` (`0x8057`).
pub const ATTR_VELPANE_TRAFFIC_CLASS: u16 = 0x8057;

/// Zero-copy demultiplexed STUN or TURN `ChannelData` frame view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireFrame<'a> {
    /// Fast-path TURN `ChannelData` (`0x4000..=0x7FFF`) carrying opaque ciphertext.
    ChannelData(ChannelDataView<'a>),
    /// STUN / TURN control or indication message.
    Stun(StunPacketView<'a>),
}

/// Zero-copy view over a TURN `ChannelData` packet (`0x4000..=0x7FFF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelDataView<'a> {
    /// Channel number in `0x4000..=0x7FFF`.
    pub channel_number: u16,
    /// Opaque ciphertext payload slice (never inspected or logged).
    pub payload: &'a [u8],
}

/// Zero-copy view over a validated STUN / TURN control message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StunPacketView<'a> {
    /// STUN message type (`Binding`, `Allocate`, `Refresh`, `Send`, etc.).
    pub msg_type: u16,
    /// 96-bit (12-byte) STUN transaction identifier.
    pub transaction_id: [u8; 12],
    /// Complete validated wire slice (`20 + body_len` bytes).
    pub raw: &'a [u8],
}

/// Borrowed parsed attributes extracted from a `StunPacketView`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedStunAttributes<'a> {
    /// `USERNAME` attribute string.
    pub username: Option<&'a str>,
    /// `REALM` attribute string.
    pub realm: Option<&'a str>,
    /// `NONCE` attribute string.
    pub nonce: Option<&'a str>,
    /// `LIFETIME` in seconds.
    pub lifetime: Option<u32>,
    /// `CHANNEL-NUMBER` (`0x4000..=0x7FFF`).
    pub channel_number: Option<u16>,
    /// `REQUESTED-TRANSPORT` protocol byte (`17` = UDP).
    pub requested_transport: Option<u8>,
    /// All `XOR-PEER-ADDRESS` attributes present in the message (up to 64).
    pub xor_peer_addresses: Vec<SocketAddr>,
    /// `XOR-RELAYED-ADDRESS` (decoded in client/test verification).
    pub xor_relayed_address: Option<SocketAddr>,
    /// `XOR-MAPPED-ADDRESS` (decoded in client/test verification).
    pub xor_mapped_address: Option<SocketAddr>,
    /// `ERROR-CODE` `(code, reason)` tuple.
    pub error_code: Option<(u16, &'a str)>,
    /// Opaque `DATA` payload slice for `Send`/`Data` indications (never inspected).
    pub data: Option<&'a [u8]>,
    /// `(attr_offset, 20-byte tag)` for `MESSAGE-INTEGRITY` (HMAC-SHA1).
    pub message_integrity: Option<(usize, &'a [u8])>,
    /// `(attr_offset, 32-byte tag)` for `MESSAGE-INTEGRITY-SHA256` (HMAC-SHA256).
    pub message_integrity_sha256: Option<(usize, &'a [u8])>,
    /// Optional `F6-12` RTT probe request payload.
    pub rtt_probe_request: Option<RttProbeRequest>,
    /// Optional `F6-12` RTT probe reply payload.
    pub rtt_probe_reply: Option<RttProbeReply>,
    /// Optional traffic class hint (`Video` vs `Interactive`).
    pub traffic_class: Option<TrafficClass>,
}

/// Returns `true` if `channel` lies in the valid TURN `ChannelData` range (`0x4000..=0x7FFF`).
#[inline]
#[must_use]
pub const fn is_valid_channel_number(channel: u16) -> bool {
    channel >= CHANNEL_MIN && channel <= CHANNEL_MAX
}

/// Demultiplexes an incoming datagram or framed TCP record into `ChannelData` or `Stun`
/// with zero heap allocations.
pub fn decode_wire_frame(buf: &[u8]) -> Result<WireFrame<'_>, FrameError> {
    if buf.len() < CHANNEL_DATA_HEADER_LEN {
        return Err(FrameError::Truncated {
            needed: CHANNEL_DATA_HEADER_LEN,
            actual: buf.len(),
        });
    }

    let first = buf[0];
    match first & 0xC0 {
        0x40 => {
            let channel_number = u16::from_be_bytes([buf[0], buf[1]]);
            if !is_valid_channel_number(channel_number) {
                return Err(FrameError::InvalidChannelNumber {
                    channel: channel_number,
                });
            }
            let payload_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
            if payload_len > MAX_CHANNEL_DATA_PAYLOAD_LEN {
                return Err(FrameError::Oversized {
                    length: payload_len,
                    max: MAX_CHANNEL_DATA_PAYLOAD_LEN,
                });
            }
            let needed = CHANNEL_DATA_HEADER_LEN + payload_len;
            if buf.len() < needed {
                return Err(FrameError::Truncated {
                    needed,
                    actual: buf.len(),
                });
            }
            Ok(WireFrame::ChannelData(ChannelDataView {
                channel_number,
                payload: &buf[CHANNEL_DATA_HEADER_LEN..needed],
            }))
        }
        0x00 => {
            if buf.len() < STUN_HEADER_LEN {
                return Err(FrameError::Truncated {
                    needed: STUN_HEADER_LEN,
                    actual: buf.len(),
                });
            }
            let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
            let body_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
            if body_len % 4 != 0 {
                return Err(FrameError::UnalignedStunLength { length: body_len });
            }
            if body_len > MAX_STUN_BODY_LEN {
                return Err(FrameError::Oversized {
                    length: body_len,
                    max: MAX_STUN_BODY_LEN,
                });
            }
            let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if cookie != STUN_MAGIC_COOKIE {
                return Err(FrameError::InvalidMagicCookie);
            }
            let total_len = STUN_HEADER_LEN + body_len;
            if buf.len() < total_len {
                return Err(FrameError::Truncated {
                    needed: total_len,
                    actual: buf.len(),
                });
            }
            let mut transaction_id = [0u8; 12];
            transaction_id.copy_from_slice(&buf[8..20]);
            Ok(WireFrame::Stun(StunPacketView {
                msg_type,
                transaction_id,
                raw: &buf[..total_len],
            }))
        }
        _ => Err(FrameError::InvalidMuxBits { first_byte: first }),
    }
}

impl<'a> StunPacketView<'a> {
    /// Validates attribute boundaries, optional `FINGERPRINT`, and extracts typed attributes.
    pub fn parse_attributes(&self) -> Result<ParsedStunAttributes<'a>, FrameError> {
        let mut out = ParsedStunAttributes::default();
        let mut pos = STUN_HEADER_LEN;
        let end = self.raw.len();

        while pos < end {
            if pos + 4 > end {
                return Err(FrameError::MalformedAttribute);
            }
            let attr_offset = pos;
            let attr_type = u16::from_be_bytes([self.raw[pos], self.raw[pos + 1]]);
            let attr_len = usize::from(u16::from_be_bytes([self.raw[pos + 2], self.raw[pos + 3]]));
            let val_start = pos + 4;
            let val_end = val_start
                .checked_add(attr_len)
                .ok_or(FrameError::MalformedAttribute)?;
            let padded_len = (attr_len + 3) & !3;
            let next_pos = val_start
                .checked_add(padded_len)
                .ok_or(FrameError::MalformedAttribute)?;
            if val_end > end || next_pos > end {
                return Err(FrameError::MalformedAttribute);
            }
            let val = &self.raw[val_start..val_end];

            match attr_type {
                ATTR_USERNAME => {
                    let s = std::str::from_utf8(val).map_err(|_| FrameError::MalformedAttribute)?;
                    out.username = Some(s);
                }
                ATTR_REALM => {
                    let s = std::str::from_utf8(val).map_err(|_| FrameError::MalformedAttribute)?;
                    out.realm = Some(s);
                }
                ATTR_NONCE => {
                    let s = std::str::from_utf8(val).map_err(|_| FrameError::MalformedAttribute)?;
                    out.nonce = Some(s);
                }
                ATTR_LIFETIME => {
                    if val.len() != 4 {
                        return Err(FrameError::MalformedAttribute);
                    }
                    out.lifetime = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                }
                ATTR_CHANNEL_NUMBER => {
                    if val.len() != 4 {
                        return Err(FrameError::MalformedAttribute);
                    }
                    let ch = u16::from_be_bytes([val[0], val[1]]);
                    if !is_valid_channel_number(ch) {
                        return Err(FrameError::InvalidChannelNumber { channel: ch });
                    }
                    out.channel_number = Some(ch);
                }
                ATTR_REQUESTED_TRANSPORT => {
                    if val.len() != 4 {
                        return Err(FrameError::MalformedAttribute);
                    }
                    out.requested_transport = Some(val[0]);
                }
                ATTR_XOR_PEER_ADDRESS => {
                    if out.xor_peer_addresses.len() >= 64 {
                        return Err(FrameError::MalformedAttribute);
                    }
                    let addr = decode_xor_address(val, &self.transaction_id)?;
                    out.xor_peer_addresses.push(addr);
                }
                ATTR_XOR_RELAYED_ADDRESS => {
                    out.xor_relayed_address = Some(decode_xor_address(val, &self.transaction_id)?);
                }
                ATTR_XOR_MAPPED_ADDRESS => {
                    out.xor_mapped_address = Some(decode_xor_address(val, &self.transaction_id)?);
                }
                ATTR_ERROR_CODE => {
                    if val.len() < 4 {
                        return Err(FrameError::MalformedAttribute);
                    }
                    let class = u16::from(val[2] & 0x07);
                    let number = u16::from(val[3]);
                    if number >= 100 {
                        return Err(FrameError::MalformedAttribute);
                    }
                    let reason = std::str::from_utf8(&val[4..])
                        .map_err(|_| FrameError::MalformedAttribute)?;
                    out.error_code = Some((class * 100 + number, reason));
                }
                ATTR_DATA => {
                    out.data = Some(val);
                }
                ATTR_MESSAGE_INTEGRITY => {
                    if val.len() != 20 {
                        return Err(FrameError::MalformedAttribute);
                    }
                    out.message_integrity = Some((attr_offset, val));
                }
                ATTR_MESSAGE_INTEGRITY_SHA256 => {
                    if val.len() != 32 {
                        return Err(FrameError::MalformedAttribute);
                    }
                    out.message_integrity_sha256 = Some((attr_offset, val));
                }
                ATTR_FINGERPRINT => {
                    if val.len() != 4 || next_pos != end {
                        return Err(FrameError::InvalidFingerprint);
                    }
                    let expected_fp = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                    let computed_fp =
                        crc32fast::hash(&self.raw[..attr_offset]) ^ STUN_FINGERPRINT_XOR;
                    if expected_fp != computed_fp {
                        return Err(FrameError::InvalidFingerprint);
                    }
                }
                ATTR_VELPANE_RTT_PROBE => {
                    if val.len() == RttProbeRequest::WIRE_LEN {
                        out.rtt_probe_request = RttProbeRequest::decode(val);
                    } else if val.len() == RttProbeReply::WIRE_LEN {
                        out.rtt_probe_reply = RttProbeReply::decode(val);
                    }
                }
                ATTR_VELPANE_TRAFFIC_CLASS if val.len() == 4 => {
                    out.traffic_class = TrafficClass::from_wire_byte(val[0]);
                }
                _ => {
                    // RFC 8489: Unknown comprehension-optional attributes (>= 0x8000) are ignored.
                }
            }

            pos = next_pos;
        }

        Ok(out)
    }

    /// Verifies `MESSAGE-INTEGRITY-SHA256` (preferred) or `MESSAGE-INTEGRITY` against `keys`
    /// in constant time, properly adjusting the 2-byte STUN header length when `FINGERPRINT`
    /// or other trailing attributes follow.
    #[must_use]
    pub fn verify_integrity(
        &self,
        attrs: &ParsedStunAttributes<'_>,
        keys: &StunIntegrityKeys,
    ) -> bool {
        if let Some((attr_offset, tag)) = attrs.message_integrity_sha256 {
            return verify_integrity_at_offset(self.raw, attr_offset, 36, |prefix| {
                keys.verify_hmac_sha256(prefix, tag)
            });
        }
        if let Some((attr_offset, tag)) = attrs.message_integrity {
            return verify_integrity_at_offset(self.raw, attr_offset, 24, |prefix| {
                keys.verify_hmac_sha1(prefix, tag)
            });
        }
        false
    }
}

fn verify_integrity_at_offset<F>(
    raw: &[u8],
    attr_offset: usize,
    integrity_attr_total_len: usize,
    verifier: F,
) -> bool
where
    F: FnOnce(&[u8]) -> bool,
{
    if attr_offset < STUN_HEADER_LEN || attr_offset > raw.len() {
        return false;
    }
    let adjusted_body_len = (attr_offset - STUN_HEADER_LEN) + integrity_attr_total_len;
    let Ok(adjusted_u16) = u16::try_from(adjusted_body_len) else {
        return false;
    };

    // Fast stack path for typical STUN control frames (`<= 1024` bytes): zero heap allocations!
    if attr_offset <= 1024 {
        let mut stack_buf = [0u8; 1024];
        stack_buf[..attr_offset].copy_from_slice(&raw[..attr_offset]);
        let len_bytes = adjusted_u16.to_be_bytes();
        stack_buf[2] = len_bytes[0];
        stack_buf[3] = len_bytes[1];
        return verifier(&stack_buf[..attr_offset]);
    }

    let mut tmp = raw[..attr_offset].to_vec();
    let len_bytes = adjusted_u16.to_be_bytes();
    tmp[2] = len_bytes[0];
    tmp[3] = len_bytes[1];
    verifier(&tmp)
}

/// Encodes a fast-path TURN `ChannelData` frame directly into `dst` with zero heap allocations.
///
/// When `pad_to_4` is `true` (required for TCP stream framing per RFC 8656 §12.5), trailing
/// zero padding bytes (`0..=3`) are appended while the 2-byte header length retains exact `payload.len()`.
pub fn encode_channel_data_into(
    channel_number: u16,
    payload: &[u8],
    pad_to_4: bool,
    dst: &mut [u8],
) -> Result<usize, FrameError> {
    if !is_valid_channel_number(channel_number) {
        return Err(FrameError::InvalidChannelNumber {
            channel: channel_number,
        });
    }
    if payload.len() > MAX_CHANNEL_DATA_PAYLOAD_LEN {
        return Err(FrameError::Oversized {
            length: payload.len(),
            max: MAX_CHANNEL_DATA_PAYLOAD_LEN,
        });
    }
    let Ok(len_u16) = u16::try_from(payload.len()) else {
        return Err(FrameError::Oversized {
            length: payload.len(),
            max: MAX_CHANNEL_DATA_PAYLOAD_LEN,
        });
    };
    let wire_payload_len = if pad_to_4 {
        (payload.len() + 3) & !3
    } else {
        payload.len()
    };
    let total_len = CHANNEL_DATA_HEADER_LEN + wire_payload_len;
    if dst.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }

    dst[0..2].copy_from_slice(&channel_number.to_be_bytes());
    dst[2..4].copy_from_slice(&len_u16.to_be_bytes());
    dst[4..4 + payload.len()].copy_from_slice(payload);
    if wire_payload_len > payload.len() {
        dst[4 + payload.len()..total_len].fill(0);
    }
    Ok(total_len)
}

/// Encodes a TURN `Data` Indication (`0x0017`) directly into `dst` with zero heap allocations.
pub fn encode_data_indication_into(
    transaction_id: &[u8; 12],
    peer_addr: SocketAddr,
    payload: &[u8],
    dst: &mut [u8],
) -> Result<usize, FrameError> {
    let mut xor_buf = [0u8; 20];
    let xor_len = encode_xor_address_into(peer_addr, transaction_id, &mut xor_buf);
    let data_padded = (payload.len() + 3) & !3;
    let body_len = (4 + xor_len) + (4 + data_padded);
    if body_len > MAX_STUN_BODY_LEN {
        return Err(FrameError::Oversized {
            length: body_len,
            max: MAX_STUN_BODY_LEN,
        });
    }
    let total_len = STUN_HEADER_LEN + body_len;
    if dst.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }
    let Ok(body_u16) = u16::try_from(body_len) else {
        return Err(FrameError::BufferTooSmall);
    };
    let Ok(xor_u16) = u16::try_from(xor_len) else {
        return Err(FrameError::BufferTooSmall);
    };
    let Ok(data_u16) = u16::try_from(payload.len()) else {
        return Err(FrameError::Oversized {
            length: payload.len(),
            max: MAX_STUN_BODY_LEN,
        });
    };

    dst[0..2].copy_from_slice(&MSG_DATA_INDICATION.to_be_bytes());
    dst[2..4].copy_from_slice(&body_u16.to_be_bytes());
    dst[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    dst[8..20].copy_from_slice(transaction_id);

    let mut pos = STUN_HEADER_LEN;
    dst[pos..pos + 2].copy_from_slice(&ATTR_XOR_PEER_ADDRESS.to_be_bytes());
    dst[pos + 2..pos + 4].copy_from_slice(&xor_u16.to_be_bytes());
    dst[pos + 4..pos + 4 + xor_len].copy_from_slice(&xor_buf[..xor_len]);
    pos += 4 + xor_len;

    dst[pos..pos + 2].copy_from_slice(&ATTR_DATA.to_be_bytes());
    dst[pos + 2..pos + 4].copy_from_slice(&data_u16.to_be_bytes());
    dst[pos + 4..pos + 4 + payload.len()].copy_from_slice(payload);
    if data_padded > payload.len() {
        dst[pos + 4 + payload.len()..pos + 4 + data_padded].fill(0);
    }
    Ok(total_len)
}

/// Encodes a STUN `Binding` Success Response (`0x0101`) with `XOR-MAPPED-ADDRESS`, optional
/// `F6-12` `VELPANE-RTT-PROBE` reply, and `FINGERPRINT` directly into stack buffer `dst`
/// with zero heap allocations.
pub fn encode_binding_response_into(
    transaction_id: &[u8; 12],
    mapped_addr: SocketAddr,
    rtt_reply: Option<&RttProbeReply>,
    dst: &mut [u8; 128],
) -> usize {
    let mut pos = STUN_HEADER_LEN;

    // `XOR-MAPPED-ADDRESS`
    let mut xor_buf = [0u8; 20];
    let xor_len = encode_xor_address_into(mapped_addr, transaction_id, &mut xor_buf);
    let xor_u16 = u16::try_from(xor_len).unwrap_or(0);
    dst[pos..pos + 2].copy_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    dst[pos + 2..pos + 4].copy_from_slice(&xor_u16.to_be_bytes());
    dst[pos + 4..pos + 4 + xor_len].copy_from_slice(&xor_buf[..xor_len]);
    pos += 4 + xor_len;

    // Optional `VELPANE-RTT-PROBE` (48 bytes, 4-byte aligned)
    if let Some(reply) = rtt_reply {
        let mut probe_buf = [0u8; RttProbeReply::WIRE_LEN];
        reply.encode_into(&mut probe_buf);
        let probe_len_u16 = u16::try_from(RttProbeReply::WIRE_LEN).unwrap_or(0);
        dst[pos..pos + 2].copy_from_slice(&ATTR_VELPANE_RTT_PROBE.to_be_bytes());
        dst[pos + 2..pos + 4].copy_from_slice(&probe_len_u16.to_be_bytes());
        dst[pos + 4..pos + 4 + RttProbeReply::WIRE_LEN].copy_from_slice(&probe_buf);
        pos += 4 + RttProbeReply::WIRE_LEN;
    }

    // Write STUN header including upcoming 8-byte FINGERPRINT attribute.
    let total_body_len = (pos - STUN_HEADER_LEN) + 8;
    let body_u16 = u16::try_from(total_body_len).unwrap_or(0);
    dst[0..2].copy_from_slice(&MSG_BINDING_RESPONSE.to_be_bytes());
    dst[2..4].copy_from_slice(&body_u16.to_be_bytes());
    dst[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    dst[8..20].copy_from_slice(transaction_id);

    let fp = crc32fast::hash(&dst[..pos]) ^ STUN_FINGERPRINT_XOR;
    dst[pos..pos + 2].copy_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
    dst[pos + 2..pos + 4].copy_from_slice(&4u16.to_be_bytes());
    dst[pos + 4..pos + 8].copy_from_slice(&fp.to_be_bytes());
    pos + 8
}

/// Builder for STUN / TURN control-plane messages (`Allocate`, `Refresh`, `CreatePermission`,
/// `ChannelBind`, error responses, and authenticated client test packets).
#[derive(Debug, Clone)]
pub struct StunMessageBuilder {
    transaction_id: [u8; 12],
    buf: Vec<u8>,
}

impl StunMessageBuilder {
    /// Starts building a STUN message with `msg_type` and 12-byte `transaction_id`.
    #[must_use]
    pub fn new(msg_type: u16, transaction_id: [u8; 12]) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&msg_type.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        buf.extend_from_slice(&transaction_id);
        Self {
            transaction_id,
            buf,
        }
    }

    /// Appends a raw attribute (`attr_type` + `value`) padded to a 4-byte boundary.
    pub fn push_attr(&mut self, attr_type: u16, value: &[u8]) -> &mut Self {
        let len_u16 = u16::try_from(value.len()).unwrap_or(u16::MAX);
        self.buf.extend_from_slice(&attr_type.to_be_bytes());
        self.buf.extend_from_slice(&len_u16.to_be_bytes());
        self.buf.extend_from_slice(value);
        let pad = (4 - (value.len() % 4)) % 4;
        for _ in 0..pad {
            self.buf.push(0);
        }
        self.sync_body_length();
        self
    }

    /// Appends a UTF-8 string attribute (`USERNAME`, `REALM`, `NONCE`, `SOFTWARE`).
    pub fn push_str(&mut self, attr_type: u16, s: &str) -> &mut Self {
        self.push_attr(attr_type, s.as_bytes())
    }

    /// Appends a `LIFETIME` (`0x000D`) attribute in seconds.
    pub fn push_lifetime(&mut self, seconds: u32) -> &mut Self {
        self.push_attr(ATTR_LIFETIME, &seconds.to_be_bytes())
    }

    /// Appends a `REQUESTED-TRANSPORT` (`0x0019`) attribute (`17` = UDP).
    pub fn push_requested_transport(&mut self, protocol: u8) -> &mut Self {
        self.push_attr(ATTR_REQUESTED_TRANSPORT, &[protocol, 0, 0, 0])
    }

    /// Appends a `CHANNEL-NUMBER` (`0x000C`) attribute (`channel || 0x0000`).
    pub fn push_channel_number(&mut self, channel: u16) -> &mut Self {
        let b = channel.to_be_bytes();
        self.push_attr(ATTR_CHANNEL_NUMBER, &[b[0], b[1], 0, 0])
    }

    /// Appends a comprehension-optional `VELPANE-TRAFFIC-CLASS` (`0x8057`) attribute.
    pub fn push_traffic_class(&mut self, class: TrafficClass) -> &mut Self {
        self.push_attr(ATTR_VELPANE_TRAFFIC_CLASS, &[class.to_wire_byte(), 0, 0, 0])
    }

    /// Appends a comprehension-optional `VELPANE-RTT-PROBE` (`0x8056`) request attribute.
    pub fn push_rtt_probe_request(&mut self, req: &RttProbeRequest) -> &mut Self {
        let mut b = [0u8; RttProbeRequest::WIRE_LEN];
        req.encode_into(&mut b);
        self.push_attr(ATTR_VELPANE_RTT_PROBE, &b)
    }

    /// Appends an XOR-obfuscated transport address (`XOR-MAPPED-ADDRESS`, `XOR-RELAYED-ADDRESS`,
    /// or `XOR-PEER-ADDRESS`).
    pub fn push_xor_address(&mut self, attr_type: u16, addr: SocketAddr) -> &mut Self {
        let mut xor_buf = [0u8; 20];
        let len = encode_xor_address_into(addr, &self.transaction_id, &mut xor_buf);
        self.push_attr(attr_type, &xor_buf[..len])
    }

    /// Appends a STUN `ERROR-CODE` (`0x0009`) attribute (`code` in `300..=699`).
    pub fn push_error_code(&mut self, code: u16, reason: &str) -> &mut Self {
        let class = u8::try_from((code / 100) & 0x07).unwrap_or(4);
        let number = u8::try_from(code % 100).unwrap_or(0);
        let mut val = Vec::with_capacity(4 + reason.len());
        val.extend_from_slice(&[0, 0, class, number]);
        val.extend_from_slice(reason.as_bytes());
        self.push_attr(ATTR_ERROR_CODE, &val)
    }

    /// Signs the message with RFC 5389 `MESSAGE-INTEGRITY` (HMAC-SHA1).
    pub fn sign_integrity_sha1(&mut self, keys: &StunIntegrityKeys) -> &mut Self {
        let body_with_integrity = (self.buf.len() - STUN_HEADER_LEN) + 24;
        let len_u16 = u16::try_from(body_with_integrity).unwrap_or(u16::MAX);
        self.buf[2..4].copy_from_slice(&len_u16.to_be_bytes());
        let tag = keys.compute_hmac_sha1(&self.buf);
        self.push_attr(ATTR_MESSAGE_INTEGRITY, &tag)
    }

    /// Signs the message with RFC 8489 `MESSAGE-INTEGRITY-SHA256` (HMAC-SHA256).
    pub fn sign_integrity_sha256(&mut self, keys: &StunIntegrityKeys) -> &mut Self {
        let body_with_integrity = (self.buf.len() - STUN_HEADER_LEN) + 36;
        let len_u16 = u16::try_from(body_with_integrity).unwrap_or(u16::MAX);
        self.buf[2..4].copy_from_slice(&len_u16.to_be_bytes());
        let tag = keys.compute_hmac_sha256(&self.buf);
        self.push_attr(ATTR_MESSAGE_INTEGRITY_SHA256, &tag)
    }

    /// Appends RFC 5389 `FINGERPRINT` (`0x8028`, CRC-32 XOR `0x5354554E`).
    pub fn push_fingerprint(&mut self) -> &mut Self {
        let body_with_fp = (self.buf.len() - STUN_HEADER_LEN) + 8;
        let len_u16 = u16::try_from(body_with_fp).unwrap_or(u16::MAX);
        self.buf[2..4].copy_from_slice(&len_u16.to_be_bytes());
        let fp = crc32fast::hash(&self.buf) ^ STUN_FINGERPRINT_XOR;
        self.push_attr(ATTR_FINGERPRINT, &fp.to_be_bytes())
    }

    /// Consumes the builder and returns the encoded STUN/TURN wire bytes.
    #[must_use]
    pub fn build(mut self) -> Vec<u8> {
        self.sync_body_length();
        self.buf
    }

    fn sync_body_length(&mut self) {
        let body_len = self.buf.len().saturating_sub(STUN_HEADER_LEN);
        let len_u16 = u16::try_from(body_len).unwrap_or(u16::MAX);
        self.buf[2..4].copy_from_slice(&len_u16.to_be_bytes());
    }
}

/// Converts a STUN request message type (`0x00XX`) into its corresponding error response type (`0x011X`).
#[must_use]
pub const fn error_response_type_for(request_type: u16) -> u16 {
    (request_type & 0xFEEF) | 0x0110
}

/// Converts a STUN request message type (`0x00XX`) into its corresponding success response type (`0x010X`).
#[must_use]
pub const fn success_response_type_for(request_type: u16) -> u16 {
    (request_type & 0xFEEF) | 0x0100
}

fn encode_xor_address_into(
    addr: SocketAddr,
    transaction_id: &[u8; 12],
    dst: &mut [u8; 20],
) -> usize {
    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
    let xport = addr.port() ^ u16::from_be_bytes([cookie_bytes[0], cookie_bytes[1]]);
    dst[0] = 0;
    dst[2..4].copy_from_slice(&xport.to_be_bytes());
    match addr.ip() {
        IpAddr::V4(v4) => {
            dst[1] = 0x01;
            let octets = v4.octets();
            for i in 0..4 {
                dst[4 + i] = octets[i] ^ cookie_bytes[i];
            }
            8
        }
        IpAddr::V6(v6) => {
            dst[1] = 0x02;
            let octets = v6.octets();
            for i in 0..4 {
                dst[4 + i] = octets[i] ^ cookie_bytes[i];
            }
            for i in 0..12 {
                dst[8 + i] = octets[4 + i] ^ transaction_id[i];
            }
            20
        }
    }
}

fn decode_xor_address(val: &[u8], transaction_id: &[u8; 12]) -> Result<SocketAddr, FrameError> {
    if val.len() < 8 {
        return Err(FrameError::MalformedAttribute);
    }
    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
    let port = u16::from_be_bytes([val[2], val[3]])
        ^ u16::from_be_bytes([cookie_bytes[0], cookie_bytes[1]]);
    match val[1] {
        0x01 => {
            if val.len() != 8 {
                return Err(FrameError::MalformedAttribute);
            }
            let ip = Ipv4Addr::new(
                val[4] ^ cookie_bytes[0],
                val[5] ^ cookie_bytes[1],
                val[6] ^ cookie_bytes[2],
                val[7] ^ cookie_bytes[3],
            );
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 => {
            if val.len() != 20 {
                return Err(FrameError::MalformedAttribute);
            }
            let mut octets = [0u8; 16];
            for i in 0..4 {
                octets[i] = val[4 + i] ^ cookie_bytes[i];
            }
            for i in 0..12 {
                octets[4 + i] = val[8 + i] ^ transaction_id[i];
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => Err(FrameError::UnsupportedAddressFamily { family: other }),
    }
}
