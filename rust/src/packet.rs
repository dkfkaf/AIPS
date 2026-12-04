//! Decodes the IPv4 TCP and UDP headers in a complete capture.

use std::cmp::Ordering;

const ETHERNET_HEADER_BYTES: usize = 14;
const IPV4_MIN_HEADER_BYTES: usize = 20;
const TCP_MIN_HEADER_BYTES: usize = 20;
const UDP_HEADER_BYTES: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketLayer {
    Ethernet,
    Ipv4,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum TransportProtocol {
    Tcp = 6,
    Udp = 17,
}

impl TransportProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// A borrowed capture and its original length on the wire.
#[derive(Clone, Copy, Debug)]
pub struct PacketEnvelope<'a> {
    pub bytes: &'a [u8],
    pub original_length: u32,
    pub captured_at_us: i64,
    pub layer: PacketLayer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpMetadata {
    pub sequence_number: u32,
    pub acknowledgement_number: u32,
    pub flags: u8,
}

/// Decoded fields with numeric big-endian IPv4 addresses and a borrowed payload.
#[derive(Debug, Eq, PartialEq)]
pub struct ParsedPacket<'a> {
    pub captured_at_us: i64,
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_total_length: u16,
    pub ip_header_bytes: usize,
    pub transport_header_bytes: usize,
    pub protocol: TransportProtocol,
    pub tcp: Option<TcpMetadata>,
    pub payload: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParseError {
    UnsupportedLinkLayer,
    InvalidCaptureLength,
    TruncatedCapture,
    TruncatedEthernet,
    UnsupportedEtherType,
    TruncatedIpv4Header,
    InvalidIpv4Version,
    InvalidIpv4HeaderLength,
    InvalidIpv4TotalLength,
    TruncatedIpv4Packet,
    InvalidIpv4Flags,
    Ipv4Fragment,
    UnsupportedProtocol,
    TruncatedTcpHeader,
    InvalidTcpHeaderLength,
    TruncatedUdpHeader,
    InvalidUdpLength,
}

impl ParseError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedLinkLayer => "unsupported_link_layer",
            Self::InvalidCaptureLength => "invalid_capture_length",
            Self::TruncatedCapture => "truncated_capture",
            Self::TruncatedEthernet => "truncated_ethernet",
            Self::UnsupportedEtherType => "unsupported_ether_type",
            Self::TruncatedIpv4Header => "truncated_ipv4_header",
            Self::InvalidIpv4Version => "invalid_ipv4_version",
            Self::InvalidIpv4HeaderLength => "invalid_ipv4_header_length",
            Self::InvalidIpv4TotalLength => "invalid_ipv4_total_length",
            Self::TruncatedIpv4Packet => "truncated_ipv4_packet",
            Self::InvalidIpv4Flags => "invalid_ipv4_flags",
            Self::Ipv4Fragment => "ipv4_fragment",
            Self::UnsupportedProtocol => "unsupported_protocol",
            Self::TruncatedTcpHeader => "truncated_tcp_header",
            Self::InvalidTcpHeaderLength => "invalid_tcp_header_length",
            Self::TruncatedUdpHeader => "truncated_udp_header",
            Self::InvalidUdpLength => "invalid_udp_length",
        }
    }
}

// Callers check the header bounds before reading these fixed-width fields.
fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Validates link, capture, IPv4 and transport fields in that order.
pub fn parse_packet(envelope: PacketEnvelope<'_>) -> Result<ParsedPacket<'_>, ParseError> {
    if envelope.layer == PacketLayer::Unsupported {
        return Err(ParseError::UnsupportedLinkLayer);
    }
    let frame = envelope.bytes;
    let capture_length =
        u32::try_from(frame.len()).map_err(|_| ParseError::InvalidCaptureLength)?;
    match capture_length.cmp(&envelope.original_length) {
        Ordering::Greater => return Err(ParseError::InvalidCaptureLength),
        Ordering::Less => return Err(ParseError::TruncatedCapture),
        Ordering::Equal => {}
    }

    let ip = if envelope.layer == PacketLayer::Ethernet {
        let ip = frame
            .get(ETHERNET_HEADER_BYTES..)
            .ok_or(ParseError::TruncatedEthernet)?;
        if read_u16(frame, 12) != 0x0800 {
            return Err(ParseError::UnsupportedEtherType);
        }
        ip
    } else {
        frame
    };
    if ip.len() < IPV4_MIN_HEADER_BYTES {
        return Err(ParseError::TruncatedIpv4Header);
    }
    let version_ihl = ip[0];
    if version_ihl >> 4 != 4 {
        return Err(ParseError::InvalidIpv4Version);
    }
    let ip_header_bytes = usize::from(version_ihl & 0x0f) * 4;
    if ip_header_bytes < IPV4_MIN_HEADER_BYTES {
        return Err(ParseError::InvalidIpv4HeaderLength);
    }
    if ip_header_bytes > ip.len() {
        return Err(ParseError::TruncatedIpv4Header);
    }
    let ip_total_length = read_u16(ip, 2);
    let ip_length = usize::from(ip_total_length);
    if ip_length < ip_header_bytes {
        return Err(ParseError::InvalidIpv4TotalLength);
    }
    // Limit all transport reads to the declared IPv4 packet and exclude frame padding.
    let ip = ip.get(..ip_length).ok_or(ParseError::TruncatedIpv4Packet)?;

    let fragment = read_u16(ip, 6);
    if fragment & 0x8000 != 0 {
        return Err(ParseError::InvalidIpv4Flags);
    }
    if fragment & 0x3fff != 0 {
        return Err(ParseError::Ipv4Fragment);
    }

    let transport = &ip[ip_header_bytes..];
    let (protocol, transport_header_bytes, tcp) = match ip[9] {
        6 => {
            if transport.len() < TCP_MIN_HEADER_BYTES {
                return Err(ParseError::TruncatedTcpHeader);
            }
            let header_bytes = usize::from(transport[12] >> 4) * 4;
            if header_bytes < TCP_MIN_HEADER_BYTES || header_bytes > transport.len() {
                return Err(ParseError::InvalidTcpHeaderLength);
            }
            let metadata = TcpMetadata {
                sequence_number: read_u32(transport, 4),
                acknowledgement_number: read_u32(transport, 8),
                flags: transport[13],
            };
            (TransportProtocol::Tcp, header_bytes, Some(metadata))
        }
        17 => {
            if transport.len() < UDP_HEADER_BYTES {
                return Err(ParseError::TruncatedUdpHeader);
            }
            if usize::from(read_u16(transport, 4)) != transport.len() {
                return Err(ParseError::InvalidUdpLength);
            }
            (TransportProtocol::Udp, UDP_HEADER_BYTES, None)
        }
        _ => return Err(ParseError::UnsupportedProtocol),
    };

    Ok(ParsedPacket {
        captured_at_us: envelope.captured_at_us,
        src_ip: read_u32(ip, 12),
        dst_ip: read_u32(ip, 16),
        src_port: read_u16(transport, 0),
        dst_port: read_u16(transport, 2),
        ip_total_length,
        ip_header_bytes,
        transport_header_bytes,
        protocol,
        tcp,
        payload: &transport[transport_header_bytes..],
    })
}
