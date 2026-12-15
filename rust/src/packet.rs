//! Decodes the IPv4 TCP and UDP headers in a complete capture.

use std::cmp::Ordering;

use etherparse::err::ipv4::{HeaderError, HeaderSliceError};
use etherparse::{
    EtherType, Ethernet2Slice, IpNumber, Ipv4HeaderSlice, TcpHeader, TcpHeaderSlice, UdpHeaderSlice,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketLayer {
    Ethernet,
    Ipv4,
    Unsupported,
}

string_enum! {
    #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
    #[repr(u8)]
    pub enum TransportProtocol {
        Tcp = 6 => "tcp",
        Udp = 17 => "udp",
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

pub(crate) enum PacketShapeError {
    Metadata,
    PayloadLength,
}

impl ParsedPacket<'_> {
    pub(crate) fn validate_shape(&self) -> Result<(), PacketShapeError> {
        let valid_transport = match self.protocol {
            TransportProtocol::Tcp => {
                self.tcp.is_some() && valid_ipv4_or_tcp_header_length(self.transport_header_bytes)
            }
            TransportProtocol::Udp => self.tcp.is_none() && self.transport_header_bytes == 8,
        };
        if self.captured_at_us < 0
            || !valid_ipv4_or_tcp_header_length(self.ip_header_bytes)
            || !valid_transport
        {
            return Err(PacketShapeError::Metadata);
        }

        let headers = self.ip_header_bytes + self.transport_header_bytes;
        if usize::from(self.ip_total_length).checked_sub(headers) != Some(self.payload.len()) {
            return Err(PacketShapeError::PayloadLength);
        }
        Ok(())
    }
}

fn valid_ipv4_or_tcp_header_length(bytes: usize) -> bool {
    (20..=60).contains(&bytes) && bytes.is_multiple_of(4)
}

string_enum! {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum ParseError {
        UnsupportedLinkLayer => "unsupported_link_layer",
        InvalidCaptureLength => "invalid_capture_length",
        TruncatedCapture => "truncated_capture",
        TruncatedEthernet => "truncated_ethernet",
        UnsupportedEtherType => "unsupported_ether_type",
        TruncatedIpv4Header => "truncated_ipv4_header",
        InvalidIpv4Version => "invalid_ipv4_version",
        InvalidIpv4HeaderLength => "invalid_ipv4_header_length",
        InvalidIpv4TotalLength => "invalid_ipv4_total_length",
        TruncatedIpv4Packet => "truncated_ipv4_packet",
        InvalidIpv4Flags => "invalid_ipv4_flags",
        Ipv4Fragment => "ipv4_fragment",
        UnsupportedProtocol => "unsupported_protocol",
        TruncatedTcpHeader => "truncated_tcp_header",
        InvalidTcpHeaderLength => "invalid_tcp_header_length",
        TruncatedUdpHeader => "truncated_udp_header",
        InvalidUdpLength => "invalid_udp_length",
    }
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

    let ip_bytes = if envelope.layer == PacketLayer::Ethernet {
        let frame = Ethernet2Slice::from_slice_without_fcs(frame)
            .map_err(|_| ParseError::TruncatedEthernet)?;
        if frame.ether_type() != EtherType::IPV4 {
            return Err(ParseError::UnsupportedEtherType);
        }
        frame.payload_slice()
    } else {
        frame
    };
    let ip = Ipv4HeaderSlice::from_slice(ip_bytes).map_err(|err| match err {
        HeaderSliceError::Len(_) => ParseError::TruncatedIpv4Header,
        HeaderSliceError::Content(HeaderError::UnexpectedVersion { .. }) => {
            ParseError::InvalidIpv4Version
        }
        HeaderSliceError::Content(HeaderError::HeaderLengthSmallerThanHeader { .. }) => {
            ParseError::InvalidIpv4HeaderLength
        }
    })?;
    let ip_header_bytes = ip.slice().len();
    let ip_total_length = ip.total_len();
    if usize::from(ip_total_length) < ip_header_bytes {
        return Err(ParseError::InvalidIpv4TotalLength);
    }
    // Exclude Ethernet padding before parsing the transport header.
    let transport = ip_bytes
        .get(ip_header_bytes..usize::from(ip_total_length))
        .ok_or(ParseError::TruncatedIpv4Packet)?;
    // etherparse exposes the fragment fields but not the reserved IPv4 flag.
    if ip.slice()[6] & 0x80 != 0 {
        return Err(ParseError::InvalidIpv4Flags);
    }
    if ip.is_fragmenting_payload() {
        return Err(ParseError::Ipv4Fragment);
    }

    let (protocol, src_port, dst_port, transport_header_bytes, tcp) = match ip.protocol() {
        IpNumber::TCP => {
            let header = TcpHeaderSlice::from_slice(transport).map_err(|_| {
                if transport.len() < TcpHeader::MIN_LEN {
                    ParseError::TruncatedTcpHeader
                } else {
                    ParseError::InvalidTcpHeaderLength
                }
            })?;
            let metadata = TcpMetadata {
                sequence_number: header.sequence_number(),
                acknowledgement_number: header.acknowledgment_number(),
                // Flow statistics and logs use the original eight TCP control bits.
                flags: header.slice()[13],
            };
            (
                TransportProtocol::Tcp,
                header.source_port(),
                header.destination_port(),
                header.slice().len(),
                Some(metadata),
            )
        }
        IpNumber::UDP => {
            let header = UdpHeaderSlice::from_slice(transport)
                .map_err(|_| ParseError::TruncatedUdpHeader)?;
            if usize::from(header.length()) != transport.len() {
                return Err(ParseError::InvalidUdpLength);
            }
            (
                TransportProtocol::Udp,
                header.source_port(),
                header.destination_port(),
                header.slice().len(),
                None,
            )
        }
        _ => return Err(ParseError::UnsupportedProtocol),
    };

    Ok(ParsedPacket {
        captured_at_us: envelope.captured_at_us,
        src_ip: u32::from_be_bytes(ip.source()),
        dst_ip: u32::from_be_bytes(ip.destination()),
        src_port,
        dst_port,
        ip_total_length,
        ip_header_bytes,
        transport_header_bytes,
        protocol,
        tcp,
        payload: &transport[transport_header_bytes..],
    })
}
