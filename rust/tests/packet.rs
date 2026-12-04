use miniips::packet::{PacketEnvelope, PacketLayer, TcpMetadata, TransportProtocol, parse_packet};

// Fixed fixtures shared with the C++ parser tests. Addresses are reserved for documentation.
const TCP_FRAME: [u8; 59] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x2d, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0x3c, 0x60, 0xc0, 0x00, 0x02, 0x01, 0xc6, 0x33,
    0x64, 0x02, 0x30, 0x39, 0x1f, 0x90, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x50, 0x18,
    0x40, 0x00, 0x40, 0x21, 0x00, 0x00, 0x48, 0x45, 0x4c, 0x4c, 0x4f,
];

const UDP_FRAME: [u8; 45] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x1f, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x3c, 0x63, 0xc0, 0x00, 0x02, 0x01, 0xc6, 0x33,
    0x64, 0x02, 0x00, 0x35, 0xd4, 0x31, 0x00, 0x0b, 0xa7, 0xeb, 0x44, 0x4e, 0x53,
];

fn ethernet(bytes: &[u8]) -> PacketEnvelope<'_> {
    PacketEnvelope {
        bytes,
        original_length: u32::try_from(bytes.len()).unwrap(),
        captured_at_us: 1_250_000,
        layer: PacketLayer::Ethernet,
    }
}

fn parse_error(bytes: &[u8]) -> &'static str {
    parse_packet(ethernet(bytes)).unwrap_err().as_str()
}

#[test]
fn decodes_ethernet_tcp_fields_and_borrows_payload() {
    let bytes = TCP_FRAME;
    let packet = parse_packet(ethernet(&bytes)).unwrap();
    assert_eq!(packet.captured_at_us, 1_250_000);
    assert_eq!(packet.src_ip, 0xc000_0201);
    assert_eq!(packet.dst_ip, 0xc633_6402);
    assert_eq!(packet.src_port, 12_345);
    assert_eq!(packet.dst_port, 8080);
    assert_eq!(packet.protocol, TransportProtocol::Tcp);
    assert_eq!(packet.protocol.as_str(), "tcp");
    assert_eq!(packet.ip_total_length, 45);
    assert_eq!(packet.ip_header_bytes, 20);
    assert_eq!(packet.transport_header_bytes, 20);
    assert_eq!(
        packet.tcp,
        Some(TcpMetadata {
            sequence_number: 0x0102_0304,
            acknowledgement_number: 0x0506_0708,
            flags: 0x18,
        })
    );
    assert_eq!(packet.payload, b"HELLO");
    assert_eq!(packet.payload.as_ptr(), bytes[54..].as_ptr());
}

#[test]
fn decodes_ethernet_and_raw_ipv4_udp() {
    let bytes = UDP_FRAME;
    for (input, layer) in [
        (bytes.as_slice(), PacketLayer::Ethernet),
        (&bytes[14..], PacketLayer::Ipv4),
    ] {
        let packet = parse_packet(PacketEnvelope {
            layer,
            ..ethernet(input)
        })
        .unwrap();
        assert_eq!(packet.src_ip, 0xc000_0201);
        assert_eq!(packet.dst_ip, 0xc633_6402);
        assert_eq!(packet.src_port, 53);
        assert_eq!(packet.dst_port, 54_321);
        assert_eq!(packet.protocol, TransportProtocol::Udp);
        assert_eq!(packet.protocol.as_str(), "udp");
        assert_eq!(packet.ip_total_length, 31);
        assert_eq!(packet.ip_header_bytes, 20);
        assert_eq!(packet.transport_header_bytes, 8);
        assert_eq!(packet.tcp, None);
        assert_eq!(packet.payload, b"DNS");
        assert_eq!(packet.payload.as_ptr(), bytes[42..].as_ptr());
    }
}

#[test]
fn skips_ipv4_and_tcp_options_and_excludes_padding() {
    let mut bytes = TCP_FRAME.to_vec();
    bytes.splice(54..54, [1; 4]);
    bytes[46] = 0x61;
    bytes[47] = 0xff;
    bytes.splice(34..34, [1; 4]);
    bytes[14] = 0x46;
    bytes[16..18].copy_from_slice(&53_u16.to_be_bytes());
    bytes[62..64].copy_from_slice(&[0, 0xff]);
    bytes.extend([0xff; 8]);

    let packet = parse_packet(ethernet(&bytes)).unwrap();
    assert_eq!(packet.ip_total_length, 53);
    assert_eq!(packet.ip_header_bytes, 24);
    assert_eq!(packet.transport_header_bytes, 24);
    assert_eq!(packet.src_port, 12_345);
    assert_eq!(packet.dst_port, 8080);
    assert_eq!(packet.tcp.unwrap().flags, 0xff);
    assert_eq!(packet.payload, &[0, 0xff, b'L', b'L', b'O']);
    assert_eq!(packet.payload.as_ptr(), bytes[62..].as_ptr());
}

#[test]
fn accepts_empty_tcp_and_udp_payloads() {
    let mut tcp = TCP_FRAME;
    tcp[16..18].copy_from_slice(&40_u16.to_be_bytes());
    assert!(
        parse_packet(ethernet(&tcp[..54]))
            .unwrap()
            .payload
            .is_empty()
    );

    let mut udp = UDP_FRAME;
    udp[16..18].copy_from_slice(&28_u16.to_be_bytes());
    udp[38..40].copy_from_slice(&8_u16.to_be_bytes());
    assert!(
        parse_packet(ethernet(&udp[..42]))
            .unwrap()
            .payload
            .is_empty()
    );
}

#[test]
fn rejects_every_incomplete_ethernet_prefix() {
    for bytes in [TCP_FRAME.as_slice(), UDP_FRAME.as_slice()] {
        for length in 0..bytes.len() {
            let expected = match length {
                0..14 => "truncated_ethernet",
                14..34 => "truncated_ipv4_header",
                _ => "truncated_ipv4_packet",
            };
            assert_eq!(parse_error(&bytes[..length]), expected, "length {length}");
        }
    }
}

#[test]
fn validates_link_layer_and_capture_length_before_headers() {
    for (layer, original_length, expected) in [
        (PacketLayer::Unsupported, 0, "unsupported_link_layer"),
        (PacketLayer::Ethernet, 0, "invalid_capture_length"),
        (PacketLayer::Ethernet, 2, "truncated_capture"),
        (PacketLayer::Ethernet, 1, "truncated_ethernet"),
        (PacketLayer::Ipv4, 1, "truncated_ipv4_header"),
    ] {
        let result = parse_packet(PacketEnvelope {
            bytes: &[0],
            original_length,
            captured_at_us: 0,
            layer,
        });
        assert_eq!(result.unwrap_err().as_str(), expected);
    }

    let result = parse_packet(PacketEnvelope {
        original_length: 60,
        ..ethernet(&TCP_FRAME)
    });
    assert_eq!(result.unwrap_err().as_str(), "truncated_capture");
}

#[test]
fn rejects_unsupported_ether_types_before_ipv4_validation() {
    for kind in [0x86dd_u16, 0x0806, 0x8100] {
        let mut bytes = TCP_FRAME;
        bytes[12..14].copy_from_slice(&kind.to_be_bytes());
        assert_eq!(parse_error(&bytes[..14]), "unsupported_ether_type");
    }
}

#[test]
fn validates_ipv4_fields_in_order() {
    for (version_ihl, total_length, fragment, protocol, expected) in [
        (0x64, 0_u16, 0xa000_u16, 1, "invalid_ipv4_version"),
        (0x44, 0, 0xa000, 1, "invalid_ipv4_header_length"),
        (0x4f, 0, 0xa000, 1, "truncated_ipv4_header"),
        (0x45, 19, 0xa000, 1, "invalid_ipv4_total_length"),
        (0x45, 65_535, 0xa000, 1, "truncated_ipv4_packet"),
        (0x45, 20, 0xa000, 1, "invalid_ipv4_flags"),
        (0x45, 20, 0x2000, 1, "ipv4_fragment"),
        (0x45, 20, 0x0001, 1, "ipv4_fragment"),
        (0x45, 20, 0x6000, 1, "ipv4_fragment"),
        (0x45, 20, 0x4000, 1, "unsupported_protocol"),
    ] {
        let mut bytes = TCP_FRAME;
        bytes[14] = version_ihl;
        bytes[16..18].copy_from_slice(&total_length.to_be_bytes());
        bytes[20..22].copy_from_slice(&fragment.to_be_bytes());
        bytes[23] = protocol;
        assert_eq!(parse_error(&bytes), expected);
    }
}

#[test]
fn validates_tcp_offset_within_ipv4_total_length() {
    let mut bytes = TCP_FRAME;
    bytes[16..18].copy_from_slice(&39_u16.to_be_bytes());
    assert_eq!(parse_error(&bytes), "truncated_tcp_header");

    for offset in [0x40, 0x70, 0xf0] {
        let mut bytes = TCP_FRAME.to_vec();
        bytes[46] = offset;
        bytes.extend([0; 20]);
        assert_eq!(parse_error(&bytes), "invalid_tcp_header_length");
    }
}

#[test]
fn validates_udp_length_against_ipv4_payload() {
    let mut bytes = UDP_FRAME;
    bytes[16..18].copy_from_slice(&27_u16.to_be_bytes());
    assert_eq!(parse_error(&bytes), "truncated_udp_header");

    for length in [7_u16, 8, 12] {
        let mut bytes = UDP_FRAME.to_vec();
        bytes[38..40].copy_from_slice(&length.to_be_bytes());
        bytes.extend([0; 20]);
        assert_eq!(parse_error(&bytes), "invalid_udp_length");
    }
}
