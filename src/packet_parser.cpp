#include "miniips/packet_parser.hpp"

#include <IPv4Layer.h>
#include <Packet.h>
#include <RawPacket.h>
#include <TcpLayer.h>
#include <UdpLayer.h>
#include <arpa/inet.h>

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <span>
#include <stdexcept>

namespace miniips {
namespace {

constexpr std::size_t ETHERNET_HEADER_BYTES = 14;
constexpr std::size_t IPV4_MIN_HEADER_BYTES = 20;
constexpr std::size_t UDP_HEADER_BYTES = 8;

struct PacketLayout {
    std::span<const std::byte> ip;
    std::size_t ip_header_bytes;
    TransportProtocol protocol;
};

// Callers establish the full header bounds before using these fixed field offsets.
std::uint16_t read_u16(std::span<const std::byte> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>((std::to_integer<std::uint32_t>(bytes[offset]) << 8U) |
                                      std::to_integer<std::uint32_t>(bytes[offset + 1]));
}

std::variant<PacketLayout, ParseError> validate_packet_layout(
    const PacketEnvelope& envelope) noexcept {
    if (envelope.layer != PacketLayer::Ethernet && envelope.layer != PacketLayer::Ipv4) {
        return ParseError::UnsupportedLinkLayer;
    }
    const auto frame = envelope.bytes;
    if (frame.size() > envelope.original_length) {
        return ParseError::InvalidCaptureLength;
    }
    if (frame.size() < envelope.original_length) {
        return ParseError::TruncatedCapture;
    }
    auto ip = frame;
    if (envelope.layer == PacketLayer::Ethernet) {
        if (frame.size() < ETHERNET_HEADER_BYTES) {
            return ParseError::TruncatedEthernet;
        }
        if (read_u16(frame, 12) != 0x0800) {
            return ParseError::UnsupportedEtherType;
        }
        ip = frame.subspan(ETHERNET_HEADER_BYTES);
    }
    if (ip.size() < IPV4_MIN_HEADER_BYTES) {
        return ParseError::TruncatedIpv4Header;
    }
    const auto version_ihl = std::to_integer<unsigned int>(ip[0]);
    if ((version_ihl >> 4U) != 4) {
        return ParseError::InvalidIpv4Version;
    }
    const std::size_t ip_header_bytes = static_cast<std::size_t>(version_ihl & 0x0FU) * 4U;
    if (ip_header_bytes < IPV4_MIN_HEADER_BYTES) {
        return ParseError::InvalidIpv4HeaderLength;
    }
    if (ip_header_bytes > ip.size()) {
        return ParseError::TruncatedIpv4Header;
    }
    const auto ip_total_length = read_u16(ip, 2);
    if (ip_total_length < ip_header_bytes) {
        return ParseError::InvalidIpv4TotalLength;
    }
    if (ip_total_length > ip.size()) {
        return ParseError::TruncatedIpv4Packet;
    }
    ip = ip.first(ip_total_length);

    const auto fragment = read_u16(ip, 6);
    if ((fragment & 0x8000U) != 0) {
        return ParseError::InvalidIpv4Flags;
    }
    if ((fragment & 0x3FFFU) != 0) {
        return ParseError::Ipv4Fragment;
    }
    const auto protocol = std::to_integer<std::uint8_t>(ip[9]);
    if (protocol != 6 && protocol != 17) {
        return ParseError::UnsupportedProtocol;
    }

    const auto transport = ip.subspan(ip_header_bytes);
    if (protocol == static_cast<std::uint8_t>(TransportProtocol::Tcp)) {
        if (transport.size() < sizeof(pcpp::tcphdr)) {
            return ParseError::TruncatedTcpHeader;
        }
        const auto* data = reinterpret_cast<const std::uint8_t*>(transport.data());
        if (!pcpp::TcpLayer::isDataValid(data, transport.size())) {
            return ParseError::InvalidTcpHeaderLength;
        }
        return PacketLayout{ip, ip_header_bytes, TransportProtocol::Tcp};
    }
    if (transport.size() < UDP_HEADER_BYTES) {
        return ParseError::TruncatedUdpHeader;
    }
    const auto udp_length = read_u16(transport, 4);
    if (udp_length < UDP_HEADER_BYTES || udp_length != transport.size()) {
        return ParseError::InvalidUdpLength;
    }
    return PacketLayout{ip, ip_header_bytes, TransportProtocol::Udp};
}

std::uint8_t tcp_flags(const pcpp::tcphdr& header) noexcept {
    return static_cast<std::uint8_t>(header.finFlag | (header.synFlag << 1U) |
                                     (header.rstFlag << 2U) | (header.pshFlag << 3U) |
                                     (header.ackFlag << 4U) | (header.urgFlag << 5U) |
                                     (header.eceFlag << 6U) | (header.cwrFlag << 7U));
}

}  // namespace

ParseResult parse_packet(const PacketEnvelope& envelope) {
    const auto validated = validate_packet_layout(envelope);
    const auto* layout = std::get_if<PacketLayout>(&validated);
    if (!layout) return std::get<ParseError>(validated);

    // IPv4 total length bounds the borrowed view. Packet++ decodes through transport only.
    pcpp::RawPacket raw(reinterpret_cast<const std::uint8_t*>(layout->ip.data()),
                        static_cast<int>(layout->ip.size()), timespec{}, false, pcpp::LINKTYPE_RAW);
    const bool is_tcp = layout->protocol == TransportProtocol::Tcp;
    pcpp::Packet decoded(&raw, false, is_tcp ? pcpp::TCP : pcpp::UDP);
    const auto* ip = decoded.getLayerOfType<pcpp::IPv4Layer>();
    if (!ip || ip->getHeaderLen() != layout->ip_header_bytes) {
        throw std::runtime_error("PcapPlusPlus failed to decode the validated IPv4 header.");
    }

    ParsedPacket packet;
    packet.captured_at = envelope.captured_at;
    packet.src_ip = ntohl(ip->getSrcIPv4Address().toInt());
    packet.dst_ip = ntohl(ip->getDstIPv4Address().toInt());
    packet.ip_total_length = static_cast<std::uint16_t>(layout->ip.size());
    packet.ip_header_bytes = layout->ip_header_bytes;
    packet.protocol = layout->protocol;
    if (is_tcp) {
        const auto* tcp = decoded.getLayerOfType<pcpp::TcpLayer>();
        if (!tcp) {
            throw std::runtime_error("PcapPlusPlus failed to decode the validated TCP header.");
        }
        packet.transport_header_bytes = tcp->getHeaderLen();
        packet.src_port = tcp->getSrcPort();
        packet.dst_port = tcp->getDstPort();
        const auto* header = tcp->getTcpHeader();
        packet.tcp = TcpMetadata{ntohl(header->sequenceNumber), ntohl(header->ackNumber),
                                 tcp_flags(*header)};
    } else {
        const auto* udp = decoded.getLayerOfType<pcpp::UdpLayer>();
        if (!udp || udp->getHeaderLen() != UDP_HEADER_BYTES) {
            throw std::runtime_error("PcapPlusPlus failed to decode the validated UDP header.");
        }
        packet.transport_header_bytes = UDP_HEADER_BYTES;
        packet.src_port = udp->getSrcPort();
        packet.dst_port = udp->getDstPort();
    }
    packet.payload = layout->ip.subspan(packet.ip_header_bytes + packet.transport_header_bytes);
    return packet;
}

std::string_view parse_error_name(ParseError error) noexcept {
    switch (error) {
        case ParseError::UnsupportedLinkLayer:
            return "unsupported_link_layer";
        case ParseError::InvalidCaptureLength:
            return "invalid_capture_length";
        case ParseError::TruncatedCapture:
            return "truncated_capture";
        case ParseError::TruncatedEthernet:
            return "truncated_ethernet";
        case ParseError::UnsupportedEtherType:
            return "unsupported_ether_type";
        case ParseError::TruncatedIpv4Header:
            return "truncated_ipv4_header";
        case ParseError::InvalidIpv4Version:
            return "invalid_ipv4_version";
        case ParseError::InvalidIpv4HeaderLength:
            return "invalid_ipv4_header_length";
        case ParseError::InvalidIpv4TotalLength:
            return "invalid_ipv4_total_length";
        case ParseError::TruncatedIpv4Packet:
            return "truncated_ipv4_packet";
        case ParseError::InvalidIpv4Flags:
            return "invalid_ipv4_flags";
        case ParseError::Ipv4Fragment:
            return "ipv4_fragment";
        case ParseError::UnsupportedProtocol:
            return "unsupported_protocol";
        case ParseError::TruncatedTcpHeader:
            return "truncated_tcp_header";
        case ParseError::InvalidTcpHeaderLength:
            return "invalid_tcp_header_length";
        case ParseError::TruncatedUdpHeader:
            return "truncated_udp_header";
        case ParseError::InvalidUdpLength:
            return "invalid_udp_length";
    }
    return "unknown_parse_error";
}

}  // namespace miniips
