#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <variant>

#include "fixtures/packet_fixtures.hpp"
#include "miniips/packet_parser.hpp"

namespace miniips {
namespace {

TEST(PcapPlusPlusParser, PreservesNormalizedTcpFieldsWithPaddingAndOptions) {
    auto bytes = test::tcp_packet();
    bytes.insert(bytes.begin() + 54, 4, std::byte{1});
    bytes[17] = std::byte{49};
    bytes[46] = std::byte{0x60};
    bytes[47] = std::byte{0xFF};
    bytes.insert(bytes.end(), 8, std::byte{0xFF});
    const auto original = bytes;

    const auto result = parse_packet(
        {bytes, static_cast<std::uint32_t>(bytes.size()), std::chrono::microseconds{1923456}});
    const auto* packet = std::get_if<ParsedPacket>(&result);
    ASSERT_NE(packet, nullptr);
    EXPECT_EQ(packet->captured_at.count(), 1923456);
    EXPECT_EQ(packet->src_ip, 0xC0000201U);
    EXPECT_EQ(packet->dst_ip, 0xC6336402U);
    EXPECT_EQ(packet->src_port, 12345);
    EXPECT_EQ(packet->dst_port, 8080);
    EXPECT_EQ(packet->protocol, TransportProtocol::Tcp);
    EXPECT_EQ(packet->ip_total_length, 49);
    EXPECT_EQ(packet->ip_header_bytes, 20);
    EXPECT_EQ(packet->transport_header_bytes, 24);
    ASSERT_TRUE(packet->tcp.has_value());
    EXPECT_EQ(packet->tcp->sequence_number, 0x01020304U);
    EXPECT_EQ(packet->tcp->acknowledgement_number, 0x05060708U);
    EXPECT_EQ(packet->tcp->flags, 0xFFU);
    EXPECT_EQ(packet->payload.size(), 5);
    EXPECT_EQ(packet->payload.data(), bytes.data() + 58);
    EXPECT_EQ(bytes, original);
}

TEST(PcapPlusPlusParser, DecodesUdpFromRawIpv4) {
    const auto bytes = test::udp_packet();
    const auto ip = std::span{bytes}.subspan(14);
    const auto result =
        parse_packet({ip, static_cast<std::uint32_t>(ip.size()), {}, PacketLayer::Ipv4});
    const auto* packet = std::get_if<ParsedPacket>(&result);
    ASSERT_NE(packet, nullptr);
    EXPECT_EQ(packet->src_ip, 0xC0000201U);
    EXPECT_EQ(packet->dst_ip, 0xC6336402U);
    EXPECT_EQ(packet->src_port, 53);
    EXPECT_EQ(packet->dst_port, 54321);
    EXPECT_EQ(packet->protocol, TransportProtocol::Udp);
    EXPECT_EQ(packet->ip_total_length, 31);
    EXPECT_EQ(packet->ip_header_bytes, 20);
    EXPECT_EQ(packet->transport_header_bytes, 8);
    EXPECT_FALSE(packet->tcp.has_value());
    EXPECT_EQ(packet->payload.size(), 3);
    EXPECT_EQ(packet->payload.data(), ip.data() + 28);
}

TEST(PcapPlusPlusParser, PreservesIpv4OptionsAndEmptyTcpPayload) {
    auto bytes = test::tcp_packet();
    bytes.resize(54);
    bytes.insert(bytes.begin() + 34, 4, std::byte{1});
    bytes[14] = std::byte{0x46};
    bytes[17] = std::byte{44};
    const auto result = parse_packet({bytes, static_cast<std::uint32_t>(bytes.size())});
    const auto* packet = std::get_if<ParsedPacket>(&result);
    ASSERT_NE(packet, nullptr);
    EXPECT_EQ(packet->src_port, 12345);
    EXPECT_EQ(packet->dst_port, 8080);
    EXPECT_EQ(packet->ip_total_length, 44);
    EXPECT_EQ(packet->ip_header_bytes, 24);
    EXPECT_EQ(packet->transport_header_bytes, 20);
    EXPECT_TRUE(packet->payload.empty());
}

}  // namespace
}  // namespace miniips
