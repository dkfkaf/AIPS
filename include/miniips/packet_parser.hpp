#pragma once

#include <cstdint>
#include <string_view>
#include <variant>

#include "miniips/packet.hpp"

namespace miniips {

enum class ParseError : std::uint8_t {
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
    InvalidUdpLength
};

using ParseResult = std::variant<ParsedPacket, ParseError>;

// Uses Packet++ for Ethernet/IPv4/TCP or UDP without retaining or copying the input.
// Malformed/unsupported packets produce a reason, never a partial successful packet.
// Unexpected decoder or allocation failures propagate to capture processing.
ParseResult parse_packet(const PacketEnvelope& envelope);
std::string_view parse_error_name(ParseError error) noexcept;

}  // namespace miniips
