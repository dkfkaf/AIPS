#pragma once

#include <IpAddress.h>
#include <arpa/inet.h>

#include <cstdint>
#include <string>

namespace miniips::detail {

inline std::string ipv4_text(std::uint32_t address) {
    return pcpp::IPv4Address(htonl(address)).toString();
}

}  // namespace miniips::detail
