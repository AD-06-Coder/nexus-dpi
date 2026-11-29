#pragma once

#include "common/types.hpp"
#include <cstddef>
#include <cstdint>
#include <string>

namespace nexus {

class PacketParser {
public:
    // Parses an Ethernet frame into ParsedPacket with strict bounds checking.
    static bool parse(const uint8_t* data, size_t length, uint64_t timestamp_us,
                      uint32_t original_len, ParsedPacket& out);

    static std::string macToString(const std::array<uint8_t, 6>& mac);
    static std::string protocolToString(uint8_t protocol);
    static std::string tcpFlagsToString(uint8_t flags);

private:
    static bool parseEthernet(const uint8_t* data, size_t length, ParsedPacket& out, size_t& offset);
    static bool parseIPv4(const uint8_t* data, size_t length, ParsedPacket& out, size_t& offset);
    static bool parseIPv6(const uint8_t* data, size_t length, ParsedPacket& out, size_t& offset);
    static bool parseTCP(const uint8_t* data, size_t ip_end, ParsedPacket& out, size_t& offset);
    static bool parseUDP(const uint8_t* data, size_t ip_end, ParsedPacket& out, size_t& offset);

    static uint16_t readU16BE(const uint8_t* p) {
        return (static_cast<uint16_t>(p[0]) << 8) | p[1];
    }
    static uint32_t readU32BE(const uint8_t* p) {
        return (static_cast<uint32_t>(p[0]) << 24) |
               (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) |
               p[3];
    }
};

}  // namespace nexus
