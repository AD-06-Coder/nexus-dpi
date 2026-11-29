#include "parser/packet_parser.hpp"
#include <algorithm>
#include <cstdio>

namespace nexus {

bool PacketParser::parse(const uint8_t* data, size_t length, uint64_t timestamp_us,
                         uint32_t original_len, ParsedPacket& out) {
    out = ParsedPacket{};
    out.timestamp_us = timestamp_us;
    out.captured_len = static_cast<uint32_t>(length);
    out.original_len = original_len > 0 ? original_len : static_cast<uint32_t>(length);

    if (!data || length == 0) {
        return false;
    }

    size_t offset = 0;
    if (!parseEthernet(data, length, out, offset)) {
        return false;
    }

    out.l3_offset = offset;

    if (out.ether_type == Ether::IPV4) {
        if (!parseIPv4(data, length, out, offset)) {
            return false;
        }
    } else if (out.ether_type == Ether::IPV6) {
        if (!parseIPv6(data, length, out, offset)) {
            return false;
        }
    } else {
        // Valid non-IP L2 frame (e.g. ARP)
        out.valid = true;
        return true;
    }

    size_t ip_end = std::min(length, static_cast<size_t>(out.ip_payload_end));
    if (out.is_fragment) {
        // Non-first fragments do not contain a valid L4 header; keep packet valid at L3
        out.valid = true;
        return true;
    }

    out.l4_offset = offset;
    if (out.protocol == Proto::TCP) {
        if (!parseTCP(data, ip_end, out, offset)) {
            return false;
        }
        out.payload_offset = offset;
        out.payload_length = (offset < ip_end) ? (ip_end - offset) : 0;
    } else if (out.protocol == Proto::UDP) {
        if (!parseUDP(data, ip_end, out, offset)) {
            return false;
        }
        // parseUDP clamps out.ip_payload_end to UDP length if shorter than ip_end
        size_t udp_end = std::min(ip_end, static_cast<size_t>(out.ip_payload_end));
        out.payload_offset = offset;
        out.payload_length = (offset < udp_end) ? (udp_end - offset) : 0;
    } else if (out.protocol == Proto::ICMP || out.protocol == Proto::ICMPV6) {
        out.has_icmp = true;
        out.payload_offset = offset;
        out.payload_length = (offset < ip_end) ? (ip_end - offset) : 0;
    } else {
        out.payload_offset = offset;
        out.payload_length = (offset < ip_end) ? (ip_end - offset) : 0;
    }

    out.valid = true;
    return true;
}

bool PacketParser::parseEthernet(const uint8_t* data, size_t length,
                                 ParsedPacket& out, size_t& offset) {
    constexpr size_t ETH_HDR_LEN = 14;
    if (length < ETH_HDR_LEN) {
        return false;
    }

    std::copy_n(data, 6, out.dst_mac.begin());
    std::copy_n(data + 6, 6, out.src_mac.begin());
    out.ether_type = readU16BE(data + 12);
    offset = ETH_HDR_LEN;

    // Peel up to 2 IEEE 802.1Q / 802.1ad VLAN tags
    for (int tags = 0; tags < 2; ++tags) {
        if (out.ether_type != Ether::VLAN_8021Q && out.ether_type != Ether::VLAN_8021AD) {
            break;
        }
        if (offset + 4 > length) {
            return false;
        }
        out.has_vlan = true;
        out.vlan_id = readU16BE(data + offset) & 0x0FFF;
        out.ether_type = readU16BE(data + offset + 2);
        offset += 4;
    }

    return true;
}

bool PacketParser::parseIPv4(const uint8_t* data, size_t length,
                             ParsedPacket& out, size_t& offset) {
    constexpr size_t MIN_IPV4_LEN = 20;
    if (offset + MIN_IPV4_LEN > length) {
        return false;
    }

    const uint8_t* ip = data + offset;
    uint8_t version = (ip[0] >> 4) & 0x0F;
    uint8_t ihl = ip[0] & 0x0F;
    if (version != 4 || ihl < 5) {
        return false;
    }

    size_t ip_header_len = static_cast<size_t>(ihl) * 4;
    if (offset + ip_header_len > length) {
        return false;
    }

    uint16_t total_length = readU16BE(ip + 2);
    if (total_length < ip_header_len) {
        return false;
    }

    size_t declared_end = offset + total_length;
    if (declared_end > length) {
        // Truncated capture (snaplen) or malformed length; do not read past captured bytes
        declared_end = length;
    }

    uint16_t flags_frag = readU16BE(ip + 6);
    uint16_t frag_offset = flags_frag & 0x1FFF;
    bool more_fragments = (flags_frag & 0x2000) != 0;

    out.has_ip = true;
    out.ip_version = 4;
    out.ttl = ip[8];
    out.protocol = ip[9];
    out.src_ip = IpAddress::fromIPv4NetworkBytes(ip + 12);
    out.dst_ip = IpAddress::fromIPv4NetworkBytes(ip + 16);
    out.is_fragment = (frag_offset > 0) || more_fragments;
    out.ip_payload_end = static_cast<uint16_t>(std::min<size_t>(declared_end, 65535));

    // Only skip L4 if this is a non-first fragment (frag_offset > 0)
    if (frag_offset == 0) {
        out.is_fragment = false;
    }

    offset += ip_header_len;
    return true;
}

bool PacketParser::parseIPv6(const uint8_t* data, size_t length,
                             ParsedPacket& out, size_t& offset) {
    constexpr size_t IPV6_HDR_LEN = 40;
    if (offset + IPV6_HDR_LEN > length) {
        return false;
    }

    const uint8_t* ip6 = data + offset;
    uint8_t version = (ip6[0] >> 4) & 0x0F;
    if (version != 6) {
        return false;
    }

    uint16_t payload_len = readU16BE(ip6 + 4);
    uint8_t next_hdr = ip6[6];
    uint8_t hop_limit = ip6[7];

    size_t declared_end = std::min(length, offset + IPV6_HDR_LEN + static_cast<size_t>(payload_len));

    out.has_ip = true;
    out.ip_version = 6;
    out.ttl = hop_limit;
    out.src_ip = IpAddress::fromIPv6NetworkBytes(ip6 + 8);
    out.dst_ip = IpAddress::fromIPv6NetworkBytes(ip6 + 24);
    out.ip_payload_end = static_cast<uint16_t>(std::min<size_t>(declared_end, 65535));

    offset += IPV6_HDR_LEN;

    // Walk standard IPv6 extension headers with strict bounds & hop limit
    for (int ext_hops = 0; ext_hops < 8; ++ext_hops) {
        if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) {
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            if (offset + 2 > declared_end) return false;
            uint8_t hdr_next = data[offset];
            size_t ext_len = (static_cast<size_t>(data[offset + 1]) + 1) * 8;
            if (offset + ext_len > declared_end) return false;
            next_hdr = hdr_next;
            offset += ext_len;
        } else if (next_hdr == 44) {
            // Fragment header (8 bytes)
            if (offset + 8 > declared_end) return false;
            uint8_t hdr_next = data[offset];
            uint16_t frag_off_m = readU16BE(data + offset + 2);
            uint16_t frag_offset = (frag_off_m >> 3) & 0x1FFF;
            if (frag_offset > 0) {
                out.is_fragment = true;
            }
            next_hdr = hdr_next;
            offset += 8;
            if (out.is_fragment) break;
        } else {
            break;
        }
    }

    out.protocol = next_hdr;
    return true;
}

bool PacketParser::parseTCP(const uint8_t* data, size_t ip_end,
                            ParsedPacket& out, size_t& offset) {
    constexpr size_t MIN_TCP_LEN = 20;
    if (offset + MIN_TCP_LEN > ip_end) {
        return false;
    }

    const uint8_t* tcp = data + offset;
    uint8_t data_offset = (tcp[12] >> 4) & 0x0F;
    if (data_offset < 5) {
        return false;
    }

    size_t tcp_header_len = static_cast<size_t>(data_offset) * 4;
    if (offset + tcp_header_len > ip_end) {
        return false;
    }

    out.has_tcp = true;
    out.src_port = readU16BE(tcp);
    out.dst_port = readU16BE(tcp + 2);
    out.tcp_seq = readU32BE(tcp + 4);
    out.tcp_ack = readU32BE(tcp + 8);
    out.tcp_flags = tcp[13];
    out.tcp_window = readU16BE(tcp + 14);

    offset += tcp_header_len;
    return true;
}

bool PacketParser::parseUDP(const uint8_t* data, size_t ip_end,
                            ParsedPacket& out, size_t& offset) {
    constexpr size_t UDP_HDR_LEN = 8;
    if (offset + UDP_HDR_LEN > ip_end) {
        return false;
    }

    const uint8_t* udp = data + offset;
    uint16_t udp_len = readU16BE(udp + 4);
    if (udp_len < UDP_HDR_LEN) {
        return false;
    }

    size_t udp_end = std::min(ip_end, offset + static_cast<size_t>(udp_len));
    out.has_udp = true;
    out.src_port = readU16BE(udp);
    out.dst_port = readU16BE(udp + 2);
    out.ip_payload_end = static_cast<uint16_t>(std::min<size_t>(udp_end, 65535));

    offset += UDP_HDR_LEN;
    return true;
}

std::string PacketParser::macToString(const std::array<uint8_t, 6>& mac) {
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return std::string(buf);
}

std::string PacketParser::protocolToString(uint8_t protocol) {
    switch (protocol) {
        case Proto::ICMP: return "ICMP";
        case Proto::TCP: return "TCP";
        case Proto::UDP: return "UDP";
        case Proto::ICMPV6: return "ICMPv6";
        default: return "Proto(" + std::to_string(protocol) + ")";
    }
}

std::string PacketParser::tcpFlagsToString(uint8_t flags) {
    std::string res;
    if (flags & TcpFlag::SYN) res += "SYN ";
    if (flags & TcpFlag::ACK) res += "ACK ";
    if (flags & TcpFlag::FIN) res += "FIN ";
    if (flags & TcpFlag::RST) res += "RST ";
    if (flags & TcpFlag::PSH) res += "PSH ";
    if (flags & TcpFlag::URG) res += "URG ";
    if (!res.empty()) res.pop_back();
    return res.empty() ? "NONE" : res;
}

}  // namespace nexus
