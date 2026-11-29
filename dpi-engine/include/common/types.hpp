#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace nexus {

// ============================================================================
// IP Address (supports both IPv4 and IPv6)
// ============================================================================
struct IpAddress {
    bool is_v6 = false;
    std::array<uint8_t, 16> bytes{};  // For IPv4, bytes[0..3] hold network-order octets

    static IpAddress fromIPv4HostOrder(uint32_t host_ip);
    static IpAddress fromIPv4NetworkBytes(const uint8_t* data);
    static IpAddress fromIPv6NetworkBytes(const uint8_t* data);
    static std::optional<IpAddress> fromString(const std::string& text);

    uint32_t toIPv4HostOrder() const;
    std::string toString() const;
    bool isZero() const;

    bool operator==(const IpAddress& other) const;
    bool operator!=(const IpAddress& other) const { return !(*this == other); }
    bool operator<(const IpAddress& other) const;
};

struct IpAddressHash {
    size_t operator()(const IpAddress& ip) const noexcept;
};

// ============================================================================
// Endpoint & Canonical Bidirectional Five-Tuple
// ============================================================================
struct Endpoint {
    IpAddress ip;
    uint16_t port = 0;

    bool operator==(const Endpoint& other) const {
        return port == other.port && ip == other.ip;
    }
    bool operator<(const Endpoint& other) const {
        if (ip != other.ip) return ip < other.ip;
        return port < other.port;
    }
};

enum class FlowDirection : uint8_t {
    CLIENT_TO_SERVER = 0,
    SERVER_TO_CLIENT = 1
};

struct CanonicalFlowKey {
    Endpoint endpoint_a;  // Always <= endpoint_b
    Endpoint endpoint_b;
    uint8_t protocol = 0;  // 6=TCP, 17=UDP, 1=ICMP, 58=ICMPv6

    static CanonicalFlowKey fromEndpoints(const IpAddress& src_ip, uint16_t src_port,
                                          const IpAddress& dst_ip, uint16_t dst_port,
                                          uint8_t proto);

    bool operator==(const CanonicalFlowKey& other) const {
        return protocol == other.protocol &&
               endpoint_a == other.endpoint_a &&
               endpoint_b == other.endpoint_b;
    }

    // Returns true if (src_ip, src_port) corresponds to endpoint_a
    bool isForwardDirection(const IpAddress& src_ip, uint16_t src_port) const {
        return src_port == endpoint_a.port && src_ip == endpoint_a.ip;
    }
};

struct CanonicalFlowKeyHash {
    size_t operator()(const CanonicalFlowKey& key) const noexcept;
    // Secondary independent hash for multi-tier LB -> Worker routing (avoids modulo correlation)
    static uint64_t mixHash(uint64_t h) noexcept;
};

// ============================================================================
// Classification Types
// ============================================================================
enum class AppType : uint8_t {
    UNKNOWN = 0,
    ENCRYPTED_UNCLASSIFIED,
    HTTP,
    HTTPS,
    TLS,
    DNS,
    DNS_OVER_TLS,
    QUIC,
    SSH,
    ICMP,
    // Specific applications
    GOOGLE,
    YOUTUBE,
    FACEBOOK,
    INSTAGRAM,
    WHATSAPP,
    TWITTER,
    NETFLIX,
    AMAZON,
    MICROSOFT,
    APPLE,
    TELEGRAM,
    TIKTOK,
    SPOTIFY,
    ZOOM,
    DISCORD,
    GITHUB,
    CLOUDFLARE,
    APP_COUNT
};

enum class ClassificationMethod : uint8_t {
    NONE = 0,
    TLS_SNI,
    HTTP_HOST,
    DNS_QUERY,
    QUIC_HEADER,
    PORT_FALLBACK,
    PROTOCOL_HEADER
};

enum class ClassificationConfidence : uint8_t {
    NONE = 0,
    LOW,
    MEDIUM,
    HIGH
};

std::string appTypeToString(AppType type);
std::optional<AppType> appTypeFromString(const std::string& name);
std::string classificationMethodToString(ClassificationMethod method);
std::string classificationConfidenceToString(ClassificationConfidence conf);

// ============================================================================
// Connection & Packet Action
// ============================================================================
enum class ConnectionState : uint8_t {
    NEW = 0,
    SYN_SENT,
    ESTABLISHED,
    CLASSIFIED,
    BLOCKED,
    CLOSED
};

std::string connectionStateToString(ConnectionState state);

enum class PacketAction : uint8_t {
    ALLOW = 0,
    BLOCK = 1
};

// ============================================================================
// Parsed Packet Metadata (Self-contained, offset-based, no raw pointers)
// ============================================================================
struct ParsedPacket {
    uint64_t timestamp_us = 0;
    uint32_t captured_len = 0;
    uint32_t original_len = 0;

    // L2
    std::array<uint8_t, 6> src_mac{};
    std::array<uint8_t, 6> dst_mac{};
    uint16_t ether_type = 0;
    bool has_vlan = false;
    uint16_t vlan_id = 0;

    // L3
    bool has_ip = false;
    uint8_t ip_version = 0;
    IpAddress src_ip;
    IpAddress dst_ip;
    uint8_t protocol = 0;
    uint8_t ttl = 0;
    bool is_fragment = false;
    uint16_t ip_payload_end = 0;  // Clamped end offset inside raw buffer

    // L4
    bool has_tcp = false;
    bool has_udp = false;
    bool has_icmp = false;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t tcp_flags = 0;
    uint32_t tcp_seq = 0;
    uint32_t tcp_ack = 0;
    uint16_t tcp_window = 0;

    // Payload slice inside raw packet buffer
    size_t l3_offset = 0;
    size_t l4_offset = 0;
    size_t payload_offset = 0;
    size_t payload_length = 0;

    bool valid = false;
};

struct PacketJob {
    uint64_t packet_id = 0;
    ParsedPacket parsed;
    CanonicalFlowKey flow_key;
    std::vector<uint8_t> raw_data;

    const uint8_t* payloadPtr() const {
        if (parsed.payload_length == 0 || parsed.payload_offset >= raw_data.size()) {
            return nullptr;
        }
        return raw_data.data() + parsed.payload_offset;
    }
};

// ============================================================================
// TCP Constants
// ============================================================================
namespace TcpFlag {
    constexpr uint8_t FIN = 0x01;
    constexpr uint8_t SYN = 0x02;
    constexpr uint8_t RST = 0x04;
    constexpr uint8_t PSH = 0x08;
    constexpr uint8_t ACK = 0x10;
    constexpr uint8_t URG = 0x20;
}

namespace Proto {
    constexpr uint8_t ICMP = 1;
    constexpr uint8_t TCP = 6;
    constexpr uint8_t UDP = 17;
    constexpr uint8_t ICMPV6 = 58;
}

namespace Ether {
    constexpr uint16_t IPV4 = 0x0800;
    constexpr uint16_t VLAN_8021Q = 0x8100;
    constexpr uint16_t VLAN_8021AD = 0x88A8;
    constexpr uint16_t ARP = 0x0806;
    constexpr uint16_t IPV6 = 0x86DD;
}

}  // namespace nexus
