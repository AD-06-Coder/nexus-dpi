#include "common/types.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <iomanip>
#include <sstream>

namespace nexus {

IpAddress IpAddress::fromIPv4HostOrder(uint32_t host_ip) {
    IpAddress ip;
    ip.is_v6 = false;
    ip.bytes[0] = static_cast<uint8_t>((host_ip >> 0) & 0xFF);
    ip.bytes[1] = static_cast<uint8_t>((host_ip >> 8) & 0xFF);
    ip.bytes[2] = static_cast<uint8_t>((host_ip >> 16) & 0xFF);
    ip.bytes[3] = static_cast<uint8_t>((host_ip >> 24) & 0xFF);
    return ip;
}

IpAddress IpAddress::fromIPv4NetworkBytes(const uint8_t* data) {
    IpAddress ip;
    ip.is_v6 = false;
    std::memcpy(ip.bytes.data(), data, 4);
    return ip;
}

IpAddress IpAddress::fromIPv6NetworkBytes(const uint8_t* data) {
    IpAddress ip;
    ip.is_v6 = true;
    std::memcpy(ip.bytes.data(), data, 16);
    return ip;
}

static bool parseIPv4Strict(const std::string& text, IpAddress& out) {
    if (text.empty() || text.size() > 15) return false;
    uint32_t octets[4]{};
    int idx = 0;
    int digits = 0;
    uint32_t val = 0;

    for (char c : text) {
        if (c == '.') {
            if (digits == 0 || idx >= 3 || val > 255) return false;
            octets[idx++] = val;
            val = 0;
            digits = 0;
        } else if (c >= '0' && c <= '9') {
            if (digits > 0 && val == 0) return false;  // Reject leading zero like "01"
            val = val * 10 + static_cast<uint32_t>(c - '0');
            if (++digits > 3 || val > 255) return false;
        } else {
            return false;
        }
    }
    if (digits == 0 || idx != 3 || val > 255) return false;
    octets[3] = val;

    out = IpAddress{};
    out.is_v6 = false;
    for (int i = 0; i < 4; ++i) {
        out.bytes[static_cast<size_t>(i)] = static_cast<uint8_t>(octets[i]);
    }
    return true;
}

static bool parseIPv6Strict(const std::string& text, IpAddress& out) {
    if (text.size() < 2 || text.size() > 45) return false;
    std::array<uint16_t, 8> groups{};
    int double_colon_pos = -1;
    size_t i = 0;
    int group_count = 0;

    if (text[0] == ':') {
        if (text.size() < 2 || text[1] != ':') return false;
        double_colon_pos = 0;
        i = 2;
    }

    std::array<uint16_t, 8> tail_groups{};
    int tail_count = 0;

    while (i < text.size()) {
        if (text[i] == ':') {
            if (double_colon_pos != -1) return false;
            double_colon_pos = group_count;
            ++i;
            continue;
        }

        // Parse hex group up to 4 digits
        uint32_t val = 0;
        int hex_digits = 0;
        size_t start = i;
        while (i < text.size() && std::isxdigit(static_cast<unsigned char>(text[i]))) {
            char c = static_cast<char>(std::tolower(static_cast<unsigned char>(text[i])));
            uint32_t d = (c >= '0' && c <= '9') ? (c - '0') : (10 + c - 'a');
            val = (val << 4) | d;
            if (++hex_digits > 4) return false;
            ++i;
        }
        if (hex_digits == 0) return false;

        // Handle embedded IPv4 suffix (e.g., ::ffff:192.0.2.1)
        if (i < text.size() && text[i] == '.') {
            IpAddress v4;
            if (!parseIPv4Strict(text.substr(start), v4)) return false;
            uint16_t hi = (static_cast<uint16_t>(v4.bytes[0]) << 8) | v4.bytes[1];
            uint16_t lo = (static_cast<uint16_t>(v4.bytes[2]) << 8) | v4.bytes[3];
            if (double_colon_pos == -1) {
                if (group_count + 2 > 8) return false;
                groups[group_count++] = hi;
                groups[group_count++] = lo;
            } else {
                if (group_count + tail_count + 2 > 7) return false;
                tail_groups[tail_count++] = hi;
                tail_groups[tail_count++] = lo;
            }
            i = text.size();
            break;
        }

        if (double_colon_pos == -1) {
            if (group_count >= 8) return false;
            groups[group_count++] = static_cast<uint16_t>(val);
        } else {
            if (group_count + tail_count >= 7) return false;
            tail_groups[tail_count++] = static_cast<uint16_t>(val);
        }

        if (i < text.size()) {
            if (text[i] != ':') return false;
            ++i;
            if (i < text.size() && text[i] == ':') {
                if (double_colon_pos != -1) return false;
                double_colon_pos = group_count;
                ++i;
            } else if (i == text.size()) {
                return false;  // Trailing single ':'
            }
        }
    }

    if (double_colon_pos == -1) {
        if (group_count != 8) return false;
    } else {
        int zeros = 8 - group_count - tail_count;
        if (zeros < 1) return false;
        for (int k = 0; k < tail_count; ++k) {
            groups[group_count + zeros + k] = tail_groups[k];
        }
    }

    out = IpAddress{};
    out.is_v6 = true;
    for (int g = 0; g < 8; ++g) {
        out.bytes[static_cast<size_t>(g * 2)] = static_cast<uint8_t>((groups[g] >> 8) & 0xFF);
        out.bytes[static_cast<size_t>(g * 2 + 1)] = static_cast<uint8_t>(groups[g] & 0xFF);
    }
    return true;
}

std::optional<IpAddress> IpAddress::fromString(const std::string& text) {
    IpAddress ip;
    if (text.find(':') != std::string::npos) {
        if (parseIPv6Strict(text, ip)) return ip;
        return std::nullopt;
    }
    if (parseIPv4Strict(text, ip)) return ip;
    return std::nullopt;
}

uint32_t IpAddress::toIPv4HostOrder() const {
    return static_cast<uint32_t>(bytes[0]) |
           (static_cast<uint32_t>(bytes[1]) << 8) |
           (static_cast<uint32_t>(bytes[2]) << 16) |
           (static_cast<uint32_t>(bytes[3]) << 24);
}

std::string IpAddress::toString() const {
    if (!is_v6) {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                      bytes[0], bytes[1], bytes[2], bytes[3]);
        return std::string(buf);
    }

    std::array<uint16_t, 8> groups{};
    for (int i = 0; i < 8; ++i) {
        groups[i] = (static_cast<uint16_t>(bytes[static_cast<size_t>(i * 2)]) << 8) |
                    bytes[static_cast<size_t>(i * 2 + 1)];
    }

    // Find longest run of zeros for :: compression (RFC 5952)
    int best_start = -1;
    int best_len = 0;
    int cur_start = -1;
    int cur_len = 0;
    for (int i = 0; i < 8; ++i) {
        if (groups[i] == 0) {
            if (cur_start == -1) cur_start = i;
            ++cur_len;
            if (cur_len > best_len) {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_start = -1;
            cur_len = 0;
        }
    }
    if (best_len < 2) best_start = -1;

    std::ostringstream ss;
    ss << std::hex;
    for (int i = 0; i < 8; ++i) {
        if (i == best_start) {
            ss << "::";
            i += best_len - 1;
            continue;
        }
        if (i > 0 && !(best_start != -1 && i == best_start + best_len)) {
            ss << ":";
        }
        ss << groups[i];
    }
    return ss.str();
}

bool IpAddress::isZero() const {
    size_t len = is_v6 ? 16 : 4;
    for (size_t i = 0; i < len; ++i) {
        if (bytes[i] != 0) return false;
    }
    return true;
}

bool IpAddress::operator==(const IpAddress& other) const {
    if (is_v6 != other.is_v6) return false;
    size_t len = is_v6 ? 16 : 4;
    return std::memcmp(bytes.data(), other.bytes.data(), len) == 0;
}

bool IpAddress::operator<(const IpAddress& other) const {
    if (is_v6 != other.is_v6) return !is_v6;
    size_t len = is_v6 ? 16 : 4;
    return std::memcmp(bytes.data(), other.bytes.data(), len) < 0;
}

size_t IpAddressHash::operator()(const IpAddress& ip) const noexcept {
    uint64_t h = ip.is_v6 ? 0x9e3779b97f4a7c15ULL : 0x517cc1b727220a95ULL;
    size_t len = ip.is_v6 ? 16 : 4;
    for (size_t i = 0; i < len; ++i) {
        h ^= ip.bytes[i] + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    }
    return static_cast<size_t>(CanonicalFlowKeyHash::mixHash(h));
}

CanonicalFlowKey CanonicalFlowKey::fromEndpoints(const IpAddress& src_ip, uint16_t src_port,
                                                 const IpAddress& dst_ip, uint16_t dst_port,
                                                 uint8_t proto) {
    Endpoint e1{src_ip, src_port};
    Endpoint e2{dst_ip, dst_port};
    CanonicalFlowKey key;
    key.protocol = proto;
    if (e2 < e1) {
        key.endpoint_a = e2;
        key.endpoint_b = e1;
    } else {
        key.endpoint_a = e1;
        key.endpoint_b = e2;
    }
    return key;
}

uint64_t CanonicalFlowKeyHash::mixHash(uint64_t x) noexcept {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

size_t CanonicalFlowKeyHash::operator()(const CanonicalFlowKey& key) const noexcept {
    IpAddressHash ip_hash;
    uint64_t h = mixHash(ip_hash(key.endpoint_a.ip));
    h ^= mixHash(ip_hash(key.endpoint_b.ip) ^ (static_cast<uint64_t>(key.endpoint_a.port) << 16));
    h ^= mixHash((static_cast<uint64_t>(key.endpoint_b.port) << 8) | key.protocol);
    return static_cast<size_t>(mixHash(h));
}

std::string appTypeToString(AppType type) {
    switch (type) {
        case AppType::UNKNOWN: return "Unknown";
        case AppType::ENCRYPTED_UNCLASSIFIED: return "Encrypted / Unclassified";
        case AppType::HTTP: return "HTTP";
        case AppType::HTTPS: return "HTTPS";
        case AppType::TLS: return "TLS";
        case AppType::DNS: return "DNS";
        case AppType::DNS_OVER_TLS: return "DNS-over-TLS";
        case AppType::QUIC: return "QUIC";
        case AppType::SSH: return "SSH";
        case AppType::ICMP: return "ICMP";
        case AppType::GOOGLE: return "Google";
        case AppType::YOUTUBE: return "YouTube";
        case AppType::FACEBOOK: return "Facebook";
        case AppType::INSTAGRAM: return "Instagram";
        case AppType::WHATSAPP: return "WhatsApp";
        case AppType::TWITTER: return "Twitter/X";
        case AppType::NETFLIX: return "Netflix";
        case AppType::AMAZON: return "Amazon";
        case AppType::MICROSOFT: return "Microsoft";
        case AppType::APPLE: return "Apple";
        case AppType::TELEGRAM: return "Telegram";
        case AppType::TIKTOK: return "TikTok";
        case AppType::SPOTIFY: return "Spotify";
        case AppType::ZOOM: return "Zoom";
        case AppType::DISCORD: return "Discord";
        case AppType::GITHUB: return "GitHub";
        case AppType::CLOUDFLARE: return "Cloudflare";
        default: return "Unknown";
    }
}

std::optional<AppType> appTypeFromString(const std::string& name) {
    std::string lower = name;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    for (int i = 0; i < static_cast<int>(AppType::APP_COUNT); ++i) {
        AppType app = static_cast<AppType>(i);
        std::string candidate = appTypeToString(app);
        std::transform(candidate.begin(), candidate.end(), candidate.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (candidate == lower) return app;
    }
    if (lower == "twitter" || lower == "x") return AppType::TWITTER;
    if (lower == "dot") return AppType::DNS_OVER_TLS;
    return std::nullopt;
}

std::string classificationMethodToString(ClassificationMethod method) {
    switch (method) {
        case ClassificationMethod::NONE: return "none";
        case ClassificationMethod::TLS_SNI: return "tls_sni";
        case ClassificationMethod::HTTP_HOST: return "http_host";
        case ClassificationMethod::DNS_QUERY: return "dns_query";
        case ClassificationMethod::QUIC_HEADER: return "quic_header";
        case ClassificationMethod::PORT_FALLBACK: return "port_fallback";
        case ClassificationMethod::PROTOCOL_HEADER: return "protocol_header";
        default: return "none";
    }
}

std::string classificationConfidenceToString(ClassificationConfidence conf) {
    switch (conf) {
        case ClassificationConfidence::NONE: return "none";
        case ClassificationConfidence::LOW: return "low";
        case ClassificationConfidence::MEDIUM: return "medium";
        case ClassificationConfidence::HIGH: return "high";
        default: return "none";
    }
}

std::string connectionStateToString(ConnectionState state) {
    switch (state) {
        case ConnectionState::NEW: return "NEW";
        case ConnectionState::SYN_SENT: return "SYN_SENT";
        case ConnectionState::ESTABLISHED: return "ESTABLISHED";
        case ConnectionState::CLASSIFIED: return "CLASSIFIED";
        case ConnectionState::BLOCKED: return "BLOCKED";
        case ConnectionState::CLOSED: return "CLOSED";
        default: return "NEW";
    }
}

}  // namespace nexus
