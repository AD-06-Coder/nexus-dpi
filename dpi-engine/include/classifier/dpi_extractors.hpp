#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace nexus {

struct TlsInspectResult {
    bool is_client_hello = false;
    bool incomplete_record = false;  // True when TLS header indicates more bytes needed (wait for TCP reassembly)
    bool has_ech = false;            // Encrypted Client Hello extension (0xfe0d) detected
    std::optional<std::string> sni;
    std::vector<uint16_t> extension_types;
    std::vector<std::string> alpn_protocols;
};

class TlsExtractor {
public:
    static TlsInspectResult inspectClientHello(const uint8_t* data, size_t length);
    static bool looksLikeTlsRecord(const uint8_t* data, size_t length);

private:
    static uint16_t readU16BE(const uint8_t* p) {
        return (static_cast<uint16_t>(p[0]) << 8) | p[1];
    }
    static uint32_t readU24BE(const uint8_t* p) {
        return (static_cast<uint32_t>(p[0]) << 16) |
               (static_cast<uint32_t>(p[1]) << 8) |
               p[2];
    }
    static bool isValidHostname(const std::string& host);
};

struct HttpInspectResult {
    bool is_http_request = false;
    bool is_http_response = false;
    bool headers_complete = false;
    std::string method;
    std::string path;
    std::optional<std::string> host;
};

class HttpExtractor {
public:
    static HttpInspectResult inspect(const uint8_t* data, size_t length);
};

struct DnsInspectResult {
    bool is_dns = false;
    bool is_response = false;
    uint16_t transaction_id = 0;
    uint8_t rcode = 0;  // 0=NOERROR, 3=NXDOMAIN, etc.
    uint16_t qdcount = 0;
    uint16_t ancount = 0;
    std::optional<std::string> query_name;
    uint16_t query_type = 0;
};

class DnsExtractor {
public:
    static DnsInspectResult inspect(const uint8_t* data, size_t length);

private:
    static bool decodeName(const uint8_t* packet, size_t length, size_t& offset,
                           std::string& out_name);
};

struct QuicInspectResult {
    bool is_quic_long_header = false;
    bool is_initial = false;
    uint32_t version = 0;
};

class QuicExtractor {
public:
    // Honest QUIC long-header detector (RFC 9000).
    // Does not fabricate SNI from encrypted QUIC Initial payloads.
    static QuicInspectResult inspect(const uint8_t* data, size_t length);
};

}  // namespace nexus
