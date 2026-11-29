#include "classifier/dpi_extractors.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>

namespace nexus {

bool TlsExtractor::looksLikeTlsRecord(const uint8_t* data, size_t length) {
    if (!data || length < 5) return false;
    uint8_t content_type = data[0];
    uint16_t version = readU16BE(data + 1);
    return content_type == 0x16 && version >= 0x0300 && version <= 0x0304;
}

bool TlsExtractor::isValidHostname(const std::string& host) {
    if (host.empty() || host.size() > 253) return false;
    for (unsigned char c : host) {
        if (!(std::isalnum(c) || c == '.' || c == '-' || c == '_')) {
            return false;
        }
    }
    return true;
}

TlsInspectResult TlsExtractor::inspectClientHello(const uint8_t* data, size_t length) {
    TlsInspectResult res;
    if (!looksLikeTlsRecord(data, length)) {
        return res;
    }

    uint16_t record_len = readU16BE(data + 3);
    if (record_len < 4) return res;

    // Check Handshake Type = ClientHello (0x01) at byte 5
    if (length < 9) {
        res.incomplete_record = true;
        return res;
    }
    if (data[5] != 0x01) {
        return res;
    }

    res.is_client_hello = true;
    uint32_t handshake_len = readU24BE(data + 6);
    if (length < 9 + handshake_len || length < 5 + static_cast<size_t>(record_len)) {
        // Still attempt partial parse if extensions already arrived, and flag incomplete
        res.incomplete_record = true;
    }

    size_t limit = std::min(length, 5 + static_cast<size_t>(record_len));
    size_t offset = 9;

    // Client Version (2 bytes) + Random (32 bytes)
    if (offset + 34 > limit) {
        res.incomplete_record = true;
        return res;
    }
    offset += 34;

    // Session ID
    if (offset + 1 > limit) {
        res.incomplete_record = true;
        return res;
    }
    uint8_t session_id_len = data[offset];
    offset += 1;
    if (offset + session_id_len > limit) {
        res.incomplete_record = true;
        return res;
    }
    offset += session_id_len;

    // Cipher Suites
    if (offset + 2 > limit) {
        res.incomplete_record = true;
        return res;
    }
    uint16_t cipher_len = readU16BE(data + offset);
    offset += 2;
    if (offset + cipher_len > limit) {
        res.incomplete_record = true;
        return res;
    }
    offset += cipher_len;

    // Compression Methods
    if (offset + 1 > limit) {
        res.incomplete_record = true;
        return res;
    }
    uint8_t comp_len = data[offset];
    offset += 1;
    if (offset + comp_len > limit) {
        res.incomplete_record = true;
        return res;
    }
    offset += comp_len;

    // Extensions length
    if (offset + 2 > limit) {
        res.incomplete_record = (length < 9 + handshake_len);
        return res;
    }
    uint16_t ext_total_len = readU16BE(data + offset);
    offset += 2;

    size_t ext_end = std::min(limit, offset + static_cast<size_t>(ext_total_len));
    while (offset + 4 <= ext_end) {
        uint16_t ext_type = readU16BE(data + offset);
        uint16_t ext_len = readU16BE(data + offset + 2);
        offset += 4;
        if (offset + ext_len > ext_end) {
            res.incomplete_record = true;
            break;
        }

        res.extension_types.push_back(ext_type);

        // Encrypted Client Hello (ECH, RFC 9849 draft / 0xfe0d)
        if (ext_type == 0xfe0d) {
            res.has_ech = true;
        }

        // SNI (0x0000)
        if (ext_type == 0x0000 && ext_len >= 5) {
            uint16_t list_len = readU16BE(data + offset);
            size_t pos = offset + 2;
            size_t list_end = std::min(offset + static_cast<size_t>(ext_len), pos + static_cast<size_t>(list_len));
            while (pos + 3 <= list_end) {
                uint8_t name_type = data[pos];
                uint16_t name_len = readU16BE(data + pos + 1);
                pos += 3;
                if (pos + name_len > list_end) break;
                if (name_type == 0x00 && name_len > 0) {
                    std::string sni(reinterpret_cast<const char*>(data + pos), name_len);
                    if (isValidHostname(sni)) {
                        res.sni = std::move(sni);
                    }
                    break;
                }
                pos += name_len;
            }
        }

        // ALPN (0x0010)
        if (ext_type == 0x0010 && ext_len >= 2) {
            uint16_t alpn_list_len = readU16BE(data + offset);
            size_t pos = offset + 2;
            size_t alpn_end = std::min(offset + static_cast<size_t>(ext_len), pos + static_cast<size_t>(alpn_list_len));
            while (pos + 1 <= alpn_end) {
                uint8_t proto_len = data[pos];
                pos += 1;
                if (proto_len == 0 || pos + proto_len > alpn_end) break;
                res.alpn_protocols.emplace_back(reinterpret_cast<const char*>(data + pos), proto_len);
                pos += proto_len;
            }
        }

        offset += ext_len;
    }

    return res;
}

HttpInspectResult HttpExtractor::inspect(const uint8_t* data, size_t length) {
    HttpInspectResult res;
    if (!data || length < 12) return res;

    static const char* kMethods[] = {
        "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS ", "CONNECT "
    };
    for (const char* m : kMethods) {
        size_t mlen = std::strlen(m);
        if (length >= mlen && std::memcmp(data, m, mlen) == 0) {
            res.is_http_request = true;
            res.method.assign(m, mlen - 1);
            break;
        }
    }

    if (!res.is_http_request) {
        if (length >= 8 && std::memcmp(data, "HTTP/1.", 7) == 0) {
            res.is_http_response = true;
        }
        return res;
    }

    // Parse request target path on first line
    size_t sp1 = res.method.size() + 1;
    size_t sp2 = sp1;
    while (sp2 < length && data[sp2] != ' ' && data[sp2] != '\r' && data[sp2] != '\n') {
        ++sp2;
    }
    if (sp2 > sp1) {
        res.path.assign(reinterpret_cast<const char*>(data + sp1), sp2 - sp1);
    }

    // Check whether header block terminator (\r\n\r\n) is present
    for (size_t i = 0; i + 3 < length; ++i) {
        if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n') {
            res.headers_complete = true;
            break;
        }
    }

    // Find "\nHost:" header line (case-insensitive)
    for (size_t i = 0; i + 6 < length; ++i) {
        bool at_line_start = (i == 0) || (data[i - 1] == '\n');
        if (!at_line_start) continue;

        if ((data[i] == 'H' || data[i] == 'h') &&
            (data[i + 1] == 'o' || data[i + 1] == 'O') &&
            (data[i + 2] == 's' || data[i + 2] == 'S') &&
            (data[i + 3] == 't' || data[i + 3] == 'T') &&
            data[i + 4] == ':') {
            size_t start = i + 5;
            while (start < length && (data[start] == ' ' || data[start] == '\t')) {
                ++start;
            }
            size_t end = start;
            while (end < length && data[end] != '\r' && data[end] != '\n') {
                ++end;
            }
            while (end > start && (data[end - 1] == ' ' || data[end - 1] == '\t')) {
                --end;
            }
            if (end > start) {
                std::string host(reinterpret_cast<const char*>(data + start), end - start);
                // Strip :port (handle IPv6 bracketed hosts safely too)
                if (!host.empty() && host.front() == '[') {
                    size_t close_br = host.find(']');
                    if (close_br != std::string::npos) {
                        host = host.substr(1, close_br - 1);
                    }
                } else {
                    size_t colon = host.find(':');
                    if (colon != std::string::npos) {
                        host = host.substr(0, colon);
                    }
                }
                if (!host.empty()) {
                    res.host = std::move(host);
                }
                break;
            }
        }
    }

    return res;
}

bool DnsExtractor::decodeName(const uint8_t* packet, size_t length, size_t& offset,
                              std::string& out_name) {
    out_name.clear();
    size_t cur = offset;
    bool jumped = false;
    size_t saved_next_offset = 0;
    int steps = 0;

    while (cur < length && steps++ < 128) {
        uint8_t len = packet[cur];
        if (len == 0) {
            if (!jumped) offset = cur + 1;
            else offset = saved_next_offset;
            return !out_name.empty();
        }
        if ((len & 0xC0) == 0xC0) {
            if (cur + 1 >= length) return false;
            uint16_t ptr = (static_cast<uint16_t>(len & 0x3F) << 8) | packet[cur + 1];
            if (ptr >= length || ptr == cur) return false;
            if (!jumped) {
                saved_next_offset = cur + 2;
                jumped = true;
            }
            cur = ptr;
            continue;
        }
        if (len > 63) return false;
        ++cur;
        if (cur + len > length) return false;
        if (!out_name.empty()) out_name.push_back('.');
        out_name.append(reinterpret_cast<const char*>(packet + cur), len);
        cur += len;
    }
    return false;
}

DnsInspectResult DnsExtractor::inspect(const uint8_t* data, size_t length) {
    DnsInspectResult res;
    if (!data || length < 12) return res;

    uint16_t txid = (static_cast<uint16_t>(data[0]) << 8) | data[1];
    uint16_t flags = (static_cast<uint16_t>(data[2]) << 8) | data[3];
    uint16_t qdcount = (static_cast<uint16_t>(data[4]) << 8) | data[5];
    uint16_t ancount = (static_cast<uint16_t>(data[6]) << 8) | data[7];

    uint8_t opcode = static_cast<uint8_t>((flags >> 11) & 0x0F);
    if (opcode > 2 || qdcount == 0 || qdcount > 16) {
        return res;
    }

    size_t offset = 12;
    std::string qname;
    if (!decodeName(data, length, offset, qname)) {
        return res;
    }
    if (offset + 4 > length) {
        return res;
    }

    uint16_t qtype = (static_cast<uint16_t>(data[offset]) << 8) | data[offset + 1];
    uint16_t qclass = (static_cast<uint16_t>(data[offset + 2]) << 8) | data[offset + 3];
    if (qclass != 1 && qclass != 255) {  // IN or ANY
        return res;
    }

    res.is_dns = true;
    res.is_response = (flags & 0x8000) != 0;
    res.transaction_id = txid;
    res.rcode = static_cast<uint8_t>(flags & 0x000F);
    res.qdcount = qdcount;
    res.ancount = ancount;
    res.query_name = std::move(qname);
    res.query_type = qtype;
    return res;
}

QuicInspectResult QuicExtractor::inspect(const uint8_t* data, size_t length) {
    QuicInspectResult res;
    // RFC 9000 Initial packets must be padded to at least 1200 bytes on the wire (or long header >= 7 bytes)
    if (!data || length < 7) return res;

    uint8_t first = data[0];
    bool long_header = (first & 0x80) != 0;
    bool fixed_bit = (first & 0x40) != 0;
    if (!long_header || !fixed_bit) return res;

    uint32_t version = (static_cast<uint32_t>(data[1]) << 24) |
                       (static_cast<uint32_t>(data[2]) << 16) |
                       (static_cast<uint32_t>(data[3]) << 8) |
                       data[4];
    // QUIC v1 (0x00000001), QUIC v2 (0x6b3343cf), or draft-29+ (0xff00001d..0xff000022)
    bool known_version = (version == 0x00000001U) ||
                         (version == 0x6b3343cfU) ||
                         ((version & 0xFFFFFF00U) == 0xff000000U);
    if (!known_version) return res;

    res.is_quic_long_header = true;
    res.version = version;
    uint8_t packet_type = static_cast<uint8_t>((first >> 4) & 0x03);
    res.is_initial = (packet_type == 0x00);
    return res;
}

}  // namespace nexus
