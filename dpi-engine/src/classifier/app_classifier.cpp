#include "classifier/app_classifier.hpp"
#include "classifier/dpi_extractors.hpp"
#include <algorithm>
#include <cctype>
#include <utility>
#include <vector>

namespace nexus {

namespace {

bool matchesDomainSuffix(const std::string& domain, const std::string& suffix) {
    if (domain.size() == suffix.size()) {
        return domain == suffix;
    }
    if (domain.size() > suffix.size()) {
        size_t pos = domain.size() - suffix.size();
        return domain[pos - 1] == '.' &&
               domain.compare(pos, suffix.size(), suffix) == 0;
    }
    return false;
}

struct DomainRuleEntry {
    const char* suffix;
    AppType app;
};

// Boundary-safe domain suffix table (checked with exact-or-subdomain semantics)
constexpr DomainRuleEntry kDomainMappings[] = {
    // YouTube
    {"youtube.com", AppType::YOUTUBE},
    {"ytimg.com", AppType::YOUTUBE},
    {"youtu.be", AppType::YOUTUBE},
    {"googlevideo.com", AppType::YOUTUBE},
    {"yt3.ggpht.com", AppType::YOUTUBE},

    // Google
    {"google.com", AppType::GOOGLE},
    {"googleapis.com", AppType::GOOGLE},
    {"gstatic.com", AppType::GOOGLE},
    {"googleusercontent.com", AppType::GOOGLE},
    {"gvt1.com", AppType::GOOGLE},
    {"gmail.com", AppType::GOOGLE},

    // Meta / Facebook / Instagram / WhatsApp
    {"instagram.com", AppType::INSTAGRAM},
    {"cdninstagram.com", AppType::INSTAGRAM},
    {"whatsapp.com", AppType::WHATSAPP},
    {"whatsapp.net", AppType::WHATSAPP},
    {"wa.me", AppType::WHATSAPP},
    {"facebook.com", AppType::FACEBOOK},
    {"fbcdn.net", AppType::FACEBOOK},
    {"fb.com", AppType::FACEBOOK},
    {"fbsbx.com", AppType::FACEBOOK},
    {"meta.com", AppType::FACEBOOK},

    // Twitter / X
    {"twitter.com", AppType::TWITTER},
    {"twimg.com", AppType::TWITTER},
    {"x.com", AppType::TWITTER},
    {"t.co", AppType::TWITTER},

    // Netflix
    {"netflix.com", AppType::NETFLIX},
    {"nflxvideo.net", AppType::NETFLIX},
    {"nflximg.net", AppType::NETFLIX},
    {"nflxso.net", AppType::NETFLIX},

    // Amazon / AWS
    {"amazon.com", AppType::AMAZON},
    {"amazonaws.com", AppType::AMAZON},
    {"cloudfront.net", AppType::AMAZON},
    {"aws.amazon.com", AppType::AMAZON},

    // Microsoft
    {"microsoft.com", AppType::MICROSOFT},
    {"msn.com", AppType::MICROSOFT},
    {"office.com", AppType::MICROSOFT},
    {"office365.com", AppType::MICROSOFT},
    {"azure.com", AppType::MICROSOFT},
    {"live.com", AppType::MICROSOFT},
    {"outlook.com", AppType::MICROSOFT},
    {"bing.com", AppType::MICROSOFT},
    {"windows.com", AppType::MICROSOFT},

    // Apple
    {"apple.com", AppType::APPLE},
    {"icloud.com", AppType::APPLE},
    {"mzstatic.com", AppType::APPLE},
    {"itunes.apple.com", AppType::APPLE},

    // Messaging & Social
    {"telegram.org", AppType::TELEGRAM},
    {"t.me", AppType::TELEGRAM},
    {"tiktok.com", AppType::TIKTOK},
    {"tiktokcdn.com", AppType::TIKTOK},
    {"musical.ly", AppType::TIKTOK},
    {"bytedance.com", AppType::TIKTOK},

    // Media & Collaboration
    {"spotify.com", AppType::SPOTIFY},
    {"scdn.co", AppType::SPOTIFY},
    {"zoom.us", AppType::ZOOM},
    {"zoomgov.com", AppType::ZOOM},
    {"discord.com", AppType::DISCORD},
    {"discordapp.com", AppType::DISCORD},
    {"discord.gg", AppType::DISCORD},

    // Developer & Infra
    {"github.com", AppType::GITHUB},
    {"githubusercontent.com", AppType::GITHUB},
    {"githubassets.com", AppType::GITHUB},
    {"cloudflare.com", AppType::CLOUDFLARE},
    {"cloudflare-dns.com", AppType::CLOUDFLARE},
};

bool isKnownDohHost(const std::string& domain) {
    return matchesDomainSuffix(domain, "dns.google") ||
           matchesDomainSuffix(domain, "cloudflare-dns.com") ||
           matchesDomainSuffix(domain, "dns.quad9.net");
}

}  // namespace

std::string AppClassifier::normalizeDomain(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) {
        if (std::isspace(c)) continue;
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    while (!out.empty() && out.back() == '.') {
        out.pop_back();
    }
    return out;
}

AppType AppClassifier::mapDomainToApp(const std::string& domain, bool is_http) {
    std::string norm = normalizeDomain(domain);
    if (norm.empty()) {
        return is_http ? AppType::HTTP : AppType::HTTPS;
    }

    for (const auto& entry : kDomainMappings) {
        if (matchesDomainSuffix(norm, entry.suffix)) {
            return entry.app;
        }
    }

    return is_http ? AppType::HTTP : AppType::HTTPS;
}

bool AppClassifier::classifyFlow(FlowRecord& flow, const ParsedPacket& pkt) {
    // Do not downgrade an already high-confidence domain-based classification
    if (flow.classification_confidence == ClassificationConfidence::HIGH &&
        !flow.domain.empty()) {
        return false;
    }

    const AppType prev_app = flow.app_type;
    const std::string prev_domain = flow.domain;
    const ClassificationMethod prev_method = flow.classification_method;

    // 1. TCP payload inspection via bounded stream reassembly
    if (pkt.has_tcp) {
        FlowDirection dir = flow.directionFor(pkt.src_ip, pkt.src_port);
        TcpDirectionStream& stream = (dir == FlowDirection::CLIENT_TO_SERVER)
                                         ? flow.reassembler.c2s
                                         : flow.reassembler.s2c;

        const uint8_t* seg_ptr = nullptr;
        if (pkt.payload_length > 0 && pkt.payload_offset < pkt.captured_len) {
            // Caller passes raw PacketJob / buffer via ParsedPacket? No, ParsedPacket has no raw ptr;
            // reassembler feeding happens in NexusEngine before classifyFlow when raw_data is available.
            (void)seg_ptr;
        }

        const auto& buf = stream.buffer();
        if (!buf.empty() && !stream.isInspectionDone()) {
            // Try TLS ClientHello SNI on any port
            if (TlsExtractor::looksLikeTlsRecord(buf.data(), buf.size())) {
                TlsInspectResult tls = TlsExtractor::inspectClientHello(buf.data(), buf.size());
                if (tls.is_client_hello) {
                    if (tls.has_ech) {
                        flow.encrypted_client_hello = true;
                    }
                    if (tls.sni) {
                        flow.domain = normalizeDomain(*tls.sni);
                        flow.app_type = mapDomainToApp(flow.domain, false);
                        flow.classification_method = ClassificationMethod::TLS_SNI;
                        flow.classification_confidence = ClassificationConfidence::HIGH;
                        if (flow.state != ConnectionState::BLOCKED) {
                            flow.state = ConnectionState::CLASSIFIED;
                        }
                        stream.markInspectionDone();
                        return true;
                    }
                    if (!tls.incomplete_record) {
                        // Complete ClientHello with ECH or no SNI -> honestly mark Encrypted/Unclassified
                        if (flow.domain.empty()) {
                            flow.domain = "Encrypted / Unclassified";
                        }
                        flow.app_type = (pkt.dst_port == 853 || pkt.src_port == 853)
                                            ? AppType::DNS_OVER_TLS
                                            : AppType::ENCRYPTED_UNCLASSIFIED;
                        flow.classification_method = ClassificationMethod::PROTOCOL_HEADER;
                        flow.classification_confidence = ClassificationConfidence::MEDIUM;
                        stream.markInspectionDone();
                        return flow.app_type != prev_app || flow.domain != prev_domain;
                    }
                }
            }

            // Try HTTP Host extraction on any port
            HttpInspectResult http = HttpExtractor::inspect(buf.data(), buf.size());
            if (http.is_http_request) {
                if (http.host) {
                    flow.domain = normalizeDomain(*http.host);
                    flow.app_type = mapDomainToApp(flow.domain, true);
                    flow.classification_method = ClassificationMethod::HTTP_HOST;
                    flow.classification_confidence = ClassificationConfidence::HIGH;
                    if (flow.state != ConnectionState::BLOCKED) {
                        flow.state = ConnectionState::CLASSIFIED;
                    }
                    stream.markInspectionDone();
                    return true;
                }
                if (http.headers_complete) {
                    flow.app_type = AppType::HTTP;
                    flow.classification_method = ClassificationMethod::PROTOCOL_HEADER;
                    flow.classification_confidence = ClassificationConfidence::MEDIUM;
                    stream.markInspectionDone();
                    return flow.app_type != prev_app;
                }
            }
        }
    }

    // 2. Port-based / header-based fallback ONLY when we don't yet have a better classification,
    //    and NEVER mark ConnectionState::CLASSIFIED or lock out future SNI/HTTP inspection!
    if (flow.app_type == AppType::UNKNOWN) {
        if (pkt.dst_port == 853 || pkt.src_port == 853) {
            flow.app_type = AppType::DNS_OVER_TLS;
            flow.domain = "Encrypted / Unclassified";
            flow.classification_method = ClassificationMethod::PORT_FALLBACK;
            flow.classification_confidence = ClassificationConfidence::LOW;
        } else if (pkt.has_udp && (pkt.dst_port == 443 || pkt.src_port == 443)) {
            flow.app_type = AppType::QUIC;
            flow.domain = "Encrypted / Unclassified";
            flow.classification_method = ClassificationMethod::PORT_FALLBACK;
            flow.classification_confidence = ClassificationConfidence::LOW;
        } else if (pkt.has_tcp && (pkt.dst_port == 22 || pkt.src_port == 22)) {
            flow.app_type = AppType::SSH;
            flow.classification_method = ClassificationMethod::PORT_FALLBACK;
            flow.classification_confidence = ClassificationConfidence::LOW;
        } else if (pkt.dst_port == 443 || pkt.src_port == 443) {
            flow.app_type = AppType::HTTPS;
            flow.classification_method = ClassificationMethod::PORT_FALLBACK;
            flow.classification_confidence = ClassificationConfidence::LOW;
        } else if (pkt.dst_port == 80 || pkt.src_port == 80) {
            flow.app_type = AppType::HTTP;
            flow.classification_method = ClassificationMethod::PORT_FALLBACK;
            flow.classification_confidence = ClassificationConfidence::LOW;
        } else if (pkt.dst_port == 53 || pkt.src_port == 53) {
            flow.app_type = AppType::DNS;
            flow.classification_method = ClassificationMethod::PORT_FALLBACK;
            flow.classification_confidence = ClassificationConfidence::LOW;
        }
    }

    (void)isKnownDohHost;
    return flow.app_type != prev_app ||
           flow.domain != prev_domain ||
           flow.classification_method != prev_method;
}

}  // namespace nexus
