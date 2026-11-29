#pragma once

#include "common/types.hpp"
#include "flow/flow_tracker.hpp"
#include <string>

namespace nexus {

class AppClassifier {
public:
    // Classifies or refines classification on a flow using packet + reassembled TCP payload.
    // Returns true if the flow's classification improved or changed.
    static bool classifyFlow(FlowRecord& flow, const ParsedPacket& pkt);

    // Boundary-safe domain-to-AppType mapping (case-insensitive exact or .suffix match).
    // `is_http` controls fallback when domain is unrecognized (HTTP vs HTTPS/TLS).
    static AppType mapDomainToApp(const std::string& domain, bool is_http = false);

    // Lowercases and validates a hostname, stripping trailing dot.
    static std::string normalizeDomain(const std::string& raw);
};

}  // namespace nexus
