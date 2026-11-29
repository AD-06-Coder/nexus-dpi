#pragma once

#include "common/types.hpp"
#include "classifier/dpi_extractors.hpp"
#include "flow/flow_tracker.hpp"
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace nexus {

enum class AlertSeverity : uint8_t {
    LOW = 0,
    MEDIUM,
    HIGH,
    CRITICAL
};

std::string alertSeverityToString(AlertSeverity sev);

enum class DetectionCategory : uint8_t {
    PORT_SCAN_INDICATOR = 0,
    UNUSUAL_SYN_RATE,
    SUSPICIOUS_CONNECTION_FREQUENCY,
    DNS_QUERY_ANOMALY,
    UNUSUAL_TRAFFIC_VOLUME,
    REPEATED_CONNECTION_FAILURES
};

std::string detectionCategoryToString(DetectionCategory cat);

struct SecurityAlert {
    std::string alert_id;
    uint64_t timestamp_us = 0;
    AlertSeverity severity = AlertSeverity::LOW;
    std::string src_ip;
    std::string dst_ip;  // Empty if multi-target/aggregate
    DetectionCategory category = DetectionCategory::PORT_SCAN_INDICATOR;
    std::string description;
    std::string evidence;
    std::string detection_reason;
};

struct HeuristicThresholds {
    uint64_t window_us = 10ULL * 1000000ULL;  // 10-second sliding/tumbling window
    size_t port_scan_unique_ports = 15;
    size_t syn_rate_count = 60;
    size_t conn_frequency_count = 40;
    size_t dns_nxdomain_count = 15;
    size_t dns_long_label_len = 48;
    double dns_entropy_threshold = 3.8;
    uint64_t volume_spike_bytes = 10ULL * 1024ULL * 1024ULL;  // 10 MB per window
    size_t failure_rst_count = 15;
    uint64_t cooldown_us = 10ULL * 1000000ULL;  // Deduplicate identical alert categories per src_ip
};

// ============================================================================
// Explainable Defensive Heuristic Detector (per-worker or aggregator).
// Clearly distinguishes suspicious heuristic indicators from confirmed attacks.
// ============================================================================
class ThreatDetector {
public:
    explicit ThreatDetector(int worker_id = 0, HeuristicThresholds thresholds = {});

    // Inspect packet/flow/DNS metadata and return any newly triggered alerts
    std::vector<SecurityAlert> onPacket(const ParsedPacket& pkt,
                                        const FlowRecord& flow,
                                        bool flow_created,
                                        const DnsInspectResult* dns_info = nullptr);

    const std::vector<SecurityAlert>& alerts() const { return emitted_alerts_; }
    size_t alertCount() const { return emitted_alerts_.size(); }
    void clear() { source_states_.clear(); emitted_alerts_.clear(); }

private:
    struct SourceWindowState {
        uint64_t window_start_us = 0;
        std::unordered_set<uint16_t> unique_dst_ports;
        size_t syn_packets = 0;
        size_t new_flows = 0;
        size_t dns_queries = 0;
        size_t dns_nxdomains = 0;
        size_t dns_suspicious_names = 0;
        uint64_t bytes_sent = 0;
        size_t rst_or_failed = 0;
        std::unordered_map<uint8_t, uint64_t> last_alert_us;  // category -> timestamp
    };

    int worker_id_;
    HeuristicThresholds cfg_;
    uint64_t next_alert_seq_ = 1;
    std::unordered_map<IpAddress, SourceWindowState, IpAddressHash> source_states_;
    std::vector<SecurityAlert> emitted_alerts_;

    void resetWindowIfNeeded(SourceWindowState& st, uint64_t now_us);
    bool canEmit(SourceWindowState& st, DetectionCategory cat, uint64_t now_us);
    SecurityAlert makeAlert(AlertSeverity sev,
                            const IpAddress& src,
                            const IpAddress* dst,
                            DetectionCategory cat,
                            uint64_t ts_us,
                            const std::string& desc,
                            const std::string& evidence,
                            const std::string& reason);

    static double shannonEntropy(const std::string& s);
};

}  // namespace nexus
