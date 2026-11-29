#include "security/threat_detector.hpp"
#include <cmath>
#include <iomanip>
#include <sstream>

namespace nexus {

std::string alertSeverityToString(AlertSeverity sev) {
    switch (sev) {
        case AlertSeverity::LOW: return "low";
        case AlertSeverity::MEDIUM: return "medium";
        case AlertSeverity::HIGH: return "high";
        case AlertSeverity::CRITICAL: return "critical";
        default: return "low";
    }
}

std::string detectionCategoryToString(DetectionCategory cat) {
    switch (cat) {
        case DetectionCategory::PORT_SCAN_INDICATOR: return "port_scan_indicator";
        case DetectionCategory::UNUSUAL_SYN_RATE: return "unusual_syn_rate";
        case DetectionCategory::SUSPICIOUS_CONNECTION_FREQUENCY: return "suspicious_connection_frequency";
        case DetectionCategory::DNS_QUERY_ANOMALY: return "dns_query_anomaly";
        case DetectionCategory::UNUSUAL_TRAFFIC_VOLUME: return "unusual_traffic_volume";
        case DetectionCategory::REPEATED_CONNECTION_FAILURES: return "repeated_connection_failures";
        default: return "unknown";
    }
}

ThreatDetector::ThreatDetector(int worker_id, HeuristicThresholds thresholds)
    : worker_id_(worker_id), cfg_(thresholds) {}

double ThreatDetector::shannonEntropy(const std::string& s) {
    if (s.empty()) return 0.0;
    size_t counts[256]{};
    for (unsigned char c : s) {
        counts[c]++;
    }
    double entropy = 0.0;
    double len = static_cast<double>(s.size());
    for (size_t cnt : counts) {
        if (cnt == 0) continue;
        double p = static_cast<double>(cnt) / len;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

void ThreatDetector::resetWindowIfNeeded(SourceWindowState& st, uint64_t now_us) {
    if (st.window_start_us == 0) {
        st.window_start_us = now_us;
        return;
    }
    if (now_us > st.window_start_us && (now_us - st.window_start_us) >= cfg_.window_us) {
        st.window_start_us = now_us;
        st.unique_dst_ports.clear();
        st.syn_packets = 0;
        st.new_flows = 0;
        st.dns_queries = 0;
        st.dns_nxdomains = 0;
        st.dns_suspicious_names = 0;
        st.bytes_sent = 0;
        st.rst_or_failed = 0;
    }
}

bool ThreatDetector::canEmit(SourceWindowState& st, DetectionCategory cat, uint64_t now_us) {
    uint8_t key = static_cast<uint8_t>(cat);
    auto it = st.last_alert_us.find(key);
    if (it != st.last_alert_us.end()) {
        if (now_us >= it->second && (now_us - it->second) < cfg_.cooldown_us) {
            return false;
        }
    }
    st.last_alert_us[key] = now_us;
    return true;
}

SecurityAlert ThreatDetector::makeAlert(AlertSeverity sev,
                                        const IpAddress& src,
                                        const IpAddress* dst,
                                        DetectionCategory cat,
                                        uint64_t ts_us,
                                        const std::string& desc,
                                        const std::string& evidence,
                                        const std::string& reason) {
    SecurityAlert alert;
    alert.alert_id = "alt-" + std::to_string(worker_id_) + "-" + std::to_string(next_alert_seq_++);
    alert.timestamp_us = ts_us;
    alert.severity = sev;
    alert.src_ip = src.toString();
    if (dst && !dst->isZero()) {
        alert.dst_ip = dst->toString();
    }
    alert.category = cat;
    alert.description = desc;
    alert.evidence = evidence;
    alert.detection_reason = reason;
    emitted_alerts_.push_back(alert);
    return alert;
}

std::vector<SecurityAlert> ThreatDetector::onPacket(const ParsedPacket& pkt,
                                                    const FlowRecord& flow,
                                                    bool flow_created,
                                                    const DnsInspectResult* dns_info) {
    std::vector<SecurityAlert> out;
    if (!pkt.has_ip) return out;

    uint64_t now_us = pkt.timestamp_us;
    SourceWindowState& st = source_states_[pkt.src_ip];
    resetWindowIfNeeded(st, now_us);

    st.bytes_sent += pkt.captured_len;
    if (flow_created) {
        st.new_flows++;
    }

    // 1 & 2 & 6: TCP-specific heuristics
    if (pkt.has_tcp) {
        bool is_syn_only = (pkt.tcp_flags & TcpFlag::SYN) && !(pkt.tcp_flags & TcpFlag::ACK);
        if (is_syn_only) {
            st.syn_packets++;
            if (st.unique_dst_ports.size() < 2048) {
                st.unique_dst_ports.insert(pkt.dst_port);
            }
        }
        if (pkt.tcp_flags & TcpFlag::RST) {
            st.rst_or_failed++;
        }

        if (st.unique_dst_ports.size() >= cfg_.port_scan_unique_ports &&
            canEmit(st, DetectionCategory::PORT_SCAN_INDICATOR, now_us)) {
            std::ostringstream ev;
            ev << "unique_dst_ports=" << st.unique_dst_ports.size()
               << ", window_sec=" << (cfg_.window_us / 1000000ULL);
            out.push_back(makeAlert(
                AlertSeverity::HIGH, pkt.src_ip, &pkt.dst_ip,
                DetectionCategory::PORT_SCAN_INDICATOR, now_us,
                "Suspicious multi-port probing behavior observed from source host",
                ev.str(),
                "Heuristic threshold exceeded: source initiated SYN probes to >= " +
                    std::to_string(cfg_.port_scan_unique_ports) +
                    " distinct destination ports within window (indicator only, not a confirmed attack)."));
        }

        if (st.syn_packets >= cfg_.syn_rate_count &&
            canEmit(st, DetectionCategory::UNUSUAL_SYN_RATE, now_us)) {
            std::ostringstream ev;
            ev << "syn_packets=" << st.syn_packets
               << ", window_sec=" << (cfg_.window_us / 1000000ULL);
            out.push_back(makeAlert(
                AlertSeverity::HIGH, pkt.src_ip, &pkt.dst_ip,
                DetectionCategory::UNUSUAL_SYN_RATE, now_us,
                "Elevated TCP SYN packet rate detected",
                ev.str(),
                "Heuristic threshold exceeded: >= " + std::to_string(cfg_.syn_rate_count) +
                    " SYN packets without ACK observed within window."));
        }

        if (st.rst_or_failed >= cfg_.failure_rst_count &&
            canEmit(st, DetectionCategory::REPEATED_CONNECTION_FAILURES, now_us)) {
            std::ostringstream ev;
            ev << "rst_packets=" << st.rst_or_failed
               << ", last_dst_port=" << pkt.dst_port;
            out.push_back(makeAlert(
                AlertSeverity::MEDIUM, pkt.src_ip, &pkt.dst_ip,
                DetectionCategory::REPEATED_CONNECTION_FAILURES, now_us,
                "Repeated TCP connection resets/failures detected",
                ev.str(),
                "Heuristic threshold exceeded: >= " + std::to_string(cfg_.failure_rst_count) +
                    " TCP RST packets observed in window."));
        }
    }

    // 3: Suspicious connection frequency
    if (st.new_flows >= cfg_.conn_frequency_count &&
        canEmit(st, DetectionCategory::SUSPICIOUS_CONNECTION_FREQUENCY, now_us)) {
        std::ostringstream ev;
        ev << "new_flows=" << st.new_flows
           << ", window_sec=" << (cfg_.window_us / 1000000ULL);
        out.push_back(makeAlert(
            AlertSeverity::MEDIUM, pkt.src_ip, nullptr,
            DetectionCategory::SUSPICIOUS_CONNECTION_FREQUENCY, now_us,
            "Unusually high new-connection creation rate",
            ev.str(),
            "Heuristic threshold exceeded: >= " + std::to_string(cfg_.conn_frequency_count) +
                " new flows initiated within window."));
    }

    // 4: DNS query anomalies (NXDOMAIN bursts, abnormally long or high-entropy labels)
    if (dns_info && dns_info->is_dns) {
        if (!dns_info->is_response && dns_info->query_name) {
            st.dns_queries++;
            const std::string& qname = *dns_info->query_name;
            size_t dot = qname.find('.');
            std::string first_label = (dot == std::string::npos) ? qname : qname.substr(0, dot);
            double ent = shannonEntropy(first_label);
            if (qname.size() >= cfg_.dns_long_label_len ||
                (first_label.size() >= 14 && ent >= cfg_.dns_entropy_threshold)) {
                st.dns_suspicious_names++;
                if (canEmit(st, DetectionCategory::DNS_QUERY_ANOMALY, now_us)) {
                    std::ostringstream ev;
                    ev << "query=" << qname << ", length=" << qname.size()
                       << ", first_label_entropy=" << std::fixed << std::setprecision(2) << ent;
                    out.push_back(makeAlert(
                        AlertSeverity::MEDIUM, pkt.src_ip, &pkt.dst_ip,
                        DetectionCategory::DNS_QUERY_ANOMALY, now_us,
                        "Anomalous DNS query structure (long or high-entropy label)",
                        ev.str(),
                        "Heuristic indicator: DNS query name length or label Shannon entropy suggests potential tunneling or automated domain generation (requires analyst review)."));
                }
            }
        } else if (dns_info->is_response && dns_info->rcode == 3) {
            // Note: packet src_ip here is the DNS server; attribute NXDOMAIN burst to flow initiator (client)
            SourceWindowState& client_st = source_states_[flow.src_ip];
            resetWindowIfNeeded(client_st, now_us);
            client_st.dns_nxdomains++;
            if (client_st.dns_nxdomains >= cfg_.dns_nxdomain_count &&
                canEmit(client_st, DetectionCategory::DNS_QUERY_ANOMALY, now_us)) {
                std::ostringstream ev;
                ev << "nxdomain_count=" << client_st.dns_nxdomains
                   << ", last_query=" << (dns_info->query_name ? *dns_info->query_name : "unknown");
                out.push_back(makeAlert(
                    AlertSeverity::HIGH, flow.src_ip, &pkt.src_ip,
                    DetectionCategory::DNS_QUERY_ANOMALY, now_us,
                    "High rate of DNS NXDOMAIN responses",
                    ev.str(),
                    "Heuristic threshold exceeded: >= " + std::to_string(cfg_.dns_nxdomain_count) +
                        " unresolved DNS lookups (NXDOMAIN) within window."));
            }
        }
    }

    // 5: Unusual traffic volume spike
    if (st.bytes_sent >= cfg_.volume_spike_bytes &&
        canEmit(st, DetectionCategory::UNUSUAL_TRAFFIC_VOLUME, now_us)) {
        std::ostringstream ev;
        ev << "bytes_in_window=" << st.bytes_sent
           << ", threshold_bytes=" << cfg_.volume_spike_bytes;
        out.push_back(makeAlert(
            AlertSeverity::LOW, pkt.src_ip, &pkt.dst_ip,
            DetectionCategory::UNUSUAL_TRAFFIC_VOLUME, now_us,
            "Elevated outbound byte volume from host within window",
            ev.str(),
            "Heuristic threshold exceeded: source transmitted >= " +
                std::to_string(cfg_.volume_spike_bytes / (1024ULL * 1024ULL)) +
                " MB within window."));
    }

    return out;
}

}  // namespace nexus
