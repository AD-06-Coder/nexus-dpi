#include "ipc/event_emitter.hpp"
#include "threading/worker_pool.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <chrono>
#include <iomanip>
#include <sstream>

namespace nexus {

namespace {
#ifdef _WIN32
struct WinsockGuard {
    WinsockGuard() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
    ~WinsockGuard() { WSACleanup(); }
};
void ensureWinsock() {
    static WinsockGuard guard;
}
#endif
}  // namespace

EventEmitter::EventEmitter(Config cfg)
    : cfg_(std::move(cfg)), queue_(cfg_.queue_capacity) {}

EventEmitter::~EventEmitter() {
    stop();
}

std::string EventEmitter::escapeJson(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

void EventEmitter::start(const std::string& session_id) {
    session_id_ = session_id;
    if (!cfg_.enabled) return;
    if (running_.exchange(true)) return;

#ifdef _WIN32
    ensureWinsock();
#endif

    if (!cfg_.jsonl_path.empty()) {
        file_.open(cfg_.jsonl_path, std::ios::out | std::ios::trunc);
    }

    thread_ = std::thread(&EventEmitter::run, this);
}

void EventEmitter::stop() {
    if (!running_.exchange(false)) return;
    queue_.close();
    if (thread_.joinable()) {
        thread_.join();
    }
    closeTcp();
    if (file_.is_open()) {
        file_.flush();
        file_.close();
    }
}

void EventEmitter::enqueueLine(std::string line) {
    if (!cfg_.enabled || !running_.load()) return;
    if (!queue_.tryPush(std::move(line))) {
        events_dropped_++;
    }
}

void EventEmitter::emitSessionStarted(const std::string& mode, const std::string& source,
                                        int num_lbs, int num_workers) {
    if (!cfg_.enabled) return;
    std::ostringstream ss;
    ss << "{\"event\":\"session_started\",\"session_id\":\"" << escapeJson(session_id_)
       << "\",\"mode\":\"" << escapeJson(mode)
       << "\",\"source\":\"" << escapeJson(source)
       << "\",\"num_lbs\":" << num_lbs
       << ",\"num_workers\":" << num_workers << "}";
    enqueueLine(ss.str());
}

void EventEmitter::emitFlowEvent(const std::string& event_type, const FlowRecord& flow, uint64_t worker_id) {
    if (!cfg_.enabled) return;
    std::ostringstream ss;
    ss << "{\"event\":\"" << escapeJson(event_type)
       << "\",\"session_id\":\"" << escapeJson(session_id_)
       << "\",\"flow_id\":" << flow.flow_id
       << ",\"worker_id\":" << worker_id
       << ",\"src_ip\":\"" << escapeJson(flow.src_ip.toString())
       << "\",\"dst_ip\":\"" << escapeJson(flow.dst_ip.toString())
       << "\",\"src_port\":" << flow.src_port
       << ",\"dst_port\":" << flow.dst_port
       << ",\"protocol\":" << static_cast<int>(flow.protocol)
       << ",\"packets_c2s\":" << flow.packets_c2s
       << ",\"packets_s2c\":" << flow.packets_s2c
       << ",\"bytes_c2s\":" << flow.bytes_c2s
       << ",\"bytes_s2c\":" << flow.bytes_s2c
       << ",\"first_seen_us\":" << flow.first_seen_us
       << ",\"last_seen_us\":" << flow.last_seen_us
       << ",\"state\":\"" << connectionStateToString(flow.state)
       << "\",\"app\":\"" << escapeJson(appTypeToString(flow.app_type))
       << "\",\"domain\":\"" << escapeJson(flow.domain)
       << "\",\"classification_method\":\"" << classificationMethodToString(flow.classification_method)
       << "\",\"classification_confidence\":\"" << classificationConfidenceToString(flow.classification_confidence)
       << "\",\"blocked\":" << (flow.blocked ? "true" : "false")
       << ",\"block_reason\":\"" << escapeJson(flow.block_reason) << "\"}";
    enqueueLine(ss.str());
}

void EventEmitter::emitAppClassified(const FlowRecord& flow) {
    emitFlowEvent("app_classified", flow, flow.flow_id >> 48);
}

void EventEmitter::emitAlert(const SecurityAlert& alert) {
    if (!cfg_.enabled) return;
    std::ostringstream ss;
    ss << "{\"event\":\"alert_generated\",\"session_id\":\"" << escapeJson(session_id_)
       << "\",\"alert_id\":\"" << escapeJson(alert.alert_id)
       << "\",\"timestamp_us\":" << alert.timestamp_us
       << ",\"severity\":\"" << alertSeverityToString(alert.severity)
       << "\",\"src_ip\":\"" << escapeJson(alert.src_ip)
       << "\",\"dst_ip\":\"" << escapeJson(alert.dst_ip)
       << "\",\"category\":\"" << detectionCategoryToString(alert.category)
       << "\",\"description\":\"" << escapeJson(alert.description)
       << "\",\"evidence\":\"" << escapeJson(alert.evidence)
       << "\",\"detection_reason\":\"" << escapeJson(alert.detection_reason) << "\"}";
    enqueueLine(ss.str());
}

void EventEmitter::emitRuleTriggered(const FlowRecord& flow, const RuleEvaluationResult& eval) {
    if (!cfg_.enabled) return;
    std::ostringstream ss;
    ss << "{\"event\":\"rule_triggered\",\"session_id\":\"" << escapeJson(session_id_)
       << "\",\"flow_id\":" << flow.flow_id
       << ",\"rule_id\":\"" << escapeJson(eval.rule_id)
       << "\",\"rule_name\":\"" << escapeJson(eval.rule_name)
       << "\",\"rule_type\":\"" << ruleTypeToString(eval.rule_type)
       << "\",\"action\":\"" << (eval.action == PacketAction::BLOCK ? "block" : "allow")
       << "\",\"src_ip\":\"" << escapeJson(flow.src_ip.toString())
       << "\",\"dst_ip\":\"" << escapeJson(flow.dst_ip.toString())
       << "\",\"app\":\"" << escapeJson(appTypeToString(flow.app_type))
       << "\",\"domain\":\"" << escapeJson(flow.domain)
       << "\",\"reason\":\"" << escapeJson(eval.reason) << "\"}";
    enqueueLine(ss.str());
}

void EventEmitter::emitStatsTick(const EngineRunSummary& summary) {
    if (!cfg_.enabled) return;
    std::ostringstream ss;
    ss << "{\"event\":\"capture_stats\",\"session_id\":\"" << escapeJson(session_id_)
       << "\",\"total_packets\":" << summary.total_packets
       << ",\"total_bytes\":" << summary.total_bytes
       << ",\"forwarded_packets\":" << summary.forwarded_packets
       << ",\"blocked_packets\":" << summary.blocked_packets
       << ",\"tcp_packets\":" << summary.tcp_packets
       << ",\"udp_packets\":" << summary.udp_packets
       << ",\"icmp_packets\":" << summary.icmp_packets
       << ",\"total_flows\":" << summary.total_flows
       << ",\"total_alerts\":" << summary.total_alerts
       << ",\"duration_ms\":" << std::fixed << std::setprecision(3) << summary.duration_ms
       << ",\"packets_per_sec\":" << std::fixed << std::setprecision(2) << summary.packets_per_sec
       << ",\"megabytes_per_sec\":" << std::fixed << std::setprecision(3) << summary.megabytes_per_sec << "}";
    enqueueLine(ss.str());
}

void EventEmitter::emitSessionCompleted(const EngineRunSummary& summary) {
    if (!cfg_.enabled) return;
    std::ostringstream ss;
    ss << "{\"event\":\"session_completed\",\"session_id\":\"" << escapeJson(session_id_)
       << "\",\"mode\":\"" << (summary.mode == ProcessingMode::SINGLE_THREADED ? "single" : "multi")
       << "\",\"num_lbs\":" << summary.num_load_balancers
       << ",\"total_workers\":" << summary.total_workers
       << ",\"total_packets\":" << summary.total_packets
       << ",\"total_bytes\":" << summary.total_bytes
       << ",\"forwarded_packets\":" << summary.forwarded_packets
       << ",\"blocked_packets\":" << summary.blocked_packets
       << ",\"parse_errors\":" << summary.parse_errors
       << ",\"queue_drops\":" << summary.queue_drops
       << ",\"total_flows\":" << summary.total_flows
       << ",\"total_alerts\":" << summary.total_alerts
       << ",\"duration_ms\":" << std::fixed << std::setprecision(3) << summary.duration_ms
       << ",\"packets_per_sec\":" << std::fixed << std::setprecision(2) << summary.packets_per_sec
       << ",\"megabytes_per_sec\":" << std::fixed << std::setprecision(3) << summary.megabytes_per_sec << "}";
    enqueueLine(ss.str());
}

bool EventEmitter::ensureTcpConnected() {
    if (cfg_.tcp_port == 0) return false;
    if (tcp_connected_.load()) return true;

#ifdef _WIN32
    SOCKET sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return false;
    DWORD timeout_ms = 250;
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg_.tcp_port);
    if (inet_pton(AF_INET, cfg_.tcp_host.c_str(), &addr.sin_addr) != 1) {
        closesocket(sock);
        return false;
    }
    if (::connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(sock);
        return false;
    }
    socket_fd_ = static_cast<uintptr_t>(sock);
    tcp_connected_.store(true);
    return true;
#else
    int sock = ::socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg_.tcp_port);
    if (inet_pton(AF_INET, cfg_.tcp_host.c_str(), &addr.sin_addr) != 1 ||
        ::connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(sock);
        return false;
    }
    socket_fd_ = static_cast<uintptr_t>(sock);
    tcp_connected_.store(true);
    return true;
#endif
}

void EventEmitter::closeTcp() {
    if (!tcp_connected_.exchange(false)) return;
#ifdef _WIN32
    if (socket_fd_ != static_cast<uintptr_t>(-1)) {
        closesocket(static_cast<SOCKET>(socket_fd_));
    }
#else
    if (socket_fd_ != static_cast<uintptr_t>(-1)) {
        ::close(static_cast<int>(socket_fd_));
    }
#endif
    socket_fd_ = static_cast<uintptr_t>(-1);
}

bool EventEmitter::sendTcpLine(const std::string& line) {
    if (!ensureTcpConnected()) return false;
    std::string framed = line + "\n";
    size_t sent = 0;
    while (sent < framed.size()) {
#ifdef _WIN32
        int n = ::send(static_cast<SOCKET>(socket_fd_),
                       framed.data() + sent,
                       static_cast<int>(framed.size() - sent), 0);
#else
        ssize_t n = ::send(static_cast<int>(socket_fd_),
                           framed.data() + sent,
                           framed.size() - sent, 0);
#endif
        if (n <= 0) {
            closeTcp();
            return false;
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

void EventEmitter::run() {
    auto last_connect_attempt = std::chrono::steady_clock::now() - std::chrono::seconds(5);
    while (auto line_opt = queue_.pop()) {
        const std::string& line = *line_opt;
        if (file_.is_open()) {
            file_ << line << "\n";
        }
        if (cfg_.tcp_port > 0) {
            if (!tcp_connected_.load()) {
                auto now = std::chrono::steady_clock::now();
                if (now - last_connect_attempt >= std::chrono::milliseconds(500)) {
                    last_connect_attempt = now;
                    sendTcpLine(line);
                }
            } else {
                sendTcpLine(line);
            }
        }
        events_sent_++;
    }
}

}  // namespace nexus
