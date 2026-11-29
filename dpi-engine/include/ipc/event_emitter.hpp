#pragma once

#include "common/types.hpp"
#include "flow/flow_tracker.hpp"
#include "security/rule_engine.hpp"
#include "security/threat_detector.hpp"
#include "threading/bounded_queue.hpp"
#include <atomic>
#include <cstdint>
#include <fstream>
#include <string>
#include <thread>

namespace nexus {

struct EngineRunSummary;

// ============================================================================
// Asynchronous JSON Lines (NDJSON) Event Emitter
//
// Sends aggregated engine events to:
//   - Optional localhost TCP endpoint (e.g., 127.0.0.1:9100) using non-blocking
//     reconnect; if backend disconnects, events drop safely without blocking DPI.
//   - Optional JSONL file path for offline ingestion or auditing.
// ============================================================================
class EventEmitter {
public:
    struct Config {
        bool enabled = false;
        std::string tcp_host = "127.0.0.1";
        uint16_t tcp_port = 0;       // 0 = TCP disabled
        std::string jsonl_path;      // Empty = file disabled
        size_t queue_capacity = 8192;
    };

    explicit EventEmitter(Config cfg);
    ~EventEmitter();

    EventEmitter(const EventEmitter&) = delete;
    EventEmitter& operator=(const EventEmitter&) = delete;

    void start(const std::string& session_id);
    void stop();

    void emitSessionStarted(const std::string& mode, const std::string& source,
                            int num_lbs, int num_workers);
    void emitFlowEvent(const std::string& event_type, const FlowRecord& flow, uint64_t worker_id);
    void emitAppClassified(const FlowRecord& flow);
    void emitAlert(const SecurityAlert& alert);
    void emitRuleTriggered(const FlowRecord& flow, const RuleEvaluationResult& eval);
    void emitStatsTick(const EngineRunSummary& summary);
    void emitSessionCompleted(const EngineRunSummary& summary);

    bool isTcpConnected() const { return tcp_connected_.load(); }
    uint64_t eventsSent() const { return events_sent_.load(); }
    uint64_t eventsDropped() const { return events_dropped_.load(); }

    static std::string escapeJson(const std::string& s);

private:
    Config cfg_;
    std::string session_id_;
    BoundedQueue<std::string> queue_;
    std::thread thread_;
    std::atomic<bool> running_{false};
    std::atomic<bool> tcp_connected_{false};
    std::atomic<uint64_t> events_sent_{0};
    std::atomic<uint64_t> events_dropped_{0};

    std::ofstream file_;
    uintptr_t socket_fd_ = static_cast<uintptr_t>(-1);

    void enqueueLine(std::string line);
    void run();
    bool ensureTcpConnected();
    void closeTcp();
    bool sendTcpLine(const std::string& line);
};

}  // namespace nexus
