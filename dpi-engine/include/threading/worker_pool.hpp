#pragma once

#include "capture/live_capture.hpp"
#include "capture/pcap_io.hpp"
#include "classifier/app_classifier.hpp"
#include "common/types.hpp"
#include "flow/flow_tracker.hpp"
#include "ipc/event_emitter.hpp"
#include "parser/packet_parser.hpp"
#include "security/rule_engine.hpp"
#include "security/threat_detector.hpp"
#include "threading/bounded_queue.hpp"
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace nexus {

enum class ProcessingMode : uint8_t {
    SINGLE_THREADED = 0,
    MULTI_THREADED = 1
};

struct EngineConfig {
    std::string session_id = "default";
    ProcessingMode mode = ProcessingMode::MULTI_THREADED;
    int num_load_balancers = 2;
    int workers_per_lb = 2;
    size_t queue_capacity = 16384;
    size_t max_flows_per_worker = 100000;
    uint64_t flow_idle_timeout_us = 300ULL * 1000000ULL;
    bool enable_security_analysis = true;
    HeuristicThresholds heuristics{};
    EventEmitter::Config emitter{};
    uint64_t stats_emit_interval_ms = 500;
};

struct WorkerReport {
    int worker_id = 0;
    uint64_t packets_processed = 0;
    uint64_t packets_allowed = 0;
    uint64_t packets_blocked = 0;
    uint64_t flows_created = 0;
    uint64_t active_flows = 0;
    uint64_t alerts_generated = 0;
};

struct EngineRunSummary {
    std::string session_id;
    ProcessingMode mode = ProcessingMode::MULTI_THREADED;
    int num_load_balancers = 0;
    int total_workers = 1;

    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    uint64_t valid_ip_packets = 0;
    uint64_t parse_errors = 0;
    uint64_t tcp_packets = 0;
    uint64_t udp_packets = 0;
    uint64_t icmp_packets = 0;
    uint64_t ipv4_packets = 0;
    uint64_t ipv6_packets = 0;
    uint64_t fragmented_packets = 0;

    uint64_t forwarded_packets = 0;
    uint64_t blocked_packets = 0;
    uint64_t queue_drops = 0;

    uint64_t total_flows = 0;
    uint64_t total_alerts = 0;

    double duration_ms = 0.0;
    double packets_per_sec = 0.0;
    double megabytes_per_sec = 0.0;

    std::unordered_map<std::string, uint64_t> app_packet_counts;
    std::unordered_map<std::string, uint64_t> app_byte_counts;
    std::unordered_map<std::string, uint64_t> domain_flow_counts;
    std::vector<WorkerReport> worker_reports;
    std::vector<SecurityAlert> alerts;
};

// ============================================================================
// NexusEngine - Hardened single-threaded & multi-threaded DPI orchestrator
// ============================================================================
class NexusEngine {
public:
    explicit NexusEngine(EngineConfig config);
    ~NexusEngine();

    NexusEngine(const NexusEngine&) = delete;
    NexusEngine& operator=(const NexusEngine&) = delete;

    RuleEngine& rules() { return rule_engine_; }
    const RuleEngine& rules() const { return rule_engine_; }

    // Runs offline PCAP analysis (and optional filtered PCAP writing when output_pcap != "").
    bool processPcapFile(const std::string& input_pcap,
                         const std::string& output_pcap,
                         EngineRunSummary& summary_out,
                         std::string& error_out);

    // Runs live capture on a Windows Npcap interface until stop() or max_packets.
    bool processLiveInterface(const std::string& interface_name,
                              const std::string& output_pcap,
                              uint64_t max_packets,
                              EngineRunSummary& summary_out,
                              std::string& error_out);

    void requestStop();
    bool isRunning() const { return running_.load(); }

    static std::string formatReport(const EngineRunSummary& summary);

private:
    struct WorkerContext {
        int id = 0;
        std::unique_ptr<BoundedQueue<PacketJob>> queue;
        FlowTable flow_table;
        uint64_t packets_processed = 0;
        uint64_t packets_allowed = 0;
        uint64_t packets_blocked = 0;
        std::unordered_map<AppType, uint64_t> app_packets;
        std::unordered_map<AppType, uint64_t> app_bytes;
        std::thread thread;

        WorkerContext(int wid, size_t queue_cap, size_t max_flows, uint64_t idle_us)
            : id(wid),
              queue(std::make_unique<BoundedQueue<PacketJob>>(queue_cap)),
              flow_table(wid, max_flows, idle_us) {}
    };

    struct ThreatShard {
        std::mutex mutex;
        ThreatDetector detector;
        ThreatShard(int id, HeuristicThresholds thresh) : detector(id, thresh) {}
    };

    struct LoadBalancerContext {
        int id = 0;
        std::unique_ptr<BoundedQueue<PacketJob>> queue;
        std::vector<WorkerContext*> pool_workers;
        uint64_t received = 0;
        uint64_t dispatched = 0;
        std::thread thread;

        LoadBalancerContext(int lid, size_t queue_cap, std::vector<WorkerContext*> workers)
            : id(lid),
              queue(std::make_unique<BoundedQueue<PacketJob>>(queue_cap)),
              pool_workers(std::move(workers)) {}
    };

    struct OutputItem {
        uint64_t timestamp_us = 0;
        uint32_t original_len = 0;
        std::vector<uint8_t> data;
    };

    EngineConfig config_;
    RuleEngine rule_engine_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};
    std::unique_ptr<LiveCapture> active_live_capture_;
    std::mutex live_mutex_;

    void processSinglePacketInWorker(WorkerContext& worker,
                                     const PacketJob& job,
                                     std::vector<std::unique_ptr<ThreatShard>>& threat_shards,
                                     BoundedQueue<OutputItem>* output_queue,
                                     PcapFileWriter* direct_writer,
                                     EventEmitter* emitter,
                                     std::atomic<uint64_t>& forwarded_counter,
                                     std::atomic<uint64_t>& blocked_counter);

    EngineRunSummary buildSummary(
        double duration_ms,
        uint64_t total_packets,
        uint64_t total_bytes,
        uint64_t valid_ip_packets,
        uint64_t parse_errors,
        uint64_t tcp_packets,
        uint64_t udp_packets,
        uint64_t icmp_packets,
        uint64_t ipv4_packets,
        uint64_t ipv6_packets,
        uint64_t fragmented_packets,
        uint64_t forwarded_packets,
        uint64_t blocked_packets,
        uint64_t queue_drops,
        const std::vector<std::unique_ptr<WorkerContext>>& workers,
        std::vector<std::unique_ptr<ThreatShard>>& threat_shards) const;
};

}  // namespace nexus
