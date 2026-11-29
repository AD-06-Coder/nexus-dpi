#pragma once

#include "common/types.hpp"
#include "parser/tcp_reassembler.hpp"
#include <cstdint>
#include <functional>
#include <list>
#include <string>
#include <unordered_map>

namespace nexus {

struct FlowRecord {
    uint64_t flow_id = 0;
    CanonicalFlowKey key;

    // Initiator-oriented 5-tuple (first packet seen on this flow)
    IpAddress src_ip;
    IpAddress dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t protocol = 0;

    // Directional counters
    uint64_t packets_c2s = 0;
    uint64_t packets_s2c = 0;
    uint64_t bytes_c2s = 0;
    uint64_t bytes_s2c = 0;

    // Packet timestamps (microseconds)
    uint64_t first_seen_us = 0;
    uint64_t last_seen_us = 0;

    // State & Classification
    ConnectionState state = ConnectionState::NEW;
    AppType app_type = AppType::UNKNOWN;
    std::string domain;
    ClassificationMethod classification_method = ClassificationMethod::NONE;
    ClassificationConfidence classification_confidence = ClassificationConfidence::NONE;
    bool encrypted_client_hello = false;

    // Enforcement
    bool blocked = false;
    std::string block_reason;
    std::string matched_rule_id;

    // TCP handshake / failure tracking
    bool syn_seen = false;
    bool syn_ack_seen = false;
    bool ack_established = false;
    bool fin_seen = false;
    bool rst_seen = false;

    // Bounded TCP reassembly for DPI inspection
    BidirectionalTcpReassembler reassembler;

    uint64_t totalPackets() const { return packets_c2s + packets_s2c; }
    uint64_t totalBytes() const { return bytes_c2s + bytes_s2c; }
    uint64_t durationUs() const {
        return last_seen_us >= first_seen_us ? (last_seen_us - first_seen_us) : 0;
    }
    FlowDirection directionFor(const IpAddress& pkt_src, uint16_t pkt_src_port) const {
        return (pkt_src_port == src_port && pkt_src == src_ip)
            ? FlowDirection::CLIENT_TO_SERVER
            : FlowDirection::SERVER_TO_CLIENT;
    }
};

// ============================================================================
// Per-worker flow table with O(1) LRU eviction and timestamp-based expiration.
// Owned exclusively by one worker thread (zero lock contention on hot path).
// ============================================================================
class FlowTable {
public:
    explicit FlowTable(int worker_id = 0,
                       size_t max_flows = 100000,
                       uint64_t idle_timeout_us = 300ULL * 1000000ULL);

    // Looks up existing bidirectional flow or inserts a new one.
    // Sets `created` = true if newly inserted.
    FlowRecord& getOrCreate(const ParsedPacket& pkt, const CanonicalFlowKey& key, bool& created);

    FlowRecord* find(const CanonicalFlowKey& key);
    const FlowRecord* find(const CanonicalFlowKey& key) const;

    void updateStats(FlowRecord& flow, const ParsedPacket& pkt);
    void updateTcpState(FlowRecord& flow, uint8_t tcp_flags);

    // Removes flows idle longer than idle_timeout_us relative to current_ts_us.
    size_t expireStale(uint64_t current_ts_us);

    size_t size() const { return map_.size(); }
    uint64_t totalFlowsCreated() const { return total_created_; }
    uint64_t expiredFlowsCount() const { return expired_count_; }
    uint64_t evictedFlowsCount() const { return evicted_count_; }
    const std::unordered_map<AppType, uint64_t>& retiredAppPackets() const { return retired_app_packets_; }
    const std::unordered_map<AppType, uint64_t>& retiredAppBytes() const { return retired_app_bytes_; }

    void forEach(const std::function<void(const FlowRecord&)>& fn) const;
    void clear();

private:
    int worker_id_;
    size_t max_flows_;
    uint64_t idle_timeout_us_;
    uint64_t next_local_id_ = 1;
    uint64_t total_created_ = 0;
    uint64_t expired_count_ = 0;
    uint64_t evicted_count_ = 0;
    std::unordered_map<AppType, uint64_t> retired_app_packets_;
    std::unordered_map<AppType, uint64_t> retired_app_bytes_;

    // LRU list: front = most recently seen, back = least recently seen
    std::list<FlowRecord> lru_list_;
    using ListIter = std::list<FlowRecord>::iterator;
    std::unordered_map<CanonicalFlowKey, ListIter, CanonicalFlowKeyHash> map_;

    void evictOne();
};

}  // namespace nexus
