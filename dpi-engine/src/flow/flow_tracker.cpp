#include "flow/flow_tracker.hpp"

namespace nexus {

FlowTable::FlowTable(int worker_id, size_t max_flows, uint64_t idle_timeout_us)
    : worker_id_(worker_id),
      max_flows_(max_flows > 0 ? max_flows : 1),
      idle_timeout_us_(idle_timeout_us) {}

FlowRecord& FlowTable::getOrCreate(const ParsedPacket& pkt, const CanonicalFlowKey& key, bool& created) {
    auto it = map_.find(key);
    if (it != map_.end()) {
        created = false;
        // Move to front (most recently used)
        lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
        return *it->second;
    }

    if (map_.size() >= max_flows_) {
        evictOne();
    }

    FlowRecord record;
    record.flow_id = (static_cast<uint64_t>(worker_id_) << 48) | (next_local_id_++);
    record.key = key;
    record.src_ip = pkt.src_ip;
    record.dst_ip = pkt.dst_ip;
    record.src_port = pkt.src_port;
    record.dst_port = pkt.dst_port;
    record.protocol = pkt.protocol;
    record.first_seen_us = pkt.timestamp_us;
    record.last_seen_us = pkt.timestamp_us;

    if (pkt.protocol == Proto::ICMP || pkt.protocol == Proto::ICMPV6) {
        record.app_type = AppType::ICMP;
        record.classification_method = ClassificationMethod::PROTOCOL_HEADER;
        record.classification_confidence = ClassificationConfidence::HIGH;
    }

    lru_list_.push_front(std::move(record));
    map_[key] = lru_list_.begin();
    total_created_++;
    created = true;
    return lru_list_.front();
}

FlowRecord* FlowTable::find(const CanonicalFlowKey& key) {
    auto it = map_.find(key);
    return it == map_.end() ? nullptr : &(*it->second);
}

const FlowRecord* FlowTable::find(const CanonicalFlowKey& key) const {
    auto it = map_.find(key);
    return it == map_.end() ? nullptr : &(*it->second);
}

void FlowTable::updateStats(FlowRecord& flow, const ParsedPacket& pkt) {
    if (flow.first_seen_us == 0 || (pkt.timestamp_us > 0 && pkt.timestamp_us < flow.first_seen_us)) {
        flow.first_seen_us = pkt.timestamp_us;
    }
    if (pkt.timestamp_us >= flow.last_seen_us) {
        flow.last_seen_us = pkt.timestamp_us;
    }

    FlowDirection dir = flow.directionFor(pkt.src_ip, pkt.src_port);
    if (dir == FlowDirection::CLIENT_TO_SERVER) {
        flow.packets_c2s++;
        flow.bytes_c2s += pkt.captured_len;
    } else {
        flow.packets_s2c++;
        flow.bytes_s2c += pkt.captured_len;
    }
}

void FlowTable::updateTcpState(FlowRecord& flow, uint8_t tcp_flags) {
    if (tcp_flags & TcpFlag::SYN) {
        if (tcp_flags & TcpFlag::ACK) {
            flow.syn_ack_seen = true;
        } else {
            flow.syn_seen = true;
            if (flow.state == ConnectionState::NEW) {
                flow.state = ConnectionState::SYN_SENT;
            }
        }
    }

    if (flow.syn_seen && flow.syn_ack_seen && (tcp_flags & TcpFlag::ACK)) {
        flow.ack_established = true;
        if (flow.state == ConnectionState::NEW || flow.state == ConnectionState::SYN_SENT) {
            flow.state = ConnectionState::ESTABLISHED;
        }
    }

    if (tcp_flags & TcpFlag::FIN) {
        flow.fin_seen = true;
    }
    if (tcp_flags & TcpFlag::RST) {
        flow.rst_seen = true;
        if (flow.state != ConnectionState::BLOCKED) {
            flow.state = ConnectionState::CLOSED;
        }
    }
    if (flow.fin_seen && (tcp_flags & TcpFlag::ACK) && flow.state != ConnectionState::BLOCKED) {
        flow.state = ConnectionState::CLOSED;
    }
}

size_t FlowTable::expireStale(uint64_t current_ts_us) {
    if (idle_timeout_us_ == 0 || current_ts_us == 0) return 0;

    size_t removed = 0;
    while (!lru_list_.empty()) {
        const FlowRecord& tail = lru_list_.back();
        if (current_ts_us > tail.last_seen_us &&
            (current_ts_us - tail.last_seen_us) > idle_timeout_us_) {
            retired_app_packets_[tail.app_type] += tail.totalPackets();
            retired_app_bytes_[tail.app_type] += tail.totalBytes();
            map_.erase(tail.key);
            lru_list_.pop_back();
            removed++;
            expired_count_++;
        } else {
            break;  // LRU list is ordered by most-recent activity
        }
    }
    return removed;
}

void FlowTable::evictOne() {
    if (lru_list_.empty()) return;
    const FlowRecord& tail = lru_list_.back();
    retired_app_packets_[tail.app_type] += tail.totalPackets();
    retired_app_bytes_[tail.app_type] += tail.totalBytes();
    map_.erase(tail.key);
    lru_list_.pop_back();
    evicted_count_++;
}

void FlowTable::forEach(const std::function<void(const FlowRecord&)>& fn) const {
    for (const auto& flow : lru_list_) {
        fn(flow);
    }
}

void FlowTable::clear() {
    map_.clear();
    lru_list_.clear();
}

}  // namespace nexus
