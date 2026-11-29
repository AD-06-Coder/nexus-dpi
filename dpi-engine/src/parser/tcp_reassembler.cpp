#include "parser/tcp_reassembler.hpp"
#include <algorithm>

namespace nexus {

bool TcpDirectionStream::onSegment(uint32_t seq, const uint8_t* data, size_t len, bool is_syn) {
    if (inspection_done_ || contiguous_.size() >= max_bytes_) {
        return false;
    }

    uint32_t payload_seq = is_syn ? (seq + 1U) : seq;

    if (!initialized_) {
        if (is_syn) {
            base_seq_ = payload_seq;
            next_seq_ = payload_seq;
            initialized_ = true;
            if (len == 0 || !data) {
                return false;
            }
        } else {
            if (len == 0 || !data) {
                return false;
            }
            base_seq_ = payload_seq;
            next_seq_ = payload_seq;
            initialized_ = true;
        }
    }

    if (len == 0 || !data) {
        return false;
    }

    // Offset relative to next expected contiguous byte
    int32_t rel_to_next = static_cast<int32_t>(payload_seq - next_seq_);
    size_t appended = 0;

    if (rel_to_next <= 0) {
        // Segment starts at or before next_seq_ (in-order or overlapping retransmission)
        size_t overlap = static_cast<size_t>(-rel_to_next);
        if (overlap >= len) {
            return false;  // Pure duplicate / already buffered
        }
        size_t take = std::min(len - overlap, max_bytes_ - contiguous_.size());
        contiguous_.insert(contiguous_.end(), data + overlap, data + overlap + take);
        next_seq_ += static_cast<uint32_t>(take);
        appended += take;
        drainOutOfOrder();
        return appended > 0;
    }

    // Out-of-order segment (rel_to_next > 0)
    int32_t rel_to_base = static_cast<int32_t>(payload_seq - base_seq_);
    if (rel_to_base < 0 || static_cast<size_t>(rel_to_base) >= max_bytes_) {
        return false;  // Outside bounded inspection window
    }

    // Limit number of buffered out-of-order segments to prevent memory abuse
    if (ooo_segments_.size() < 64) {
        size_t max_take = std::min(len, max_bytes_ - static_cast<size_t>(rel_to_base));
        auto it = ooo_segments_.find(rel_to_base);
        if (it == ooo_segments_.end() || it->second.size() < max_take) {
            ooo_segments_[rel_to_base] = std::vector<uint8_t>(data, data + max_take);
        }
    }
    return false;
}

void TcpDirectionStream::drainOutOfOrder() {
    while (!ooo_segments_.empty() && contiguous_.size() < max_bytes_) {
        auto it = ooo_segments_.begin();
        int32_t seg_rel_base = it->first;
        int32_t next_rel_base = static_cast<int32_t>(next_seq_ - base_seq_);

        if (seg_rel_base > next_rel_base) {
            break;  // Gap still present
        }

        const std::vector<uint8_t>& seg = it->second;
        size_t overlap = static_cast<size_t>(next_rel_base - seg_rel_base);
        if (overlap < seg.size()) {
            size_t take = std::min(seg.size() - overlap, max_bytes_ - contiguous_.size());
            contiguous_.insert(contiguous_.end(),
                               seg.begin() + static_cast<ptrdiff_t>(overlap),
                               seg.begin() + static_cast<ptrdiff_t>(overlap + take));
            next_seq_ += static_cast<uint32_t>(take);
        }
        ooo_segments_.erase(it);
    }
}

}  // namespace nexus
