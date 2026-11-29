#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <vector>

namespace nexus {

// ============================================================================
// Bounded per-direction TCP stream reassembler for application-layer DPI.
// Handles in-order segments, out-of-order segments, overlaps, and duplicates
// within a configurable byte window (default 32 KB) so memory stays bounded.
// ============================================================================
class TcpDirectionStream {
public:
    explicit TcpDirectionStream(size_t max_bytes = 32768) : max_bytes_(max_bytes) {}

    // Feed a TCP segment's sequence number and payload.
    // Returns true if new contiguous bytes were appended to the reassembled stream.
    bool onSegment(uint32_t seq, const uint8_t* data, size_t len, bool is_syn);

    const std::vector<uint8_t>& buffer() const { return contiguous_; }
    bool isCompleteWindow() const { return contiguous_.size() >= max_bytes_; }
    size_t bufferedOutOfOrderSegments() const { return ooo_segments_.size(); }
    void markInspectionDone() { inspection_done_ = true; ooo_segments_.clear(); }
    bool isInspectionDone() const { return inspection_done_; }

private:
    size_t max_bytes_;
    bool initialized_ = false;
    bool inspection_done_ = false;
    uint32_t base_seq_ = 0;       // Sequence number of contiguous_[0]
    uint32_t next_seq_ = 0;       // Next expected contiguous sequence number
    std::vector<uint8_t> contiguous_;
    std::map<int32_t, std::vector<uint8_t>> ooo_segments_;  // Offset relative to base_seq_

    void drainOutOfOrder();
};

struct BidirectionalTcpReassembler {
    TcpDirectionStream c2s;
    TcpDirectionStream s2c;

    explicit BidirectionalTcpReassembler(size_t max_bytes_per_dir = 32768)
        : c2s(max_bytes_per_dir), s2c(max_bytes_per_dir) {}
};

}  // namespace nexus
