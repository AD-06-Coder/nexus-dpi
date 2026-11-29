#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <mutex>
#include <optional>
#include <queue>

namespace nexus {

struct QueueMetrics {
    uint64_t pushed = 0;
    uint64_t popped = 0;
    uint64_t dropped_full = 0;
    uint64_t high_watermark = 0;
    size_t current_size = 0;
    size_t capacity = 0;
    bool closed = false;
};

// ============================================================================
// Bounded thread-safe queue with clean drain-on-close semantics.
//
// When close() is called:
//   - Subsequent push() / tryPush() calls return false immediately.
//   - Consumers calling pop() continue draining already-queued items until
//     the queue is BOTH closed AND empty, at which point pop() returns nullopt.
// ============================================================================
template <typename T>
class BoundedQueue {
public:
    explicit BoundedQueue(size_t capacity = 16384) : capacity_(capacity > 0 ? capacity : 1) {}

    // Blocking push (backpressure when full). Returns false if queue is closed.
    bool push(T item) {
        std::unique_lock<std::mutex> lock(mutex_);
        not_full_.wait(lock, [this] { return queue_.size() < capacity_ || closed_; });
        if (closed_) {
            return false;
        }
        queue_.push(std::move(item));
        pushed_++;
        if (queue_.size() > high_watermark_) {
            high_watermark_ = queue_.size();
        }
        not_empty_.notify_one();
        return true;
    }

    // Non-blocking push (drops if full, e.g. for live capture ring protection).
    bool tryPush(T item) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (closed_) {
            return false;
        }
        if (queue_.size() >= capacity_) {
            dropped_full_++;
            return false;
        }
        queue_.push(std::move(item));
        pushed_++;
        if (queue_.size() > high_watermark_) {
            high_watermark_ = queue_.size();
        }
        not_empty_.notify_one();
        return true;
    }

    // Blocking pop; returns nullopt ONLY when closed AND empty.
    std::optional<T> pop() {
        std::unique_lock<std::mutex> lock(mutex_);
        not_empty_.wait(lock, [this] { return !queue_.empty() || closed_; });
        if (queue_.empty()) {
            return std::nullopt;
        }
        T item = std::move(queue_.front());
        queue_.pop();
        popped_++;
        not_full_.notify_one();
        return item;
    }

    // Timed pop; returns nullopt on timeout OR when closed AND empty.
    std::optional<T> popFor(std::chrono::milliseconds timeout, bool& is_closed_and_empty) {
        std::unique_lock<std::mutex> lock(mutex_);
        is_closed_and_empty = false;
        if (!not_empty_.wait_for(lock, timeout, [this] { return !queue_.empty() || closed_; })) {
            return std::nullopt;
        }
        if (queue_.empty()) {
            is_closed_and_empty = closed_;
            return std::nullopt;
        }
        T item = std::move(queue_.front());
        queue_.pop();
        popped_++;
        not_full_.notify_one();
        return item;
    }

    // Graceful close: allows consumers to drain remaining items before exiting.
    void close() {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
        not_empty_.notify_all();
        not_full_.notify_all();
    }

    // Immediate abort: clears remaining items and closes.
    void abort() {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
        std::queue<T> empty;
        std::swap(queue_, empty);
        not_empty_.notify_all();
        not_full_.notify_all();
    }

    QueueMetrics metrics() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return QueueMetrics{
            pushed_,
            popped_,
            dropped_full_,
            high_watermark_,
            queue_.size(),
            capacity_,
            closed_
        };
    }

    size_t size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.size();
    }

    bool isClosed() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return closed_;
    }

private:
    size_t capacity_;
    std::queue<T> queue_;
    mutable std::mutex mutex_;
    std::condition_variable not_empty_;
    std::condition_variable not_full_;
    bool closed_ = false;
    uint64_t pushed_ = 0;
    uint64_t popped_ = 0;
    uint64_t dropped_full_ = 0;
    uint64_t high_watermark_ = 0;
};

}  // namespace nexus
