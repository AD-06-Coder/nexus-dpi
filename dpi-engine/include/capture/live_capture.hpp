#pragma once

#include "capture/pcap_io.hpp"
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace nexus {

struct NetworkInterfaceInfo {
    std::string name;         // Npcap device name (e.g. \Device\NPF_{...})
    std::string description;  // Human-readable adapter description
    std::vector<std::string> ipv4_addresses;
    bool is_loopback = false;
};

struct LiveCaptureStats {
    uint64_t packets_captured = 0;
    uint64_t packets_dropped_driver = 0;
    uint64_t packets_dropped_iface = 0;
    uint64_t bytes_captured = 0;
};

// ============================================================================
// Windows Npcap Live Capture Wrapper (Runtime Dynamic Loading of wpcap.dll)
//
// Loads wpcap.dll dynamically on Windows so the project compiles cleanly even
// when the Npcap SDK is absent, and provides clear diagnostics if Npcap is
// not installed on the host.
// ============================================================================
class LiveCapture {
public:
    LiveCapture() = default;
    ~LiveCapture();

    LiveCapture(const LiveCapture&) = delete;
    LiveCapture& operator=(const LiveCapture&) = delete;

    // Checks whether Npcap (wpcap.dll) is available at runtime.
    static bool isNpcapAvailable(std::string& diagnostic_out);

    // Discovers available capture interfaces via pcap_findalldevs.
    static bool listInterfaces(std::vector<NetworkInterfaceInfo>& out, std::string& error_out);

    // Opens a live capture session on `interface_name`.
    bool open(const std::string& interface_name,
              int snaplen,
              bool promiscuous,
              int timeout_ms,
              std::string& error_out);

    // Runs blocking capture loop until stop() is called or `max_packets` reached (0 = unlimited).
    using PacketCallback = std::function<void(const RawPacketRecord&)>;
    bool captureLoop(const PacketCallback& cb, uint64_t max_packets, std::string& error_out);

    void stop();
    void close();

    LiveCaptureStats getStats() const;
    bool isOpen() const { return pcap_handle_ != nullptr; }

private:
    void* pcap_handle_ = nullptr;
    int datalink_type_ = 1;
    std::atomic<bool> stop_requested_{false};
    std::atomic<uint64_t> packets_captured_{0};
    std::atomic<uint64_t> bytes_captured_{0};
};

}  // namespace nexus
