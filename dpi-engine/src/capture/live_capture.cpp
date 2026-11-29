#include "capture/live_capture.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

#include <cstring>

namespace nexus {

namespace {

#ifdef _WIN32
struct PcapAddrRaw {
    PcapAddrRaw* next;
    sockaddr* addr;
    sockaddr* netmask;
    sockaddr* broadaddr;
    sockaddr* dstaddr;
};

struct PcapIfRaw {
    PcapIfRaw* next;
    char* name;
    char* description;
    PcapAddrRaw* addresses;
    unsigned int flags;
};

struct PcapPkthdrRaw {
    long tv_sec;
    long tv_usec;
    unsigned int caplen;
    unsigned int len;
};

struct PcapStatRaw {
    unsigned int ps_recv;
    unsigned int ps_drop;
    unsigned int ps_ifdrop;
};

using FnPcapFindAllDevs = int(__cdecl*)(PcapIfRaw** alldevsp, char* errbuf);
using FnPcapFreeAllDevs = void(__cdecl*)(PcapIfRaw* alldevs);
using FnPcapOpenLive = void*(__cdecl*)(const char* device, int snaplen, int promisc, int to_ms, char* errbuf);
using FnPcapClose = void(__cdecl*)(void* p);
using FnPcapNextEx = int(__cdecl*)(void* p, PcapPkthdrRaw** pkt_header, const unsigned char** pkt_data);
using FnPcapBreakLoop = void(__cdecl*)(void* p);
using FnPcapStats = int(__cdecl*)(void* p, PcapStatRaw* ps);
using FnPcapGetErr = char*(__cdecl*)(void* p);
using FnPcapDataLink = int(__cdecl*)(void* p);

struct WpcapApi {
    HMODULE dll = nullptr;
    FnPcapFindAllDevs findalldevs = nullptr;
    FnPcapFreeAllDevs freealldevs = nullptr;
    FnPcapOpenLive open_live = nullptr;
    FnPcapClose close = nullptr;
    FnPcapNextEx next_ex = nullptr;
    FnPcapBreakLoop breakloop = nullptr;
    FnPcapStats stats = nullptr;
    FnPcapGetErr geterr = nullptr;
    FnPcapDataLink datalink = nullptr;
    std::string load_error;

    static WpcapApi& instance() {
        static WpcapApi api;
        return api;
    }

    bool ensureLoaded(std::string& err_out) {
        if (dll) {
            err_out.clear();
            return true;
        }
        // Prefer System32\Npcap\wpcap.dll (Npcap default install path), then fallback to PATH
        char sys_dir[MAX_PATH]{};
        if (GetSystemDirectoryA(sys_dir, MAX_PATH) > 0) {
            std::string npcap_path = std::string(sys_dir) + "\\Npcap\\wpcap.dll";
            dll = LoadLibraryExA(npcap_path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        }
        if (!dll) {
            dll = LoadLibraryA("wpcap.dll");
        }
        if (!dll) {
            load_error = "Npcap (wpcap.dll) is not installed on this Windows host. "
                         "Install Npcap from https://npcap.com/ for live capture, "
                         "or use offline PCAP analysis mode.";
            err_out = load_error;
            return false;
        }

        auto loadSym = [&](const char* name) -> void* {
            return reinterpret_cast<void*>(GetProcAddress(dll, name));
        };
        findalldevs = reinterpret_cast<FnPcapFindAllDevs>(loadSym("pcap_findalldevs"));
        freealldevs = reinterpret_cast<FnPcapFreeAllDevs>(loadSym("pcap_freealldevs"));
        open_live = reinterpret_cast<FnPcapOpenLive>(loadSym("pcap_open_live"));
        close = reinterpret_cast<FnPcapClose>(loadSym("pcap_close"));
        next_ex = reinterpret_cast<FnPcapNextEx>(loadSym("pcap_next_ex"));
        breakloop = reinterpret_cast<FnPcapBreakLoop>(loadSym("pcap_breakloop"));
        stats = reinterpret_cast<FnPcapStats>(loadSym("pcap_stats"));
        geterr = reinterpret_cast<FnPcapGetErr>(loadSym("pcap_geterr"));
        datalink = reinterpret_cast<FnPcapDataLink>(loadSym("pcap_datalink"));

        if (!findalldevs || !freealldevs || !open_live || !close || !next_ex || !breakloop) {
            FreeLibrary(dll);
            dll = nullptr;
            load_error = "Loaded wpcap.dll is missing required pcap_* symbols";
            err_out = load_error;
            return false;
        }

        err_out.clear();
        return true;
    }
};
#endif

}  // namespace

LiveCapture::~LiveCapture() {
    close();
}

bool LiveCapture::isNpcapAvailable(std::string& diagnostic_out) {
#ifdef _WIN32
    return WpcapApi::instance().ensureLoaded(diagnostic_out);
#else
    diagnostic_out = "Windows Npcap live capture is only supported on Windows hosts";
    return false;
#endif
}

bool LiveCapture::listInterfaces(std::vector<NetworkInterfaceInfo>& out, std::string& error_out) {
    out.clear();
#ifdef _WIN32
    auto& api = WpcapApi::instance();
    if (!api.ensureLoaded(error_out)) {
        return false;
    }

    char errbuf[512]{};
    PcapIfRaw* alldevs = nullptr;
    if (api.findalldevs(&alldevs, errbuf) != 0) {
        error_out = std::string("pcap_findalldevs failed: ") + errbuf;
        return false;
    }

    for (PcapIfRaw* d = alldevs; d != nullptr; d = d->next) {
        NetworkInterfaceInfo info;
        info.name = d->name ? d->name : "";
        info.description = d->description ? d->description : info.name;
        info.is_loopback = (d->flags & 0x00000001U) != 0;

        for (PcapAddrRaw* a = d->addresses; a != nullptr; a = a->next) {
            if (!a->addr) continue;
            if (a->addr->sa_family == AF_INET) {
                char ip_buf[INET_ADDRSTRLEN]{};
                auto* sin = reinterpret_cast<sockaddr_in*>(a->addr);
                if (inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf))) {
                    info.ipv4_addresses.emplace_back(ip_buf);
                }
            }
        }
        out.push_back(std::move(info));
    }

    api.freealldevs(alldevs);
    error_out.clear();
    return true;
#else
    error_out = "Live interface discovery is only implemented for Windows Npcap";
    return false;
#endif
}

bool LiveCapture::open(const std::string& interface_name,
                       int snaplen,
                       bool promiscuous,
                       int timeout_ms,
                       std::string& error_out) {
    close();
#ifdef _WIN32
    auto& api = WpcapApi::instance();
    if (!api.ensureLoaded(error_out)) {
        return false;
    }

    char errbuf[512]{};
    void* handle = api.open_live(interface_name.c_str(), snaplen, promiscuous ? 1 : 0, timeout_ms, errbuf);
    if (!handle) {
        error_out = "Failed to open capture interface '" + interface_name + "': " + errbuf;
        return false;
    }

    int dlt = api.datalink ? api.datalink(handle) : 1;
    if (dlt != 1 && dlt != 0) {
        api.close(handle);
        error_out = "Interface '" + interface_name + "' link type " + std::to_string(dlt) +
                    " is unsupported (expected DLT_EN10MB=1 or DLT_NULL=0)";
        return false;
    }

    pcap_handle_ = handle;
    datalink_type_ = dlt;
    stop_requested_.store(false);
    packets_captured_.store(0);
    bytes_captured_.store(0);
    error_out.clear();
    return true;
#else
    (void)interface_name;
    (void)snaplen;
    (void)promiscuous;
    (void)timeout_ms;
    error_out = "Live capture is only implemented on Windows";
    return false;
#endif
}

bool LiveCapture::captureLoop(const PacketCallback& cb, uint64_t max_packets, std::string& error_out) {
    error_out.clear();
#ifdef _WIN32
    if (!pcap_handle_) {
        error_out = "LiveCapture is not open";
        return false;
    }
    auto& api = WpcapApi::instance();

    while (!stop_requested_.load()) {
        PcapPkthdrRaw* hdr = nullptr;
        const unsigned char* pkt_data = nullptr;
        int rc = api.next_ex(pcap_handle_, &hdr, &pkt_data);
        if (rc == 0) {
            continue;  // Read timeout
        }
        if (rc == 1 && hdr && pkt_data) {
            RawPacketRecord rec;
            rec.timestamp_us = static_cast<uint64_t>(hdr->tv_sec) * 1000000ULL +
                               static_cast<uint64_t>(hdr->tv_usec);
            if (datalink_type_ == 0 && hdr->caplen > 4) {
                // Convert Npcap DLT_NULL (4-byte host-order address family) into synthetic Ethernet frame
                uint32_t family = 0;
                std::memcpy(&family, pkt_data, 4);
                uint16_t ether_type = (family == 2) ? 0x0800 : 0x86DD;  // AF_INET=2, else IPv6
                size_t ip_len = hdr->caplen - 4;
                rec.data.resize(14 + ip_len);
                std::memset(rec.data.data(), 0, 12);
                rec.data[12] = static_cast<uint8_t>((ether_type >> 8) & 0xFF);
                rec.data[13] = static_cast<uint8_t>(ether_type & 0xFF);
                std::memcpy(rec.data.data() + 14, pkt_data + 4, ip_len);
                rec.original_len = hdr->len > 4 ? (hdr->len - 4 + 14) : static_cast<uint32_t>(rec.data.size());
            } else {
                rec.original_len = hdr->len;
                rec.data.assign(pkt_data, pkt_data + hdr->caplen);
            }

            uint64_t count = packets_captured_.fetch_add(1) + 1;
            bytes_captured_.fetch_add(rec.data.size());
            if (cb) cb(rec);

            if (max_packets > 0 && count >= max_packets) {
                break;
            }
            continue;
        }
        if (rc == -2) {
            break;  // pcap_breakloop requested
        }
        error_out = api.geterr ? std::string("Capture error: ") + api.geterr(pcap_handle_)
                               : "Capture error in pcap_next_ex";
        return false;
    }
    return true;
#else
    (void)cb;
    (void)max_packets;
    error_out = "Live capture is only implemented on Windows";
    return false;
#endif
}

void LiveCapture::stop() {
    stop_requested_.store(true);
#ifdef _WIN32
    if (pcap_handle_) {
        auto& api = WpcapApi::instance();
        if (api.breakloop) {
            api.breakloop(pcap_handle_);
        }
    }
#endif
}

void LiveCapture::close() {
    stop();
#ifdef _WIN32
    if (pcap_handle_) {
        auto& api = WpcapApi::instance();
        if (api.close) {
            api.close(pcap_handle_);
        }
        pcap_handle_ = nullptr;
    }
#endif
}

LiveCaptureStats LiveCapture::getStats() const {
    LiveCaptureStats s;
    s.packets_captured = packets_captured_.load();
    s.bytes_captured = bytes_captured_.load();
#ifdef _WIN32
    if (pcap_handle_) {
        auto& api = WpcapApi::instance();
        if (api.stats) {
            PcapStatRaw raw_stats{};
            if (api.stats(pcap_handle_, &raw_stats) == 0) {
                s.packets_dropped_driver = raw_stats.ps_drop;
                s.packets_dropped_iface = raw_stats.ps_ifdrop;
            }
        }
    }
#endif
    return s;
}

}  // namespace nexus
