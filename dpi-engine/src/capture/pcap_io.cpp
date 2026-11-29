#include "capture/pcap_io.hpp"
#include <algorithm>

namespace nexus {

namespace {
constexpr uint32_t PCAP_MAGIC_USEC_NATIVE = 0xa1b2c3d4;
constexpr uint32_t PCAP_MAGIC_USEC_SWAPPED = 0xd4c3b2a1;
constexpr uint32_t PCAP_MAGIC_NSEC_NATIVE = 0xa1b23c4d;
constexpr uint32_t PCAP_MAGIC_NSEC_SWAPPED = 0x4d3cb2a1;
constexpr uint32_t MAX_SUPPORTED_PACKET_BYTES = 262144;  // 256 KB
}  // namespace

PcapFileReader::~PcapFileReader() {
    close();
}

uint16_t PcapFileReader::swap16(uint16_t v) {
    return static_cast<uint16_t>(((v & 0xFF00U) >> 8) | ((v & 0x00FFU) << 8));
}

uint32_t PcapFileReader::swap32(uint32_t v) {
    return ((v & 0xFF000000U) >> 24) |
           ((v & 0x00FF0000U) >> 8) |
           ((v & 0x0000FF00U) << 8) |
           ((v & 0x000000FFU) << 24);
}

bool PcapFileReader::open(const std::string& filename, std::string& error_out) {
    close();
    error_out.clear();

    file_.open(filename, std::ios::binary);
    if (!file_.is_open()) {
        error_out = "Could not open PCAP file: " + filename;
        return false;
    }

    file_.read(reinterpret_cast<char*>(&header_), sizeof(header_));
    if (!file_.good()) {
        error_out = "Failed to read 24-byte PCAP global header from: " + filename;
        close();
        return false;
    }

    if (header_.magic_number == PCAP_MAGIC_USEC_NATIVE) {
        swap_bytes_ = false;
        nanosecond_ts_ = false;
    } else if (header_.magic_number == PCAP_MAGIC_USEC_SWAPPED) {
        swap_bytes_ = true;
        nanosecond_ts_ = false;
    } else if (header_.magic_number == PCAP_MAGIC_NSEC_NATIVE) {
        swap_bytes_ = false;
        nanosecond_ts_ = true;
    } else if (header_.magic_number == PCAP_MAGIC_NSEC_SWAPPED) {
        swap_bytes_ = true;
        nanosecond_ts_ = true;
    } else {
        error_out = "Invalid PCAP magic number (expected classic libpcap format, not pcapng)";
        close();
        return false;
    }

    if (swap_bytes_) {
        header_.version_major = swap16(header_.version_major);
        header_.version_minor = swap16(header_.version_minor);
        header_.thiszone = static_cast<int32_t>(swap32(static_cast<uint32_t>(header_.thiszone)));
        header_.sigfigs = swap32(header_.sigfigs);
        header_.snaplen = swap32(header_.snaplen);
        header_.network = swap32(header_.network);
        header_.magic_number = nanosecond_ts_ ? PCAP_MAGIC_NSEC_NATIVE : PCAP_MAGIC_USEC_NATIVE;
    }

    if (header_.network != 1) {
        error_out = "Unsupported PCAP link type " + std::to_string(header_.network) +
                    " (only Ethernet link type 1 is supported)";
        close();
        return false;
    }

    return true;
}

void PcapFileReader::close() {
    if (file_.is_open()) {
        file_.close();
    }
    swap_bytes_ = false;
    nanosecond_ts_ = false;
}

bool PcapFileReader::readNext(RawPacketRecord& out, std::string& error_out) {
    error_out.clear();
    if (!file_.is_open()) {
        error_out = "PCAP reader is not open";
        return false;
    }

    PcapPacketHeader pkt_hdr{};
    file_.read(reinterpret_cast<char*>(&pkt_hdr), sizeof(pkt_hdr));
    std::streamsize header_read = file_.gcount();
    if (header_read == 0 && file_.eof()) {
        return false;  // Clean EOF
    }
    if (header_read != static_cast<std::streamsize>(sizeof(pkt_hdr))) {
        error_out = "Truncated PCAP packet header at end of file";
        return false;
    }

    if (swap_bytes_) {
        pkt_hdr.ts_sec = swap32(pkt_hdr.ts_sec);
        pkt_hdr.ts_usec = swap32(pkt_hdr.ts_usec);
        pkt_hdr.incl_len = swap32(pkt_hdr.incl_len);
        pkt_hdr.orig_len = swap32(pkt_hdr.orig_len);
    }

    uint32_t max_allowed = std::min(header_.snaplen > 0 ? header_.snaplen : MAX_SUPPORTED_PACKET_BYTES,
                                    MAX_SUPPORTED_PACKET_BYTES);
    if (pkt_hdr.incl_len > max_allowed) {
        error_out = "Corrupt PCAP packet length: " + std::to_string(pkt_hdr.incl_len);
        return false;
    }

    out.data.resize(pkt_hdr.incl_len);
    if (pkt_hdr.incl_len > 0) {
        file_.read(reinterpret_cast<char*>(out.data.data()), pkt_hdr.incl_len);
        if (file_.gcount() != static_cast<std::streamsize>(pkt_hdr.incl_len)) {
            error_out = "Truncated PCAP packet payload";
            return false;
        }
    }

    uint64_t subsec_us = nanosecond_ts_ ? (pkt_hdr.ts_usec / 1000ULL) : pkt_hdr.ts_usec;
    out.timestamp_us = static_cast<uint64_t>(pkt_hdr.ts_sec) * 1000000ULL + subsec_us;
    out.original_len = pkt_hdr.orig_len;
    return true;
}

PcapFileWriter::~PcapFileWriter() {
    close();
}

bool PcapFileWriter::open(const std::string& filename, const PcapGlobalHeader& header, std::string& error_out) {
    close();
    error_out.clear();

    file_.open(filename, std::ios::binary | std::ios::trunc);
    if (!file_.is_open()) {
        error_out = "Could not open output PCAP file: " + filename;
        return false;
    }

    PcapGlobalHeader normalized = header;
    nanosecond_ts_ = (header.magic_number == PCAP_MAGIC_NSEC_NATIVE);
    if (normalized.magic_number != PCAP_MAGIC_USEC_NATIVE &&
        normalized.magic_number != PCAP_MAGIC_NSEC_NATIVE) {
        normalized.magic_number = PCAP_MAGIC_USEC_NATIVE;
        nanosecond_ts_ = false;
    }
    if (normalized.version_major == 0) {
        normalized.version_major = 2;
        normalized.version_minor = 4;
    }
    if (normalized.snaplen == 0) {
        normalized.snaplen = 65535;
    }
    if (normalized.network == 0) {
        normalized.network = 1;
    }

    file_.write(reinterpret_cast<const char*>(&normalized), sizeof(normalized));
    if (!file_.good()) {
        error_out = "Failed writing PCAP global header to: " + filename;
        close();
        return false;
    }
    return true;
}

bool PcapFileWriter::writePacket(uint64_t timestamp_us, uint32_t original_len, const std::vector<uint8_t>& data) {
    if (!file_.is_open()) return false;
    PcapPacketHeader hdr{};
    hdr.ts_sec = static_cast<uint32_t>(timestamp_us / 1000000ULL);
    uint32_t rem_us = static_cast<uint32_t>(timestamp_us % 1000000ULL);
    hdr.ts_usec = nanosecond_ts_ ? (rem_us * 1000U) : rem_us;
    hdr.incl_len = static_cast<uint32_t>(data.size());
    hdr.orig_len = original_len >= hdr.incl_len ? original_len : hdr.incl_len;

    file_.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
    if (!data.empty()) {
        file_.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    return file_.good();
}

void PcapFileWriter::close() {
    if (file_.is_open()) {
        file_.flush();
        file_.close();
    }
}

}  // namespace nexus
