#pragma once

#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

namespace nexus {

#pragma pack(push, 1)
struct PcapGlobalHeader {
    uint32_t magic_number = 0xa1b2c3d4;
    uint16_t version_major = 2;
    uint16_t version_minor = 4;
    int32_t thiszone = 0;
    uint32_t sigfigs = 0;
    uint32_t snaplen = 65535;
    uint32_t network = 1;  // 1 = LINKTYPE_ETHERNET
};

struct PcapPacketHeader {
    uint32_t ts_sec = 0;
    uint32_t ts_usec = 0;
    uint32_t incl_len = 0;
    uint32_t orig_len = 0;
};
#pragma pack(pop)

struct RawPacketRecord {
    uint64_t timestamp_us = 0;
    uint32_t original_len = 0;
    std::vector<uint8_t> data;
};

class PcapFileReader {
public:
    PcapFileReader() = default;
    ~PcapFileReader();

    PcapFileReader(const PcapFileReader&) = delete;
    PcapFileReader& operator=(const PcapFileReader&) = delete;

    bool open(const std::string& filename, std::string& error_out);
    void close();

    // Returns true if a packet was read, false on clean EOF or error.
    // On error, error_out is non-empty.
    bool readNext(RawPacketRecord& out, std::string& error_out);

    bool isOpen() const { return file_.is_open(); }
    const PcapGlobalHeader& globalHeader() const { return header_; }
    bool isNanosecondTimestamps() const { return nanosecond_ts_; }

private:
    std::ifstream file_;
    PcapGlobalHeader header_{};
    bool swap_bytes_ = false;
    bool nanosecond_ts_ = false;

    static uint16_t swap16(uint16_t v);
    static uint32_t swap32(uint32_t v);
};

class PcapFileWriter {
public:
    PcapFileWriter() = default;
    ~PcapFileWriter();

    PcapFileWriter(const PcapFileWriter&) = delete;
    PcapFileWriter& operator=(const PcapFileWriter&) = delete;

    bool open(const std::string& filename, const PcapGlobalHeader& header, std::string& error_out);
    bool writePacket(uint64_t timestamp_us, uint32_t original_len, const std::vector<uint8_t>& data);
    void close();
    bool isOpen() const { return file_.is_open(); }

private:
    std::ofstream file_;
    bool nanosecond_ts_ = false;
};

}  // namespace nexus
