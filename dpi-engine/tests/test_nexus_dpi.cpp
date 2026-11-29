#include "capture/live_capture.hpp"
#include "capture/pcap_io.hpp"
#include "classifier/app_classifier.hpp"
#include "classifier/dpi_extractors.hpp"
#include "common/types.hpp"
#include "flow/flow_tracker.hpp"
#include "parser/packet_parser.hpp"
#include "parser/tcp_reassembler.hpp"
#include "security/rule_engine.hpp"
#include "security/threat_detector.hpp"
#include "threading/bounded_queue.hpp"
#include "threading/worker_pool.hpp"

#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

using namespace nexus;

namespace {

int g_tests_run = 0;
int g_tests_failed = 0;

#define TEST_CHECK(cond, msg)                                                      \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "  [FAIL] " << __FUNCTION__ << ":" << __LINE__ << " -> " \
                      << (msg) << "\n";                                            \
            return false;                                                          \
        }                                                                          \
    } while (0)

std::vector<uint8_t> makeEthernet(const uint8_t src[6], const uint8_t dst[6], uint16_t ethertype) {
    std::vector<uint8_t> buf(14);
    std::memcpy(buf.data(), dst, 6);
    std::memcpy(buf.data() + 6, src, 6);
    buf[12] = static_cast<uint8_t>((ethertype >> 8) & 0xFF);
    buf[13] = static_cast<uint8_t>(ethertype & 0xFF);
    return buf;
}

std::vector<uint8_t> makeIPv4(const std::string& src, const std::string& dst,
                              uint8_t proto, uint16_t payload_len, uint16_t flags_frag = 0x4000) {
    auto s = IpAddress::fromString(src);
    auto d = IpAddress::fromString(dst);
    std::vector<uint8_t> ip(20, 0);
    ip[0] = 0x45;
    uint16_t total = static_cast<uint16_t>(20 + payload_len);
    ip[2] = static_cast<uint8_t>(total >> 8);
    ip[3] = static_cast<uint8_t>(total & 0xFF);
    ip[6] = static_cast<uint8_t>(flags_frag >> 8);
    ip[7] = static_cast<uint8_t>(flags_frag & 0xFF);
    ip[8] = 64;
    ip[9] = proto;
    std::memcpy(ip.data() + 12, s->bytes.data(), 4);
    std::memcpy(ip.data() + 16, d->bytes.data(), 4);
    return ip;
}

std::vector<uint8_t> makeIPv6(const std::string& src, const std::string& dst,
                              uint8_t next_hdr, uint16_t payload_len) {
    auto s = IpAddress::fromString(src);
    auto d = IpAddress::fromString(dst);
    std::vector<uint8_t> ip6(40, 0);
    ip6[0] = 0x60;
    ip6[4] = static_cast<uint8_t>(payload_len >> 8);
    ip6[5] = static_cast<uint8_t>(payload_len & 0xFF);
    ip6[6] = next_hdr;
    ip6[7] = 64;
    std::memcpy(ip6.data() + 8, s->bytes.data(), 16);
    std::memcpy(ip6.data() + 24, d->bytes.data(), 16);
    return ip6;
}

std::vector<uint8_t> makeTCP(uint16_t sport, uint16_t dport, uint32_t seq, uint32_t ack, uint8_t flags) {
    std::vector<uint8_t> tcp(20, 0);
    tcp[0] = static_cast<uint8_t>(sport >> 8);
    tcp[1] = static_cast<uint8_t>(sport & 0xFF);
    tcp[2] = static_cast<uint8_t>(dport >> 8);
    tcp[3] = static_cast<uint8_t>(dport & 0xFF);
    tcp[4] = static_cast<uint8_t>((seq >> 24) & 0xFF);
    tcp[5] = static_cast<uint8_t>((seq >> 16) & 0xFF);
    tcp[6] = static_cast<uint8_t>((seq >> 8) & 0xFF);
    tcp[7] = static_cast<uint8_t>(seq & 0xFF);
    tcp[8] = static_cast<uint8_t>((ack >> 24) & 0xFF);
    tcp[9] = static_cast<uint8_t>((ack >> 16) & 0xFF);
    tcp[10] = static_cast<uint8_t>((ack >> 8) & 0xFF);
    tcp[11] = static_cast<uint8_t>(ack & 0xFF);
    tcp[12] = 0x50;  // data offset = 5 (20 bytes)
    tcp[13] = flags;
    tcp[14] = 0xFF;
    tcp[15] = 0xFF;
    return tcp;
}

std::vector<uint8_t> makeUDP(uint16_t sport, uint16_t dport, uint16_t payload_len) {
    std::vector<uint8_t> udp(8, 0);
    uint16_t ulen = static_cast<uint16_t>(8 + payload_len);
    udp[0] = static_cast<uint8_t>(sport >> 8);
    udp[1] = static_cast<uint8_t>(sport & 0xFF);
    udp[2] = static_cast<uint8_t>(dport >> 8);
    udp[3] = static_cast<uint8_t>(dport & 0xFF);
    udp[4] = static_cast<uint8_t>(ulen >> 8);
    udp[5] = static_cast<uint8_t>(ulen & 0xFF);
    return udp;
}

std::vector<uint8_t> makeTlsClientHello(const std::string& sni) {
    std::vector<uint8_t> sni_ext;
    uint16_t name_len = static_cast<uint16_t>(sni.size());
    uint16_t list_len = static_cast<uint16_t>(3 + name_len);
    uint16_t ext_len = static_cast<uint16_t>(2 + list_len);
    // Ext type 0x0000
    sni_ext.push_back(0x00);
    sni_ext.push_back(0x00);
    sni_ext.push_back(static_cast<uint8_t>(ext_len >> 8));
    sni_ext.push_back(static_cast<uint8_t>(ext_len & 0xFF));
    sni_ext.push_back(static_cast<uint8_t>(list_len >> 8));
    sni_ext.push_back(static_cast<uint8_t>(list_len & 0xFF));
    sni_ext.push_back(0x00);  // hostname
    sni_ext.push_back(static_cast<uint8_t>(name_len >> 8));
    sni_ext.push_back(static_cast<uint8_t>(name_len & 0xFF));
    sni_ext.insert(sni_ext.end(), sni.begin(), sni.end());

    std::vector<uint8_t> ch_body;
    // Version TLS 1.2
    ch_body.push_back(0x03);
    ch_body.push_back(0x03);
    // Random (32 bytes)
    ch_body.insert(ch_body.end(), 32, 0xAB);
    // Session ID len = 0
    ch_body.push_back(0x00);
    // Cipher suites len = 2 (TLS_AES_128_GCM_SHA256)
    ch_body.push_back(0x00);
    ch_body.push_back(0x02);
    ch_body.push_back(0x13);
    ch_body.push_back(0x01);
    // Compression len = 1, null
    ch_body.push_back(0x01);
    ch_body.push_back(0x00);
    // Extensions length
    uint16_t exts_len = static_cast<uint16_t>(sni_ext.size());
    ch_body.push_back(static_cast<uint8_t>(exts_len >> 8));
    ch_body.push_back(static_cast<uint8_t>(exts_len & 0xFF));
    ch_body.insert(ch_body.end(), sni_ext.begin(), sni_ext.end());

    // Handshake header
    uint32_t hs_len = static_cast<uint32_t>(ch_body.size());
    std::vector<uint8_t> hs;
    hs.push_back(0x01);
    hs.push_back(static_cast<uint8_t>((hs_len >> 16) & 0xFF));
    hs.push_back(static_cast<uint8_t>((hs_len >> 8) & 0xFF));
    hs.push_back(static_cast<uint8_t>(hs_len & 0xFF));
    hs.insert(hs.end(), ch_body.begin(), ch_body.end());

    // TLS record header
    uint16_t rec_len = static_cast<uint16_t>(hs.size());
    std::vector<uint8_t> rec;
    rec.push_back(0x16);
    rec.push_back(0x03);
    rec.push_back(0x01);
    rec.push_back(static_cast<uint8_t>(rec_len >> 8));
    rec.push_back(static_cast<uint8_t>(rec_len & 0xFF));
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

std::vector<uint8_t> concat(std::initializer_list<std::vector<uint8_t>> parts) {
    std::vector<uint8_t> out;
    for (const auto& p : parts) {
        out.insert(out.end(), p.begin(), p.end());
    }
    return out;
}

bool testEthernetAndVlanParsing() {
    uint8_t smac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    uint8_t dmac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    auto eth = makeEthernet(smac, dmac, Ether::VLAN_8021Q);
    std::vector<uint8_t> vlan = {0x00, 0x64, 0x08, 0x00};  // VLAN 100, inner IPv4
    auto tcp = makeTCP(12345, 80, 100, 0, TcpFlag::SYN);
    auto ip = makeIPv4("10.0.0.1", "10.0.0.2", Proto::TCP, static_cast<uint16_t>(tcp.size()));
    auto frame = concat({eth, vlan, ip, tcp});

    ParsedPacket p;
    TEST_CHECK(PacketParser::parse(frame.data(), frame.size(), 1000, static_cast<uint32_t>(frame.size()), p),
               "VLAN IPv4 TCP packet should parse");
    TEST_CHECK(p.has_vlan && p.vlan_id == 100, "VLAN ID should be 100");
    TEST_CHECK(p.has_ip && p.ip_version == 4, "Should be IPv4");
    TEST_CHECK(p.src_ip.toString() == "10.0.0.1", "Src IP mismatch");
    TEST_CHECK(p.dst_ip.toString() == "10.0.0.2", "Dst IP mismatch");
    TEST_CHECK(p.has_tcp && p.src_port == 12345 && p.dst_port == 80, "TCP ports mismatch");
    return true;
}

bool testIPv4PaddingAndFragmentation() {
    uint8_t smac[6] = {1, 2, 3, 4, 5, 6};
    uint8_t dmac[6] = {6, 5, 4, 3, 2, 1};
    auto eth = makeEthernet(smac, dmac, Ether::IPV4);
    std::vector<uint8_t> payload = {'H', 'i'};
    auto udp = makeUDP(5000, 5353, static_cast<uint16_t>(payload.size()));
    auto ip = makeIPv4("192.168.1.10", "224.0.0.251", Proto::UDP,
                       static_cast<uint16_t>(udp.size() + payload.size()));
    std::vector<uint8_t> trailer(16, 0x00);  // Ethernet frame padding trailer
    auto frame = concat({eth, ip, udp, payload, trailer});

    ParsedPacket p;
    TEST_CHECK(PacketParser::parse(frame.data(), frame.size(), 2000, static_cast<uint32_t>(frame.size()), p),
               "Padded IPv4 UDP packet should parse");
    TEST_CHECK(p.has_udp && p.payload_length == 2, "Payload length must exclude Ethernet padding");

    // Non-first IPv4 fragment (offset > 0) must not fail or misparse garbage as TCP
    auto frag_ip = makeIPv4("192.168.1.10", "8.8.8.8", Proto::TCP, 8, 0x0005);
    std::vector<uint8_t> frag_data(8, 0xFF);
    auto frag_frame = concat({eth, frag_ip, frag_data});
    ParsedPacket fp;
    TEST_CHECK(PacketParser::parse(frag_frame.data(), frag_frame.size(), 3000,
                                   static_cast<uint32_t>(frag_frame.size()), fp),
               "IPv4 non-first fragment should parse safely at L3");
    TEST_CHECK(fp.is_fragment && !fp.has_tcp, "Non-first fragment must not parse L4 TCP");
    return true;
}

bool testIPv6Parsing() {
    uint8_t smac[6] = {1, 2, 3, 4, 5, 6};
    uint8_t dmac[6] = {6, 5, 4, 3, 2, 1};
    auto eth = makeEthernet(smac, dmac, Ether::IPV6);
    std::vector<uint8_t> payload = {'G', 'E', 'T', ' ', '/', ' ', 'H', 'T', 'T', 'P', '/', '1', '.', '1', '\r', '\n',
                                    'H', 'o', 's', 't', ':', ' ', 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', '\r', '\n', '\r', '\n'};
    auto tcp = makeTCP(51000, 80, 1, 1, TcpFlag::PSH | TcpFlag::ACK);
    auto ip6 = makeIPv6("2001:db8::1", "2001:4860:4860::8888", Proto::TCP,
                        static_cast<uint16_t>(tcp.size() + payload.size()));
    auto frame = concat({eth, ip6, tcp, payload});

    ParsedPacket p;
    TEST_CHECK(PacketParser::parse(frame.data(), frame.size(), 4000, static_cast<uint32_t>(frame.size()), p),
               "IPv6 TCP packet should parse");
    TEST_CHECK(p.has_ip && p.ip_version == 6, "Should be IPv6");
    TEST_CHECK(p.src_ip.toString() == "2001:db8::1", "IPv6 src mismatch: " + p.src_ip.toString());
    TEST_CHECK(p.dst_ip.toString() == "2001:4860:4860::8888", "IPv6 dst mismatch");
    TEST_CHECK(p.has_tcp && p.dst_port == 80 && p.payload_length == payload.size(), "IPv6 TCP payload mismatch");
    return true;
}

bool testInvalidPackets() {
    ParsedPacket p;
    // Empty & null
    TEST_CHECK(!PacketParser::parse(nullptr, 0, 0, 0, p), "Null packet must fail");
    uint8_t tiny[10] = {};
    TEST_CHECK(!PacketParser::parse(tiny, sizeof(tiny), 0, 10, p), "Short Ethernet must fail");

    // IPv4 IHL < 5
    uint8_t smac[6] = {1, 2, 3, 4, 5, 6};
    uint8_t dmac[6] = {6, 5, 4, 3, 2, 1};
    auto eth = makeEthernet(smac, dmac, Ether::IPV4);
    auto bad_ip = makeIPv4("1.2.3.4", "5.6.7.8", Proto::TCP, 20);
    bad_ip[0] = 0x43;  // IHL=3 (<5)
    auto frame = concat({eth, bad_ip, std::vector<uint8_t>(20, 0)});
    TEST_CHECK(!PacketParser::parse(frame.data(), frame.size(), 0, static_cast<uint32_t>(frame.size()), p),
               "IPv4 IHL < 5 must fail");

    // TCP data_offset < 5
    auto good_ip = makeIPv4("1.2.3.4", "5.6.7.8", Proto::TCP, 20);
    auto bad_tcp = makeTCP(1000, 443, 1, 0, TcpFlag::SYN);
    bad_tcp[12] = 0x20;  // data_offset = 2 (<5)
    auto frame2 = concat({eth, good_ip, bad_tcp});
    TEST_CHECK(!PacketParser::parse(frame2.data(), frame2.size(), 0, static_cast<uint32_t>(frame2.size()), p),
               "TCP data_offset < 5 must fail");

    // QUIC short/invalid buffer safety (regression test for old OOB underflow)
    uint8_t short_quic[4] = {0x01, 0x01, 0x01, 0x01};
    auto qres = QuicExtractor::inspect(short_quic, sizeof(short_quic));
    TEST_CHECK(!qres.is_quic_long_header, "Short buffer must not match QUIC");
    return true;
}

bool testTcpReassemblyAndSegmentedTlsSni() {
    auto ch = makeTlsClientHello("www.youtube.com");
    TEST_CHECK(ch.size() > 40, "ClientHello length check");

    // Split ClientHello into 3 segments and deliver out of order!
    size_t split1 = 20;
    size_t split2 = 55;
    TcpDirectionStream stream(32768);
    // SYN
    stream.onSegment(1000, nullptr, 0, true);
    // Segment 3 first (out of order)
    stream.onSegment(1001 + static_cast<uint32_t>(split2), ch.data() + split2, ch.size() - split2, false);
    TEST_CHECK(stream.buffer().empty(), "No contiguous bytes before seq 1001 arrives");
    // Segment 1
    stream.onSegment(1001, ch.data(), split1, false);
    TEST_CHECK(stream.buffer().size() == split1, "First segment buffered");
    // Overlapping segment 2 (overlaps 5 bytes with seg 1 and bridges to seg 3!)
    stream.onSegment(1001 + static_cast<uint32_t>(split1 - 5),
                     ch.data() + split1 - 5, (split2 - split1) + 5, false);
    TEST_CHECK(stream.buffer().size() == ch.size(), "All segments reassembled contiguously");

    TlsInspectResult tls = TlsExtractor::inspectClientHello(stream.buffer().data(), stream.buffer().size());
    TEST_CHECK(tls.is_client_hello && tls.sni.has_value(), "Segmented/OOO SNI extraction failed");
    TEST_CHECK(*tls.sni == "www.youtube.com", "Extracted SNI mismatch");
    return true;
}

bool testHttpAndClassificationAccuracy() {
    const char* req = "GET /index.html HTTP/1.1\r\nHost: www.microsoft.com:80\r\nUser-Agent: test\r\n\r\n";
    HttpInspectResult h = HttpExtractor::inspect(reinterpret_cast<const uint8_t*>(req), std::strlen(req));
    TEST_CHECK(h.is_http_request && h.host.has_value() && *h.host == "www.microsoft.com",
               "HTTP Host extraction failed");

    // Boundary-safe app mapping regression checks!
    TEST_CHECK(AppClassifier::mapDomainToApp("www.microsoft.com", false) == AppType::MICROSOFT,
               "www.microsoft.com must map to Microsoft (not Twitter/t.co!)");
    TEST_CHECK(AppClassifier::mapDomainToApp("www.netflix.com", false) == AppType::NETFLIX,
               "www.netflix.com must map to Netflix (not Twitter/x.com!)");
    TEST_CHECK(AppClassifier::mapDomainToApp("example.com", true) == AppType::HTTP,
               "Unknown HTTP domain must map to HTTP (not HTTPS!)");
    TEST_CHECK(AppClassifier::mapDomainToApp("paws.org", false) == AppType::HTTPS,
               "paws.org must NOT match Amazon/AWS");
    return true;
}

bool testBidirectionalFlowTrackingAndHashing() {
    auto c_ip = *IpAddress::fromString("192.168.1.100");
    auto s_ip = *IpAddress::fromString("142.250.185.110");
    auto k1 = CanonicalFlowKey::fromEndpoints(c_ip, 54321, s_ip, 443, Proto::TCP);
    auto k2 = CanonicalFlowKey::fromEndpoints(s_ip, 443, c_ip, 54321, Proto::TCP);

    TEST_CHECK(k1 == k2, "Forward and reverse 5-tuples must produce identical CanonicalFlowKey");
    CanonicalFlowKeyHash hasher;
    TEST_CHECK(hasher(k1) == hasher(k2), "Forward and reverse hashes must match");

    FlowTable ft(0, 100, 60000000ULL);
    ParsedPacket pkt_out;
    pkt_out.has_ip = true;
    pkt_out.has_tcp = true;
    pkt_out.src_ip = c_ip;
    pkt_out.dst_ip = s_ip;
    pkt_out.src_port = 54321;
    pkt_out.dst_port = 443;
    pkt_out.protocol = Proto::TCP;
    pkt_out.captured_len = 60;
    pkt_out.timestamp_us = 1000000ULL;

    bool created = false;
    FlowRecord& f1 = ft.getOrCreate(pkt_out, k1, created);
    TEST_CHECK(created, "First packet creates flow");
    ft.updateStats(f1, pkt_out);

    ParsedPacket pkt_in = pkt_out;
    pkt_in.src_ip = s_ip;
    pkt_in.dst_ip = c_ip;
    pkt_in.src_port = 443;
    pkt_in.dst_port = 54321;
    pkt_in.captured_len = 74;
    pkt_in.timestamp_us = 2500000ULL;

    FlowRecord& f2 = ft.getOrCreate(pkt_in, k2, created);
    TEST_CHECK(!created && f1.flow_id == f2.flow_id, "Reverse packet must match same flow");
    ft.updateStats(f2, pkt_in);
    TEST_CHECK(f2.packets_c2s == 1 && f2.packets_s2c == 1, "Bidirectional packet counters mismatch");
    TEST_CHECK(f2.bytes_c2s == 60 && f2.bytes_s2c == 74, "Bidirectional byte counters mismatch");
    TEST_CHECK(f2.durationUs() == 1500000ULL, "Flow duration should use packet timestamps");
    return true;
}

bool testDomainBoundaryAndRuleEngine() {
    TEST_CHECK(RuleEngine::domainMatches("www.facebook.com", "*.facebook.com"),
               "Wildcard should match subdomain");
    TEST_CHECK(RuleEngine::domainMatches("facebook.com", "*.facebook.com"),
               "Wildcard should match apex domain");
    TEST_CHECK(!RuleEngine::domainMatches("badfacebook.com", "*.facebook.com"),
               "Wildcard must respect label boundary");
    TEST_CHECK(!RuleEngine::domainMatches("sub.example.com", "example.com"),
               "Exact rule must not match subdomain without wildcard");
    TEST_CHECK(RuleEngine::domainMatches("EXAMPLE.COM.", "example.com"),
               "Domain match should be case-insensitive and strip trailing dot");

    RuleEngine rules;
    FirewallRule allow_yt;
    allow_yt.id = "allow-yt";
    allow_yt.type = RuleType::DOMAIN;
    allow_yt.value = "*.youtube.com";
    allow_yt.action = RuleAction::ALLOW;
    allow_yt.priority = 10;
    std::string err;
    TEST_CHECK(rules.addRule(allow_yt, err), "Add allow rule: " + err);

    FirewallRule block_yt;
    block_yt.id = "block-yt";
    block_yt.type = RuleType::APP;
    block_yt.value = "YouTube";
    block_yt.action = RuleAction::BLOCK;
    block_yt.priority = 50;
    TEST_CHECK(rules.addRule(block_yt, err), "Add block rule: " + err);

    FirewallRule expired_rule;
    expired_rule.id = "expired-block";
    expired_rule.type = RuleType::PORT;
    expired_rule.value = "443";
    expired_rule.action = RuleAction::BLOCK;
    expired_rule.priority = 1;
    expired_rule.expires_at = 100;  // Expired long ago
    TEST_CHECK(rules.addRule(expired_rule, err), "Add expired rule");

    ParsedPacket pkt;
    pkt.has_ip = true;
    pkt.src_ip = *IpAddress::fromString("192.168.1.10");
    pkt.dst_ip = *IpAddress::fromString("142.250.185.110");
    pkt.dst_port = 443;
    pkt.protocol = Proto::TCP;

    FlowRecord flow;
    flow.app_type = AppType::YOUTUBE;
    flow.domain = "www.youtube.com";

    auto res = rules.evaluate(pkt, flow, 1700000000ULL);
    TEST_CHECK(res.matched && res.action == PacketAction::ALLOW && res.rule_id == "allow-yt",
               "Higher-priority ALLOW rule must win and expired rule must be skipped");

    rules.setRuleEnabled("allow-yt", false);
    auto res2 = rules.evaluate(pkt, flow, 1700000000ULL);
    TEST_CHECK(res2.matched && res2.action == PacketAction::BLOCK && res2.rule_id == "block-yt",
               "Disabling allow rule should fall through to block rule");
    return true;
}

bool testBoundedQueueDrainOnShutdown() {
    BoundedQueue<int> q(64);
    for (int i = 0; i < 50; ++i) {
        TEST_CHECK(q.push(i), "Push should succeed before close");
    }
    q.close();
    TEST_CHECK(!q.push(999), "Push after close must fail");

    int sum = 0;
    int count = 0;
    std::thread consumer([&]() {
        while (auto v = q.pop()) {
            sum += *v;
            count++;
        }
    });
    consumer.join();
    TEST_CHECK(count == 50 && sum == (49 * 50) / 2, "All 50 items must drain after close()");
    return true;
}

bool testThreatDetectorHeuristics() {
    HeuristicThresholds thresh;
    thresh.port_scan_unique_ports = 5;
    thresh.syn_rate_count = 10;
    thresh.conn_frequency_count = 8;
    thresh.dns_nxdomain_count = 3;
    thresh.failure_rst_count = 4;
    thresh.volume_spike_bytes = 5000;
    ThreatDetector det(0, thresh);

    auto attacker = *IpAddress::fromString("192.168.1.99");
    auto target = *IpAddress::fromString("10.0.0.5");

    bool saw_port_scan = false;
    bool saw_syn_rate = false;
    bool saw_conn_freq = false;
    bool saw_rst_fail = false;
    bool saw_volume = false;
    bool saw_dns = false;

    for (uint16_t i = 0; i < 12; ++i) {
        ParsedPacket pkt;
        pkt.has_ip = true;
        pkt.has_tcp = true;
        pkt.src_ip = attacker;
        pkt.dst_ip = target;
        pkt.src_port = 50000;
        pkt.dst_port = static_cast<uint16_t>(20 + i);
        pkt.protocol = Proto::TCP;
        pkt.tcp_flags = TcpFlag::SYN;
        pkt.captured_len = 600;
        pkt.timestamp_us = 1000000ULL + i * 1000ULL;

        FlowRecord flow;
        flow.src_ip = attacker;
        flow.dst_ip = target;
        for (const auto& a : det.onPacket(pkt, flow, true, nullptr)) {
            if (a.category == DetectionCategory::PORT_SCAN_INDICATOR) saw_port_scan = true;
            if (a.category == DetectionCategory::UNUSUAL_SYN_RATE) saw_syn_rate = true;
            if (a.category == DetectionCategory::SUSPICIOUS_CONNECTION_FREQUENCY) saw_conn_freq = true;
            if (a.category == DetectionCategory::UNUSUAL_TRAFFIC_VOLUME) saw_volume = true;
        }
    }

    for (uint16_t i = 0; i < 5; ++i) {
        ParsedPacket pkt;
        pkt.has_ip = true;
        pkt.has_tcp = true;
        pkt.src_ip = attacker;
        pkt.dst_ip = target;
        pkt.dst_port = 443;
        pkt.protocol = Proto::TCP;
        pkt.tcp_flags = TcpFlag::RST;
        pkt.captured_len = 60;
        pkt.timestamp_us = 2000000ULL + i * 1000ULL;
        FlowRecord flow;
        flow.src_ip = attacker;
        flow.dst_ip = target;
        for (const auto& a : det.onPacket(pkt, flow, false, nullptr)) {
            if (a.category == DetectionCategory::REPEATED_CONNECTION_FAILURES) saw_rst_fail = true;
        }
    }

    // DNS anomaly test (long high-entropy query)
    ParsedPacket dns_pkt;
    dns_pkt.has_ip = true;
    dns_pkt.has_udp = true;
    dns_pkt.src_ip = *IpAddress::fromString("192.168.1.55");
    dns_pkt.dst_ip = *IpAddress::fromString("8.8.8.8");
    dns_pkt.captured_len = 120;
    dns_pkt.timestamp_us = 3000000ULL;
    FlowRecord dns_flow;
    dns_flow.src_ip = dns_pkt.src_ip;
    dns_flow.dst_ip = dns_pkt.dst_ip;
    DnsInspectResult dns_info;
    dns_info.is_dns = true;
    dns_info.is_response = false;
    dns_info.query_name = "a9x4k8m2q7p1w5z3v6b8n2c4d9f1g3h5j7k2m4p6q8r1s3t5.evil.example";
    for (const auto& a : det.onPacket(dns_pkt, dns_flow, true, &dns_info)) {
        if (a.category == DetectionCategory::DNS_QUERY_ANOMALY) saw_dns = true;
    }

    TEST_CHECK(saw_port_scan, "Port scan heuristic should trigger");
    TEST_CHECK(saw_syn_rate, "SYN rate heuristic should trigger");
    TEST_CHECK(saw_conn_freq, "Connection frequency heuristic should trigger");
    TEST_CHECK(saw_volume, "Volume spike heuristic should trigger");
    TEST_CHECK(saw_rst_fail, "Repeated RST failure heuristic should trigger");
    TEST_CHECK(saw_dns, "DNS anomaly heuristic should trigger");
    return true;
}

bool testEndToEndPcapPipelineAndFiltering() {
    // Locate test_dpi.pcap relative to build/test working dir
    std::string input_path = "test_dpi.pcap";
    {
        FILE* f = std::fopen(input_path.c_str(), "rb");
        if (!f) input_path = "../test_dpi.pcap";
        else std::fclose(f);
        f = std::fopen(input_path.c_str(), "rb");
        if (!f) input_path = "../../test_dpi.pcap";
        else std::fclose(f);
    }

    std::string st_out = "test_st_filtered.pcap";
    std::string mt_out = "test_mt_filtered.pcap";

    EngineConfig st_cfg;
    st_cfg.mode = ProcessingMode::SINGLE_THREADED;
    NexusEngine st_engine(st_cfg);
    st_engine.rules().addSimpleRule(RuleType::APP, "YouTube", RuleAction::BLOCK, 100);
    st_engine.rules().addSimpleRule(RuleType::SRC_IP, "192.168.1.50", RuleAction::BLOCK, 50);

    EngineRunSummary st_sum;
    std::string err;
    TEST_CHECK(st_engine.processPcapFile(input_path, st_out, st_sum, err), "ST PCAP run failed: " + err);

    EngineConfig mt_cfg;
    mt_cfg.mode = ProcessingMode::MULTI_THREADED;
    mt_cfg.num_load_balancers = 2;
    mt_cfg.workers_per_lb = 2;
    NexusEngine mt_engine(mt_cfg);
    mt_engine.rules().addSimpleRule(RuleType::APP, "YouTube", RuleAction::BLOCK, 100);
    mt_engine.rules().addSimpleRule(RuleType::SRC_IP, "192.168.1.50", RuleAction::BLOCK, 50);

    EngineRunSummary mt_sum;
    TEST_CHECK(mt_engine.processPcapFile(input_path, mt_out, mt_sum, err), "MT PCAP run failed: " + err);

    // Bidirectional flow count in test_dpi.pcap:
    // 16 TLS + 2 HTTP + 4 DNS + 5 blocked-IP = 27 bidirectional flows!
    TEST_CHECK(st_sum.total_packets == 77 && mt_sum.total_packets == 77, "Total packets must be 77");
    TEST_CHECK(st_sum.total_flows == 27 && mt_sum.total_flows == 27,
               "Bidirectional flows must be 27, got ST=" + std::to_string(st_sum.total_flows) +
               " MT=" + std::to_string(mt_sum.total_flows));
    TEST_CHECK(st_sum.blocked_packets == 6 && mt_sum.blocked_packets == 6,
               "Blocked packets must be 6 (1 YouTube ClientHello + 5 IP-blocked)");
    TEST_CHECK(st_sum.forwarded_packets == 71 && mt_sum.forwarded_packets == 71,
               "Forwarded packets must be 71");

    // Verify Microsoft and Netflix are properly classified (not Twitter/X!)
    TEST_CHECK(mt_sum.app_packet_counts["Microsoft"] >= 4, "Microsoft bidirectional flow must be >= 4 pkts");
    TEST_CHECK(mt_sum.app_packet_counts["Netflix"] >= 4, "Netflix bidirectional flow must be >= 4 pkts");

    // Verify zero worker starvation in 2x2 mode
    int active_workers = 0;
    for (const auto& w : mt_sum.worker_reports) {
        if (w.packets_processed > 0) active_workers++;
    }
    TEST_CHECK(active_workers == 4, "All 4 workers must receive packets (no double-modulo starvation)");

    // Verify filtered output PCAP actually contains 71 packets
    PcapFileReader verify_reader;
    TEST_CHECK(verify_reader.open(mt_out, err), "Open filtered output PCAP");
    RawPacketRecord rec;
    uint64_t written_count = 0;
    while (verify_reader.readNext(rec, err)) written_count++;
    verify_reader.close();
    TEST_CHECK(written_count == 71, "Output PCAP must contain 71 packets");

    std::remove(st_out.c_str());
    std::remove(mt_out.c_str());
    return true;
}

using TestFn = bool (*)();
void runTest(const char* name, TestFn fn) {
    g_tests_run++;
    if (fn()) {
        std::cout << "[PASS] " << name << "\n";
    } else {
        g_tests_failed++;
    }
}

}  // namespace

int main() {
    runTest("testEthernetAndVlanParsing", testEthernetAndVlanParsing);
    runTest("testIPv4PaddingAndFragmentation", testIPv4PaddingAndFragmentation);
    runTest("testIPv6Parsing", testIPv6Parsing);
    runTest("testInvalidPackets", testInvalidPackets);
    runTest("testTcpReassemblyAndSegmentedTlsSni", testTcpReassemblyAndSegmentedTlsSni);
    runTest("testHttpAndClassificationAccuracy", testHttpAndClassificationAccuracy);
    runTest("testBidirectionalFlowTrackingAndHashing", testBidirectionalFlowTrackingAndHashing);
    runTest("testDomainBoundaryAndRuleEngine", testDomainBoundaryAndRuleEngine);
    runTest("testBoundedQueueDrainOnShutdown", testBoundedQueueDrainOnShutdown);
    runTest("testThreatDetectorHeuristics", testThreatDetectorHeuristics);
    runTest("testEndToEndPcapPipelineAndFiltering", testEndToEndPcapPipelineAndFiltering);

    std::cout << "\nResults: " << (g_tests_run - g_tests_failed) << "/" << g_tests_run << " passed\n";
    return g_tests_failed == 0 ? 0 : 1;
}
