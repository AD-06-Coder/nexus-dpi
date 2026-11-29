#!/usr/bin/env python3
"""
Generate reproducible PCAP datasets for NEXUS DPI:
  - test-data/security_lab.pcap : Mixed benign + heuristic trigger traffic
  - test-data/small_1k.pcap     : 1,000 packets (250 TLS flows)
  - test-data/medium_20k.pcap   : 20,000 packets (5,000 TLS/HTTP/DNS flows)
  - test-data/large_100k.pcap   : 100,000 packets (25,000 TLS/HTTP/DNS flows)
"""

import os
import random
import struct
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
import generate_test_pcap as gen  # noqa: E402


def create_dns_response_nxdomain(domain: str, txid: int = 0x1234) -> bytes:
    header = struct.pack(">HHHHHH", txid, 0x8183, 1, 0, 0, 0)  # QR=1, RCODE=3 (NXDOMAIN)
    q = b""
    for label in domain.split("."):
        q += struct.pack("B", len(label)) + label.encode("ascii")
    q += struct.pack("B", 0) + struct.pack(">HH", 1, 1)
    return header + q


def create_ipv6_header(src_bytes: bytes, dst_bytes: bytes, next_hdr: int, payload_len: int) -> bytes:
    return struct.pack(">IHBB", 0x60000000, payload_len, next_hdr, 64) + src_bytes + dst_bytes


def write_tls_flow(writer: gen.PCAPWriter, src_ip: str, dst_ip: str, src_port: int, sni: str, seq_base: int) -> None:
    eth_out = gen.create_ethernet_header("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff")
    eth_in = gen.create_ethernet_header("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55")

    tcp_syn = gen.create_tcp_header(src_port, 443, seq_base, 0, 0x02)
    writer.write_packet(eth_out + gen.create_ip_header(src_ip, dst_ip, 6, len(tcp_syn)) + tcp_syn)

    tcp_sa = gen.create_tcp_header(443, src_port, seq_base + 1000, seq_base + 1, 0x12)
    writer.write_packet(eth_in + gen.create_ip_header(dst_ip, src_ip, 6, len(tcp_sa)) + tcp_sa)

    tcp_ack = gen.create_tcp_header(src_port, 443, seq_base + 1, seq_base + 1001, 0x10)
    writer.write_packet(eth_out + gen.create_ip_header(src_ip, dst_ip, 6, len(tcp_ack)) + tcp_ack)

    tls_ch = gen.create_tls_client_hello(sni)
    tcp_ps = gen.create_tcp_header(src_port, 443, seq_base + 1, seq_base + 1001, 0x18)
    writer.write_packet(eth_out + gen.create_ip_header(src_ip, dst_ip, 6, len(tcp_ps) + len(tls_ch)) + tcp_ps + tls_ch)


def generate_benchmark_pcap(path: Path, num_flows: int, seed: int) -> None:
    random.seed(seed)
    writer = gen.PCAPWriter(str(path))
    domains = [
        ("142.250.185.110", "www.youtube.com"),
        ("142.250.185.206", "www.google.com"),
        ("157.240.1.35", "www.facebook.com"),
        ("140.82.114.4", "github.com"),
        ("23.52.167.61", "www.netflix.com"),
        ("13.107.42.14", "www.microsoft.com"),
        ("104.16.85.20", "discord.com"),
        ("99.86.0.100", "www.tiktok.com"),
    ]
    seq = 1000
    for i in range(num_flows):
        src_ip = f"10.{(i // 65025) % 250}.{(i // 255) % 250}.{(i % 250) + 1}"
        dst_ip, sni = domains[i % len(domains)]
        sport = 10000 + (i % 50000)
        write_tls_flow(writer, src_ip, dst_ip, sport, sni, seq)
        seq += 10000
    writer.close()


def generate_security_lab_pcap(path: Path) -> None:
    random.seed(77)
    writer = gen.PCAPWriter(str(path))
    eth_out = gen.create_ethernet_header("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff")
    eth_in = gen.create_ethernet_header("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55")

    # 1. Benign baseline traffic (TLS + HTTP + DNS + IPv6)
    seq = 5000
    for dst_ip, sni in [
        ("142.250.185.206", "www.google.com"),
        ("140.82.114.4", "github.com"),
        ("13.107.42.14", "www.microsoft.com"),
        ("23.52.167.61", "www.netflix.com"),
        ("142.250.185.110", "www.youtube.com"),
    ]:
        write_tls_flow(writer, "192.168.10.25", dst_ip, 51000 + (seq % 1000), sni, seq)
        seq += 10000

    http_req = gen.create_http_request("example.com", "/status")
    tcp_http = gen.create_tcp_header(52010, 80, seq, 1, 0x18)
    writer.write_packet(eth_out + gen.create_ip_header("192.168.10.25", "93.184.216.34", 6, len(tcp_http) + len(http_req)) + tcp_http + http_req)

    # IPv6 TLS ClientHello
    ipv6_src = bytes.fromhex("20010db8000000000000000000000010")
    ipv6_dst = bytes.fromhex("26064700470000000000000000001111")
    tls_cf = gen.create_tls_client_hello("www.cloudflare.com")
    tcp_v6 = gen.create_tcp_header(53001, 443, 1, 1, 0x18)
    writer.write_packet(
        gen.create_ethernet_header("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", 0x86DD)
        + create_ipv6_header(ipv6_src, ipv6_dst, 6, len(tcp_v6) + len(tls_cf))
        + tcp_v6
        + tls_cf
    )

    # 2. Port scan + SYN flood + high connection frequency from 192.168.10.99 (keep timestamps within 2s window)
    scanner_ip = "192.168.10.99"
    target_ip = "10.20.30.40"
    for idx in range(70):
        writer.timestamp = 1700000100  # Keep within same 10-second detection window
        dport = 20 + (idx % 30)  # 30 unique ports + 70 SYNs + 30+ flows
        tcp_syn = gen.create_tcp_header(40000 + idx, dport, 1000 + idx, 0, 0x02)
        writer.write_packet(eth_out + gen.create_ip_header(scanner_ip, target_ip, 6, len(tcp_syn)) + tcp_syn)

    # 3. Repeated RST connection failures from 192.168.10.77
    for idx in range(18):
        writer.timestamp = 1700000200
        tcp_rst = gen.create_tcp_header(45000 + idx, 8443, 100, 0, 0x04)
        writer.write_packet(eth_out + gen.create_ip_header("192.168.10.77", target_ip, 6, len(tcp_rst)) + tcp_rst)

    # 4. DNS query anomalies (high-entropy/long label + NXDOMAIN burst)
    suspicious_domain = "x9k2m7q4p8w3z6v1r5t8y2n4b7c9d3f6g8h1j4k7m2p5q.tunnel.example.org"
    dns_q = gen.create_dns_query(suspicious_domain)
    udp_q = gen.create_udp_header(54000, 53, len(dns_q))
    writer.timestamp = 1700000300
    writer.write_packet(eth_out + gen.create_ip_header("192.168.10.88", "8.8.8.8", 17, len(udp_q) + len(dns_q)) + udp_q + dns_q)

    for idx in range(16):
        writer.timestamp = 1700000300
        dom = f"nxtest{idx}.invalid.local"
        dq = gen.create_dns_query(dom)
        uq = gen.create_udp_header(55000 + idx, 53, len(dq))
        writer.write_packet(eth_out + gen.create_ip_header("192.168.10.88", "8.8.8.8", 17, len(uq) + len(dq)) + uq + dq)

        dr = create_dns_response_nxdomain(dom, txid=100 + idx)
        ur = gen.create_udp_header(53, 55000 + idx, len(dr))
        writer.write_packet(eth_in + gen.create_ip_header("8.8.8.8", "192.168.10.88", 17, len(ur) + len(dr)) + ur + dr)

    writer.close()


def main() -> None:
    out_dir = REPO_ROOT / "test-data"
    out_dir.mkdir(parents=True, exist_ok=True)
    generate_security_lab_pcap(out_dir / "security_lab.pcap")
    generate_benchmark_pcap(out_dir / "small_1k.pcap", 250, seed=101)
    generate_benchmark_pcap(out_dir / "medium_20k.pcap", 5000, seed=202)
    generate_benchmark_pcap(out_dir / "large_100k.pcap", 25000, seed=303)
    print("Generated all datasets in test-data/")


if __name__ == "__main__":
    main()
