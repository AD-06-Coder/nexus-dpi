# NEXUS DPI C++ Engine (`dpi-engine/`)

High-performance C++17 Deep Packet Inspection core for offline PCAP analysis, Windows Npcap live capture, bidirectional flow tracking, TCP stream reassembly, rule filtering, and defensive security heuristics.

## Modules

- `include/common/` — `IpAddress` (IPv4/IPv6), `CanonicalFlowKey`, `ParsedPacket`, `PacketJob`, `AppType`
- `include/capture/` — Endian/nanosecond-aware `PcapFileReader`/`PcapFileWriter` and runtime-loaded `LiveCapture` (`wpcap.dll`)
- `include/parser/` — `PacketParser` (Ethernet, 802.1Q VLAN, IPv4, IPv6 + extension headers, TCP, UDP, ICMP) and bounded `TcpDirectionStream` reassembler
- `include/flow/` — Per-worker `FlowTable` with bidirectional normalization and O(1) LRU/timestamp eviction
- `include/classifier/` — `TlsExtractor` (SNI + ECH awareness), `HttpExtractor`, `DnsExtractor`, `QuicExtractor`, `AppClassifier`
- `include/security/` — Priority-ordered `RuleEngine` (ALLOW/BLOCK, expiry, boundary-safe domains) and explainable `ThreatDetector`
- `include/threading/` — `BoundedQueue` (drain-on-close) and `NexusEngine` (single-threaded & multi-threaded modes)
- `include/ipc/` — Non-blocking JSON Lines `EventEmitter` over localhost TCP or `.jsonl` file

## Build & Test

From the repository root:

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```
