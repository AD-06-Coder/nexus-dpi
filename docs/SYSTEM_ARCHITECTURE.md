# NEXUS DPI — System Architecture

## 1. High-Level Platform Architecture

```mermaid
flowchart LR
    PCAP["Offline PCAP / Windows Npcap NIC"] --> L1["Layer 1: Capture (PcapFileReader / LiveCapture)"]
    L1 --> L2["Layer 2: Parser & TCP Reassembler"]
    L2 --> L5["Layer 5: Load Balancer & Worker Pool"]
    L5 --> L3["Layer 3: Bidirectional FlowTable (per-worker)"]
    L3 --> L4["Layer 4: DPI Extractors & AppClassifier"]
    L4 --> L7["Layer 7: Priority RuleEngine"]
    L4 --> L6["Layer 6: Sharded ThreatDetector"]
    L7 --> OUT["Filtered Output PCAP Writer"]
    L3 & L6 & L7 --> IPC["JSONL TCP EventEmitter (127.0.0.1:9100)"]
    IPC --> API["FastAPI Backend + SQLAlchemy (SQLite/PostgreSQL)"]
    API --> WS["WebSocket /ws/live + REST /api/*"]
    WS --> UI["React + TypeScript + Recharts SOC Dashboard"]
```

## 2. Layered Component Responsibilities

| Layer | Component | Key Files | Responsibility |
|---|---|---|---|
| **Layer 1** | Traffic Input | `dpi-engine/include/capture/pcap_io.hpp`, `live_capture.hpp` | Endian/nanosecond PCAP I/O; runtime-loaded Npcap (`wpcap.dll`) interface discovery & capture |
| **Layer 2** | Packet Processing | `dpi-engine/include/parser/packet_parser.hpp`, `tcp_reassembler.hpp` | Bounds-checked Ethernet, 802.1Q VLAN, IPv4 (length/fragments), IPv6 (ext headers), TCP, UDP, ICMP, and bounded OOO TCP stream reassembly |
| **Layer 3** | Flow Management | `dpi-engine/include/flow/flow_tracker.hpp` | Canonical bidirectional 5-tuple normalization, packet-timestamp durations, C2S/S2C counters, O(1) LRU eviction |
| **Layer 4** | DPI Classification | `dpi-engine/include/classifier/dpi_extractors.hpp`, `app_classifier.hpp` | TLS ClientHello SNI & ECH detection, HTTP Host, DNS query/RCODE, QUIC long-header detection, boundary-safe app mapping with confidence & method |
| **Layer 5** | Threading Pipeline | `dpi-engine/include/threading/bounded_queue.hpp`, `worker_pool.hpp` | Bounded queues with drain-on-close semantics, decorrelated LB→Worker hashing, single-threaded & multi-threaded orchestrator |
| **Layer 6** | Security Analysis | `dpi-engine/include/security/threat_detector.hpp` | Source-IP sharded explainable heuristics (port scan, SYN rate, conn frequency, DNS anomalies, volume spike, RST failures) |
| **Layer 7** | Filtering Rules | `dpi-engine/include/security/rule_engine.hpp` | Priority-ordered ALLOW/BLOCK rules (`src_ip`, `dst_ip`, `app`, `domain`, `protocol`, `port`), expiry, label-boundary domain matching |
| **IPC** | Event Bridge | `dpi-engine/include/ipc/event_emitter.hpp` | Non-blocking JSON Lines publisher over localhost TCP; engine operates safely if backend disconnects |
| **Backend** | FastAPI + DB | `backend/app/` | Asyncio IPC server, SQLAlchemy persistence, REST API, subprocess lifecycle, WebSocket fan-out, and local `CONNECT` proxy enforcer (`proxy_enforcer.py`) |
| **Frontend** | SOC Dashboard | `frontend/src/` | 9-page React + TypeScript + Tailwind + Recharts UI |

## 3. Preserved Legacy Baselines
Original implementations (`src/main.cpp`, `src/main_working.cpp`, `src/dpi_mt.cpp`, `src/main_dpi.cpp`) are preserved and built via root `CMakeLists.txt` (`packet_analyzer`, `dpi_simple`, `dpi_mt`, `dpi_modular`) for reproducible academic baseline comparison.
