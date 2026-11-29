# NEXUS DPI — Complete Project Demonstration & Viva Guide

This guide gives you everything needed to **understand, explain, and demonstrate NEXUS DPI** during a final-year Computer Science project viva, technical interview, or portfolio presentation.

---

## 1. Elevator Pitch (30-Second Summary)

> **NEXUS DPI** is a full-stack Deep Packet Inspection (DPI) and network traffic analysis platform built around a **C++17 multi-threaded packet-processing engine**, a **FastAPI + SQLAlchemy** telemetry backend communicating via **non-blocking JSON Lines over localhost TCP**, and a **React + TypeScript SOC dashboard**. It parses Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP traffic, reassembles TCP streams, tracks bidirectional flows, extracts plaintext application metadata (TLS SNI, HTTP Host, DNS queries), enforces priority-ordered filtering rules, detects behavioral threat indicators using explainable heuristics, and benchmarks single-threaded versus multi-threaded scaling.

---

## 2. How the Project Evolved (Before vs. After)

During the initial audit ([PROJECT_AUDIT.md](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/PROJECT_AUDIT.md)), we preserved the original prototype executables (`src/main_working.cpp`, `src/dpi_mt.cpp`, `src/main.cpp`, `src/main_dpi.cpp`) as baselines and diagnosed critical bugs in them:

| Area | Original Prototype Issue | How NEXUS DPI Solved It |
|---|---|---|
| **Flow Tracking** | `FiveTupleHash` was directional, so client→server (`SYN`) and server→client (`SYN-ACK`) packets hashed to different threads and created duplicate flows (`43` flows on `test_dpi.pcap` instead of `27`). | `CanonicalFlowKey::fromEndpoints` sorts endpoints deterministically so both directions share one hash, one worker, and one `FlowRecord` with `packets_c2s`/`packets_s2c` counters. |
| **Worker Load Balancing** | `dpi_mt.cpp` used `hash % 2` for LB and `hash % 2` again for FP, starving `FP1` and `FP2` (0 packets). | `NexusEngine` uses `h % num_lbs` followed by decorrelated `CanonicalFlowKeyHash::mixHash(h) % workers_per_lb`, distributing flows across all workers. |
| **Classification Accuracy** | Substring `find("t.co")` matched `www.microsoft.com` and `find("x.com")` matched `www.netflix.com`, misclassifying both as `Twitter/X`. | `AppClassifier::mapDomainToApp` uses exact-or-`.suffix` label-boundary matching; HTTP defaults to `HTTP`, and opaque TLS/QUIC/ECH traffic is honestly labeled `Encrypted / Unclassified`. |
| **TCP Segmentation** | Inspected only single packets; failed if TLS ClientHello or HTTP headers spanned multiple segments or arrived out of order. | `TcpDirectionStream` performs bounded (32 KB/direction) sequence-aware TCP reassembly handling out-of-order and overlapping segments. |
| **Thread Shutdown & Locks** | `dpi_mt.cpp` slept an arbitrary `500 ms` before killing workers and locked a global `app_mutex` on every packet (~3.5× slower than single-threaded). | `BoundedQueue::close()` drains all remaining items before exiting (0 ms wasted sleep), and each worker owns its own `FlowTable` with zero hot-path sharing. |
| **Memory & Bounds Safety** | `QUICSNIExtractor` could underflow `payload + i - 5`; `createPacketJob` read `transport_offset + 12` unchecked; `PacketJob::payload_data` dangled on copy. | `PacketParser` strictly validates L2/L3/L4 lengths, clamps IPv4 `total_length` against Ethernet padding, handles IPv4/IPv6 fragments, and `PacketJob` stores safe offsets instead of raw pointers. |
| **Security & Platform** | CLI-only; no threat detection, backend, database, or UI. | Added source-IP sharded `ThreatDetector`, priority `RuleEngine`, Windows Npcap loader, JSONL TCP IPC, FastAPI + SQLite/PostgreSQL, and a 9-page React dashboard. |

---

## 3. System Architecture Walkthrough (The 7 Layers + Stack)

```
[PCAP File / Windows Npcap NIC]
        │
        ▼  Layer 1: Capture (pcap_io.cpp / live_capture.cpp)
        ▼  Layer 2: Parser + TCP Reassembler (packet_parser.cpp / tcp_reassembler.cpp)
        ▼  Layer 5: Reader ──► Load Balancers ──► FastPath Workers (worker_pool.cpp)
                                  │
                                  ├──► Layer 3: Bidirectional FlowTable (flow_tracker.cpp)
                                  ├──► Layer 4: TLS SNI / HTTP / DNS / QUIC (app_classifier.cpp)
                                  ├──► Layer 7: Priority RuleEngine (rule_engine.cpp) ──► Filtered PCAP
                                  └──► Layer 6: Sharded ThreatDetector (threat_detector.cpp)
                                  │
                                  ▼  Non-blocking JSONL over TCP 127.0.0.1:9100
                    [FastAPI Backend + SQLAlchemy DB]
                                  │
                    ┌─────────────┴─────────────┐
                    ▼                           ▼
             REST API (/api/*)        WebSocket (/ws/live)
                    └─────────────┬─────────────┘
                                  ▼
                 [React + TypeScript SOC Dashboard]
```

### Key Architectural Talking Points for Viva
1. **Why keep packet processing in C++ instead of Python?**
   Python's GIL and per-packet interpreter overhead cannot sustain hundreds of thousands of packets per second. C++17 processes `100,000` packets in **127.36 ms (~785k PPS)** and sends only **aggregated flow, classification, alert, and periodic stats events** to Python over localhost TCP (`EventEmitter`).
2. **Why is the C++ engine decoupled from the dashboard?**
   `EventEmitter` pushes NDJSON lines into a bounded `8192`-item queue on a background thread with a 250 ms TCP timeout. If FastAPI crashes or isn't running, the engine drops IPC lines rather than stalling packet inspection.
3. **Why is `ThreatDetector` sharded by `src_ip` instead of per-worker?**
   Flows are sharded by 5-tuple so both directions hit the same worker. However, a port scan from `192.168.10.99` to 30 different destination ports creates 30 different 5-tuples spread across all workers! Sharding `ThreatDetector` across 64 mutex-striped buckets indexed by `hash(src_ip)` aggregates host behavior accurately in both single-threaded and multi-threaded modes.
4. **Honest Security & Encryption Boundaries**:
   - **TLS SNI vs. ECH / QUIC / DoT / DoH**: Traditional TLS exposes SNI in the plaintext ClientHello. When ECH (`0xfe0d`) or QUIC Initial encryption is encountered, NEXUS DPI does not guess or fabricate domains — it marks them `Encrypted / Unclassified`.
   - **Offline Filtering vs. Live Firewall**: Excluding blocked packets from an output `.pcap` is offline traffic filtering. Npcap is a passive capture driver (`wpcap.dll`); true inline OS packet dropping on Windows requires a kernel-mode Windows Filtering Platform (WFP) driver.
   - **Heuristics vs. Signatures**: Alerts are behavioral indicators (thresholds for SYN rate, unique ports, DNS entropy/NXDOMAINs, RST bursts, volume) with attached evidence and explanations, explicitly distinguished from confirmed compromises.

---

## 4. Live Demonstration Script (10-Minute Step-by-Step Flow)

### Preparation Before Demo
Start both servers cleanly:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\start_nexus.ps1
```
Open `http://localhost:5173/` in your browser (and keep `http://127.0.0.1:8000/docs` in a second tab to show OpenAPI schemas if asked).

### Demo Step 1 — Baseline Verification & Unit Tests (1 min)
Show engineering rigor in a terminal:
```powershell
ctest --test-dir build --output-on-failure
.\backend\.venv\Scripts\python.exe -m pytest backend\tests\test_backend.py -v
```
Point out: 11 C++ unit/integration tests (including malformed packets, IPv6, out-of-order TCP reassembly, domain boundary matching) and 6 FastAPI/IPC/WebSocket tests all pass.

### Demo Step 2 — Offline Traffic Inspection & Bidirectional Flows (2 min)
1. Go to **Overview** → click **Analyze test_dpi.pcap** (or run from **Engine Settings**).
2. Point out the telemetry: **77 packets**, **27 bidirectional flows** (16 TLS, 2 HTTP, 4 DNS, 5 blocked-IP flows), **0 parse errors**, and accurate classifications (`Microsoft`, `Netflix`, `YouTube`, `Facebook`, `GitHub`, `Discord`, etc.).
3. Open **Connections**, click a TLS flow row (e.g., `www.youtube.com`), and show the **Flow Inspector** drawer displaying `C2S` vs. `S2C` counters, packet timestamps, `classification_method: tls_sni`, and `confidence: high`.

### Demo Step 3 — Priority Rule Engine & PCAP Filtering (2 min)
1. Open **Firewall Rules**.
2. Create a rule: Name `Block YouTube`, Type `Application`, Value `YouTube`, Action `Block`, Priority `50`.
3. Create an exception rule: Name `Allow GitHub`, Type `Domain`, Value `github.com`, Action `Allow`, Priority `10`.
4. Note the scope badge (`offline_pcap_filter`) and priority order explanation.
5. Go to **Engine Settings**, run `test_dpi.pcap` with output `demo_filtered.pcap`, then return to **Overview** / **Connections** and filter **Blocked Only** to show the `YouTube` flow marked `BLOCKED` and excluded from `captures/demo_filtered.pcap`.

### Demo Step 4 — Security Heuristics in Threat Center (2 min)
1. Go to **Engine Settings** → select `test-data/security_lab.pcap` → click **Start Engine**.
2. Open **Threat Center**.
3. Show the real detected alerts triggered by the capture:
   - `port_scan_indicator` (`192.168.10.99` probing 30 unique ports)
   - `unusual_syn_rate` (`192.168.10.99` high SYN count)
   - `suspicious_connection_frequency`
   - `repeated_connection_failures` (`192.168.10.77` TCP RST burst)
   - `dns_query_anomaly` (`192.168.10.88` high-entropy long DNS label + NXDOMAIN burst)
4. Expand/highlight the **Evidence** and **Reason** fields explaining *why* each heuristic fired without claiming it is a confirmed compromise.

### Demo Step 5 — Performance Lab: ST vs. MT Scaling (2 min)
1. Open **Performance Lab**.
2. Select `test-data/large_100k.pcap` (`100,000` packets), worker counts `1, 2, 4, 8`, and enable **Include legacy baselines**.
3. Click **Run Benchmark** (or review recorded results in [BENCHMARK_RESULTS.md](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/BENCHMARK_RESULTS.md)).
4. Explain the empirical curve:
   - `nexus_single`: **158.5 ms** (~631k PPS)
   - `nexus_multi_2w`: **127.4 ms** (**~785k PPS**, **1.24× speedup**, **8.18× faster** than original `baseline_mt_4w` at 1,041.3 ms)
   - `nexus_multi_4w` / `8w`: slight slowdown beyond 2 workers due to **Amdahl's Law** (single-threaded PCAP file reader serialization + extra LB queue hop). Showing real diminishing returns proves genuine systems measurement rather than fabricated numbers.

### Demo Step 6 — Windows Live Capture & Live Browser Blocking (1 min)
1. Open **Engine Settings** and click **Live Network Interface (Npcap)** to show live Wi-Fi/Loopback packet inspection via `wpcap.dll` (`Realtek 8852BE Wireless LAN WiFi 6 PCI-E NIC` / `\Device\NPF_Loopback`).
2. Explain that Npcap is a passive capture tap; then switch to **Firewall Rules**, enable the **Live Browser Blocking** local `CONNECT` proxy (`127.0.0.1:8888`) with a `*.youtube.com` rule, try opening `https://www.youtube.com` in the browser to demonstrate real-time `403 Forbidden` blocking without TLS MITM decryption, and click **Stop & Restore** to restore Windows proxy settings cleanly.

---

## 5. Anticipated Viva Questions & Crisp Answers

- **Q: How do you inspect HTTPS traffic if it is encrypted?**  
  A: During the TLS handshake, the client's `ClientHello` message includes the Server Name Indication (SNI) extension in plaintext so the server knows which TLS certificate to present. Once the handshake completes, payload data is encrypted. If Encrypted Client Hello (ECH) or QUIC Initial encryption is used, we detect the protocol honestly without faking domain names.
- **Q: Why did you replace `FiveTupleHash` with `CanonicalFlowKey`?**  
  A: Asymmetric hashing routes client→server and server→client packets of the same TCP connection to different worker threads, breaking bidirectional byte counts, handshake state (`SYN`/`SYN-ACK`), and stream reassembly.
- **Q: Why didn't 8 workers run 4× faster than 2 workers?**  
  A: By Amdahl's Law, the sequential PCAP disk reader and initial packet allocation run on one thread. Once 2 worker threads outpace the reader, adding 4 or 8 workers adds queue synchronization and context-switch overhead without speeding up file I/O.
- **Q: How does your Rule Engine prevent domain bypasses or false matches?**  
  A: Instead of substring `find()`, `RuleEngine::domainMatches` normalizes case, strips trailing dots, and checks DNS label boundaries (`*.example.com` matches `a.example.com` and `example.com`, never `badexample.com`).
