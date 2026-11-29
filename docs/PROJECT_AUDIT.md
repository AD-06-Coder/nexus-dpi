# NEXUS DPI — Project Audit & Baseline Assessment

**Date:** 2026-11-25  
**Repository:** `c:\Users\Aadithya\OneDrive\Desktop\dpi engine\Packet_analyzer`  
**Git HEAD:** `49f4da3` (`DPI_padho_with_pratyush`)

---

## 1. Existing Architecture

The repository currently contains a C++17 Deep Packet Inspection (DPI) learning/prototype codebase originally developed on macOS (evidenced by the prebuilt Mach-O ARM64 binary `dpi_engine` with magic `0xcffaedfe` and `CMakeLists.txt` macOS comments).

There are actually **four separate entry points** and **two disconnected multithreaded implementations** in `src/`:

1. **Basic Packet Dumper (`packet_analyzer` via `CMakeLists.txt`)**
   - Files: `src/main.cpp`, `src/pcap_reader.cpp`, `src/packet_parser.cpp`.
   - Reads a `.pcap` file and prints Ethernet, IPv4, TCP, UDP, and hex payload previews to `stdout`.

2. **Minimal SNI Printer (`src/main_simple.cpp`)**
   - Files: `src/main_simple.cpp`, `src/pcap_reader.cpp`, `src/packet_parser.cpp`, `src/sni_extractor.cpp`, `src/types.cpp`.
   - Loops over packets, parses headers, and prints extracted TLS SNI for TCP port 443.

3. **Single-Threaded DPI Engine (`src/main_working.cpp`)**
   - Files: `src/main_working.cpp`, `src/pcap_reader.cpp`, `src/packet_parser.cpp`, `src/sni_extractor.cpp`, `src/types.cpp`.
   - Defines local `Flow` and `BlockingRules` classes. Reads PCAP sequentially, tracks flows in `std::unordered_map<FiveTuple, Flow, FiveTupleHash>`, extracts TLS SNI (port 443) and HTTP Host (port 80), classifies DNS (port 53) and port fallbacks, applies IP/App/Domain rules, writes forwarded packets to an output `.pcap`, and prints a summary report.

4. **Monolithic Multi-Threaded DPI Engine (`src/dpi_mt.cpp`)**
   - Files: `src/dpi_mt.cpp` + core reader/parser/sni/types.
   - Re-implements its own internal `TSQueue`, `Packet`, `FlowEntry`, `Rules`, `Stats`, `FastPath`, `LoadBalancer`, and `DPIEngine` inside a single 642-line `.cpp` file.
   - Pipeline: `Reader (main thread) -> hash(5-tuple) % num_lbs -> LoadBalancer threads -> hash(5-tuple) % num_fps -> FastPath threads -> Output TSQueue -> Output Writer thread`.

5. **Modular Multi-Threaded DPI Engine (`src/main_dpi.cpp`)**
   - Files: `src/main_dpi.cpp`, `src/dpi_engine.cpp`, `src/load_balancer.cpp`, `src/fast_path.cpp`, `src/connection_tracker.cpp`, `src/rule_manager.cpp`, plus reader/parser/sni/types.
   - Cleanly separated header/source design (`DPIEngine`, `LBManager`/`LoadBalancer`, `FPManager`/`FastPathProcessor`, `ConnectionTracker`/`GlobalConnectionTable`, `RuleManager`, `ThreadSafeQueue`), **but unused** by `CMakeLists.txt` and `README.md` build commands.

### Supporting Assets
- `generate_test_pcap.py`: Python script generating `test_dpi.pcap` (77 packets, 5,738 packet payload bytes, 6,994 file bytes) containing 16 TLS connections (4 packets each: SYN, SYN-ACK, ACK, ClientHello), 2 HTTP connections (2 packets each), 4 DNS queries, and 5 SYN packets from `192.168.1.50`.
- `output.pcap`: Pre-existing filtered PCAP (69 packets, 5,051 packet payload bytes, 6,179 file bytes).

---

## 2. Existing Features

| Feature | Status | Notes |
|---|---|---|
| Offline PCAP reading (little/big endian) | Implemented | `PcapReader` (`src/pcap_reader.cpp`), Ethernet link type assumed |
| Offline PCAP filtering output | Implemented | Writes forwarded packets to output `.pcap` |
| Ethernet + IPv4 + TCP + UDP parsing | Implemented | `PacketParser` (`src/packet_parser.cpp`), portable byte-swap in `include/platform.h` |
| TLS ClientHello SNI extraction | Implemented | `SNIExtractor::extract` (`src/sni_extractor.cpp`) |
| HTTP `Host` header extraction | Implemented | `HTTPHostExtractor::extract` (`src/sni_extractor.cpp`) |
| DNS query domain extraction | Implemented | `DNSExtractor::extractQuery` (used in `fast_path.cpp`, unused in `main_working.cpp` and `dpi_mt.cpp`) |
| Domain-to-App classification | Partial | `sniToAppType` in `src/types.cpp` (17 apps + generic HTTP/HTTPS/DNS/TLS/QUIC) via substring match |
| Single-threaded DPI baseline | Implemented (source) | `src/main_working.cpp` (fails to compile on current host MinGW 6.3.0) |
| Multi-threaded DPI pipeline | Implemented (source, two variants) | `src/dpi_mt.cpp` (monolithic) and `src/dpi_engine.cpp` (modular) |
| Rule management (IP, App, Domain, Port) | Partial | `RuleManager` supports wildcard `*.domain.com` and file persistence; `dpi_mt.cpp` / `main_working.cpp` only use local substring rules |

---

## 3. Missing Features (Required for NEXUS DPI)

- **Windows Build & Tooling**: Modern C++17 compiler, CMake integration for all engine targets, and Windows-compatible Npcap integration.
- **Layer 1 (Live Capture)**: Npcap interface discovery, interface selection, live packet capture, live counters, and graceful stop.
- **Layer 2 (Protocol & Stream Processing)**: IPv6 parsing (`0x86DD`), IPv4 fragment handling, IPv4 `total_length` payload clamping, TCP stream reassembly for multi-segment/out-of-order ClientHello & HTTP requests, and safe packet validation.
- **Layer 3 (Bidirectional Flow Management)**: Canonical bidirectional 5-tuple normalization and symmetric hashing so both directions map to the same worker and flow entry; flow duration using packet timestamps; bounded memory/eviction.
- **Layer 4 (Classification Engine)**: Classification confidence & method metadata, honest handling of encrypted/ECH/DoH/DoT/QUIC traffic ("Encrypted / Unclassified" or "Unknown"), domain-boundary-aware app mapping, and non-443/non-80 protocol detection.
- **Layer 5 (Engine Hardening)**: Deterministic queue-drain shutdown without arbitrary `sleep_for(500ms)`, removal of dangling `payload_data` pointers, lock-free/per-worker stats aggregation, and configurable worker counts with accurate instrumentation.
- **Layer 6 (Security Analysis)**: Explainable defensive heuristics (port scan indicators, SYN flood/rate anomalies, connection frequency spikes, DNS query anomalies, unusual traffic volume, repeated connection failures) with structured evidence and severity.
- **Layer 7 (Rule Engine)**: Allow/Block actions, priority ordering, enabled/disabled flag, creation timestamp, optional expiry, source/destination IP, protocol, port, boundary-safe domain matching, and clear offline vs. live capability reporting.
- **IPC Bridge**: Independent JSON Lines event stream over localhost TCP or Windows named pipes with graceful disconnect handling.
- **FastAPI Backend & Database**: Modular FastAPI service, SQLite (PostgreSQL-ready) SQLAlchemy models, REST endpoints, WebSocket broadcasting, and engine process/session orchestration.
- **React SOC Dashboard**: 9-page TypeScript + Vite + Tailwind + Recharts + Lucide UI (Overview, Live Traffic, Connections, Applications, Threat Center, Firewall Rules, Analytics, Performance Lab, Engine Settings).
- **Automated Tests & Benchmarking**: Unit/integration tests for C++ and backend, plus reproducible ST vs. MT benchmarks (`BENCHMARK_METHODOLOGY.md`, `BENCHMARK_RESULTS.md`).

---

## 4. Bugs, Technical Limitations & Build Status

### 4.1 Environment & Baseline Build/Execution Status (Observed)
- **Installed tools**: Python `3.13.1`, Node.js `v24.14.0`, Git, `winget v1.29.380`.
- **Toolchain provisioned in Phase 1**: WinLibs MinGW-w64 `g++ 16.2.0` (x86_64 UCRT, POSIX threads) and `CMake 4.4.4` installed via `winget`. (`C:\MinGW\bin\g++.exe` GCC 6.3.0 remains bypassed by placing WinLibs `mingw64\bin` first in `PATH`.)
- **Missing optional tools**: `Npcap` (`C:\Program Files\Npcap` absent; needed only for live Windows packet capture).
- **Build results with WinLibs GCC 16.2.0 (`-std=c++17 -O2`)**:
  - `src/main.cpp` (`packet_analyzer`): **Compiled** (`exit=0`). Read all **77 packets** in `test_dpi.pcap` with **0 parse errors**.
  - `src/main_working.cpp` (`dpi_simple`): **Compiled** (`exit=0`).
  - `src/dpi_mt.cpp` (`dpi_mt`): **Compiled** (`exit=0`).
  - `src/main_dpi.cpp` + modular engine (`dpi_modular`): **Failed to compile** (`exit=1`) — `src/fast_path.cpp:383` uses `std::sort` without `#include <algorithm>`.
- **Baseline Execution (`test_dpi.pcap`, 77 packets, `--block-app YouTube --block-ip 192.168.1.50`)**:
  - `dpi_simple`: 77 total, 71 forwarded, 6 dropped, 43 unidirectional "active flows" (16 TLS client->server + 16 TLS server->client SYN-ACKs counted separately as `Unknown`, 2 HTTP, 4 DNS, 5 blocked-IP).
  - `dpi_mt` (`--lbs 2 --fps 2`): 77 total, 71 forwarded, 6 dropped, **severe worker starvation** (`FP0=53, FP1=0, FP2=0, FP3=24`).
- **Baseline Performance Benchmark (50,000 synthetic TLS packets, 12,500 flows, `--block-app YouTube`)**:
  - `dpi_simple` (single-threaded): **230.88 ms** (~216,563 PPS), 48,437 forwarded packets.
  - `dpi_mt` (2 LBs × 2 FPs = 4 FPs): **806.31 ms** (~62,011 PPS), 48,437 forwarded packets (**3.49× slower** than single-threaded baseline due to hardcoded 500 ms drain sleep, global `Stats::app_mutex` lock per packet, per-packet vector copies across queues, and 50% FP thread starvation).

### 4.2 Code Bugs & Engineering Weaknesses Identified
1. **Unidirectional Flow Hashing & Broken Bidirectional Tracking**
   - `FiveTupleHash` (`include/types.h:41-52`) hashes `(src_ip, dst_ip, src_port, dst_port, protocol)` asymmetrically.
   - `LoadBalancer::selectFP` (`src/load_balancer.cpp:71-76`), `LBManager::getLBForPacket` (`src/load_balancer.cpp:128-134`), and `src/dpi_mt.cpp:343,494` hash the directional `FiveTuple`. Client->Server and Server->Client packets (e.g., SYN vs. SYN-ACK) hash to different workers and create separate unidirectional flows.
   - `FastPathProcessor::processPacket` (`src/fast_path.cpp:81`) calls `getOrCreateConnection(job.tuple)`, bypassing `getConnection()`'s reverse lookup (`src/connection_tracker.cpp:49`).
2. **Unsafe Shutdown & Potential Packet Loss**
   - `DPIEngine::waitForCompletion` (`src/dpi_engine.cpp:117`) and `src/dpi_mt.cpp:502` sleep for an arbitrary `500ms` and then shut down queues while worker loops check `while (running_)`, silently discarding any packets still in queues on larger PCAPs.
3. **Data Races & Memory Safety Issues**
   - `PacketJob::payload_data` (`include/types.h:148`) is a raw pointer into `std::vector<uint8_t> data`; copying `PacketJob` in `DPIEngine::handleOutput` (`src/dpi_engine.cpp:303`) leaves `payload_data` pointing at the old buffer.
   - `LoadBalancer::per_fp_counts_` (`src/load_balancer.cpp:67,83`) is read in `getStats()` without synchronization while mutated by the LB thread.
   - `GlobalConnectionTable::getGlobalStats()` (`src/connection_tracker.cpp:188-202`) iterates FP `ConnectionTracker::connections_` maps from outside the FP thread without locking.
   - `Stats::app_mutex` in `src/dpi_mt.cpp:179` is locked by every FP thread on every packet, creating severe lock contention.
   - Out-of-bounds read risks:
     - `QUICSNIExtractor::extract` (`src/sni_extractor.cpp:294`): calls `SNIExtractor::extract(payload + i - 5, ...)` when `i` starts at `0` (pointer underflow when `i < 5` and `payload[i] == 0x01`).
     - `DPIEngine::createPacketJob` (`src/dpi_engine.cpp:270`) and `main_simple.cpp:48`: access `transport_offset + 12` without checking bounds against `data.size()`.
4. **Protocol & Classification Weaknesses**
   - `PacketParser` ignores IPv4 `total_length` (Ethernet trailing padding leaks into `payload_length`) and IPv4 fragmentation (`flags_fragment`).
   - No IPv6 parser; no TCP stream reassembly.
   - `FastPathProcessor::inspectPayload` (`src/fast_path.cpp:137-141`) marks connections `CLASSIFIED` on port-80/443 fallback immediately, preventing later TLS ClientHello / HTTP Host packets in the same flow from updating classification.
   - `sniToAppType` (`src/types.cpp:60-194`) and `BlockingRules`/`Rules` use naive substring matching (`sni.find("aws")`, `sni.find("x.com")`, `sni.find("t.co")`, `sni.find("office")`), causing **observed misclassifications** on `test_dpi.pcap`: `www.microsoft.com` (`...soft.com` contains `"t.co"`) and `www.netflix.com` (`...flix.com` contains `"x.com"`) are both misclassified as `Twitter/X`! Furthermore, HTTP `Host` headers (`example.com`, `httpbin.org`) fall through `sniToAppType` to `AppType::HTTPS` instead of `AppType::HTTP`.
   - **Double-Modulo Hash Worker Starvation**: Both `dpi_mt.cpp` (`hash % num_lbs` then `hash % fps_per_lb`) and `LBManager`/`LoadBalancer` (`src/load_balancer.cpp:75,132`) reuse the exact same hash modulo `num_lbs` and `fps_per_lb`. When `num_lbs = 2` and `fps_per_lb = 2`, `(hash % 2) == 0` forces `FP0` always and starves `FP1` (`0` packets), while `(hash % 2) == 1` forces `FP3` always and starves `FP2` (`0` packets), leaving 50% of FastPath workers completely idle!
   - **Missing Header in Modular Build**: `src/fast_path.cpp:383` calls `std::sort` without `#include <algorithm>`, breaking compilation of `src/main_dpi.cpp`.
   - `RuleManager::isDomainBlocked` (`src/rule_manager.cpp:155-158`) does case-sensitive lookup for exact domains vs. case-insensitive for wildcard patterns.
   - `Connection` timestamps use `steady_clock::now()` instead of PCAP packet timestamps, distorting flow durations for offline captures.
   - `parseIP()` helper is duplicated across 4 files without IPv4 syntax validation (`"bad"` parses as `0.0.0.0`).
5. **Architectural Duplication**
   - `src/dpi_mt.cpp` duplicates all core engine classes instead of using the modular `include/` headers.
   - `CMakeLists.txt` only builds `packet_analyzer` (`src/main.cpp`).

---

## 5. Build Instructions (Current vs. Target)

### Current Baseline (`packet_analyzer` only)
With the currently installed MinGW 6.3.0 (outside sandbox):
```powershell
g++ -std=c++14 -O2 -I include -o packet_analyzer.exe src/main.cpp src/pcap_reader.cpp src/packet_parser.cpp
.\packet_analyzer.exe test_dpi.pcap
```
`main_working.cpp`, `dpi_mt.cpp`, and `main_dpi.cpp` **require** a modern C++17 compiler (MSVC 2022 / WinLibs MinGW-w64 GCC >= 8 with POSIX threads / LLVM Clang) and CMake >= 3.16.

---

## 6. Recommended Implementation Sequence

1. **Phase 1 — Toolchain & Baseline Verification**: Install modern C++17 toolchain (WinLibs MinGW-w64 + CMake), compile & benchmark untouched `main_working.cpp` and `dpi_mt.cpp` as baselines, organize repository layout cleanly while preserving baseline binaries/sources.
2. **Phase 2 — Core C++ Engine Hardening & Tests**: Fix bounds/memory safety bugs, implement IPv6 + IPv4 `total_length` + fragment awareness, canonical bidirectional 5-tuple hashing & tracking, TCP stream reassembly, boundary-safe classification & confidence scoring, enhanced Rule Engine (allow/block, priority, expiry, hostname boundaries), deterministic queue-drain shutdown, per-worker stats, and C++ unit tests.
3. **Phase 3 — Windows Live Capture**: Integrate Npcap dynamic/SDK loading for interface discovery, live capture, counters, and graceful shutdown while keeping offline PCAP independent.
4. **Phase 4 — IPC & FastAPI Backend**: Add JSON Lines over localhost TCP (or Windows named pipe) event publisher in C++ engine; build modular FastAPI + SQLAlchemy (SQLite/PostgreSQL-ready) + WebSocket backend and pytest suite.
5. **Phase 5 — NEXUS DPI React Dashboard**: Build dark SOC-grade React + TypeScript + Vite + Tailwind + Recharts + Lucide frontend across all 9 pages connected to real backend REST + WebSocket APIs.
6. **Phase 6 — Security Analysis Heuristics**: Implement explainable C++ threat detectors (port scan, SYN rate, connection frequency, DNS anomalies, volume spikes, repeated failures) with evidence and integrate into Threat Center.
7. **Phase 7 — Benchmarking & Academic Evaluation**: Generate small/medium/large synthetic PCAP datasets, run controlled ST vs. MT benchmarks across worker counts, and publish `BENCHMARK_METHODOLOGY.md` and `BENCHMARK_RESULTS.md`.
8. **Phase 8 — Final Integration & Documentation**: End-to-end validation on Windows, complete all required docs (`SYSTEM_ARCHITECTURE.md`, `DATA_FLOW.md`, `DATABASE_SCHEMA.md`, `API_DOCUMENTATION.md`, `TESTING.md`, `WINDOWS_SETUP.md`, `LIMITATIONS.md`, `README.md`).
