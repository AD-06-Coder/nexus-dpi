# NEXUS DPI
### Intelligent Network Traffic Analysis & Threat Prevention System

**NEXUS DPI** is a full-stack network security engineering platform combining a hardened **C++17 Deep Packet Inspection engine**, a **FastAPI + SQLAlchemy** telemetry backend with localhost TCP JSONL IPC and WebSockets, and a **React + TypeScript + Tailwind + Recharts** Security Operations dashboard.

---

## Key Capabilities

- **C++17 Core DPI Engine (`dpi-engine/`)**:
  - Offline classic `.pcap` reader/writer (little/big endian, µs/ns timestamps) + runtime-loaded Windows **Npcap** (`wpcap.dll`) live interface discovery and capture.
  - Bounds-checked Ethernet, 802.1Q VLAN, IPv4 (header length clamping & fragment handling), IPv6 (extension header chain), TCP, UDP, and ICMP parsers.
  - Bounded per-direction **TCP stream reassembly** (out-of-order & overlapping segments) for multi-packet TLS ClientHello and HTTP requests.
  - Bidirectional canonical flow tracking (`FlowTable` with O(1) LRU & timestamp expiration).
  - TLS SNI + ECH detection, HTTP `Host`, DNS query/RCODE, QUIC header detection, and boundary-safe application mapping with honest `Encrypted / Unclassified` handling.
  - Priority-ordered `RuleEngine` (`ALLOW` / `BLOCK`, expiry, `src_ip`, `dst_ip`, `app`, `domain`, `protocol`, `port`) and label-boundary domain matching.
  - Source-IP sharded explainable **Security Heuristics** (port scan indicators, SYN rate spikes, connection frequency, DNS anomalies, volume spikes, repeated TCP RSTs).
  - Deterministic drain-on-close multithreaded pipeline (`NexusEngine`) with decorrelated LB→Worker hashing.
- **FastAPI Backend (`backend/`)**:
  - Asyncio TCP NDJSON IPC receiver (`127.0.0.1:9100`), SQLite/PostgreSQL-compatible SQLAlchemy schema, REST API, WebSocket `/ws/live`, and controlled benchmark runner.
- **SOC Web Dashboard (`frontend/`)**:
  - 9-page dark engineering interface: **Overview**, **Live Traffic**, **Connections**, **Applications**, **Threat Center**, **Firewall Rules**, **Analytics**, **Performance Lab**, and **Engine Settings**.
- **Preserved Original Baselines (`src/`, `include/`)**:
  - Original `packet_analyzer`, `dpi_simple` (`src/main_working.cpp`), `dpi_mt` (`src/dpi_mt.cpp`), and `dpi_modular` (`src/main_dpi.cpp`) are preserved and built via CMake for baseline comparison.

---

## Quick Start (Windows)

```powershell
# 1. Build C++ engine & run C++ tests
$env:PATH = "C:\Users\Aadithya\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin;C:\Program Files\CMake\bin;" + $env:PATH
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure

# 2. Run CLI directly on sample PCAP
.\build\dpi-engine\nexus_dpi.exe --input test_dpi.pcap --block-app YouTube --block-ip 192.168.1.50

# 3. Run backend tests & start FastAPI server
.\backend\.venv\Scripts\python.exe -m pytest backend\tests\test_backend.py -v
.\backend\.venv\Scripts\uvicorn.exe --app-dir backend app.main:app --host 127.0.0.1 --port 8000

# 4. Start React dashboard (in another terminal)
cd frontend
npm run dev
```

Or launch both servers together with `powershell -ExecutionPolicy Bypass -File scripts\start_nexus.ps1`.

---

## Documentation Index

- [Project Demonstration & Viva Guide](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/PROJECT_DEMO_GUIDE.md)
- [Beginner's User Guide](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/USER_GUIDE.md)
- [Project Audit & Baseline Assessment](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/PROJECT_AUDIT.md)
- [System Architecture](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/SYSTEM_ARCHITECTURE.md)
- [Data Flow & IPC Protocol](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/DATA_FLOW.md)
- [Database Schema](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/DATABASE_SCHEMA.md)
- [API Documentation](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/API_DOCUMENTATION.md)
- [Benchmark Methodology](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/BENCHMARK_METHODOLOGY.md)
- [Benchmark Results](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/BENCHMARK_RESULTS.md)
- [Testing Guide](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/TESTING.md)
- [Windows Setup Guide](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/WINDOWS_SETUP.md)
- [Technical Limitations](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/LIMITATIONS.md)
