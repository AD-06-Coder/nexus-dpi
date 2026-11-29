# NEXUS DPI — Testing Guide

## 1. C++ Engine Unit & Integration Tests (`ctest`)

Covers Ethernet/VLAN, IPv4 length clamping & fragmentation, IPv6, TCP/UDP, malformed/truncated packet rejection, out-of-order/overlapping TCP stream reassembly, TLS SNI, HTTP Host, boundary-safe app classification, bidirectional canonical flow hashing, domain boundary matching, priority/expiry rule evaluation, `BoundedQueue` drain-on-close, all 6 `ThreatDetector` heuristics, and end-to-end `test_dpi.pcap` filtering in ST and MT modes.

```powershell
$env:PATH = "C:\Users\Aadithya\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin;C:\Program Files\CMake\bin;" + $env:PATH
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

## 2. Backend FastAPI + IPC + DB Tests (`pytest`)

Tests health checks, rule CRUD & Pydantic validation, path traversal rejection, JSONL event ingestion, end-to-end `nexus_dpi.exe` -> TCP IPC -> SQLite -> REST/WebSocket streaming, `security_lab.pcap` alert detection, and benchmark execution.

```powershell
.\backend\.venv\Scripts\python.exe -m pytest backend\tests\test_backend.py -v
```

## 3. Frontend TypeScript & Production Build Check

```powershell
cd frontend
npm run build
```

## 4. Regenerating Test Datasets

```powershell
python scripts\generate_datasets.py
```
