# NEXUS DPI — Benchmark Methodology

## 1. Objective
Evaluate the throughput, latency, parallel speedup, and scaling efficiency of the C++17 DPI engine across:
1. **NEXUS DPI Single-Threaded (`--mode single`)** — hardened sequential baseline.
2. **NEXUS DPI Multi-Threaded (`--mode multi`)** — worker counts `1`, `2`, `4`, and `8`.
3. **Preserved Original Baselines**:
   - `dpi_simple.exe` (`src/main_working.cpp`, single-threaded)
   - `dpi_mt.exe` (`src/dpi_mt.cpp`, 2 LBs × 2 FPs = 4 workers)

## 2. Test Datasets
Generated deterministically via `scripts/generate_datasets.py`:
- **Small (`test-data/small_1k.pcap`)**: 1,000 packets, 75,001 payload bytes (250 bidirectional TLS flows across 8 domains).
- **Medium (`test-data/medium_20k.pcap`)**: 20,000 packets, 1,500,000 payload bytes (5,000 bidirectional TLS flows).
- **Large (`test-data/large_100k.pcap`)**: 100,000 packets, 7,500,000 payload bytes (25,000 bidirectional TLS flows).

## 3. Metrics & Formulas
- **Packets Per Second (PPS)**:
  $$\text{PPS} = \frac{\text{Total Packets}}{\text{Processing Time (s)}}$$
- **Throughput (MB/s)**:
  $$\text{Throughput} = \frac{\text{Total Bytes} / 1024^2}{\text{Processing Time (s)}}$$
- **Speedup** (relative to NEXUS Single-Threaded on the same dataset):
  $$\text{Speedup} = \frac{T_{\text{ST}}}{T_{\text{MT}}(W)}$$
- **Parallel Efficiency**:
  $$\text{Efficiency} = \frac{\text{Speedup}}{W}$$
  where $W$ is the total number of FastPath worker threads.

## 4. Controlled Execution Protocol
1. Build all targets in CMake `Release` mode (`-O3 -DNDEBUG`) with WinLibs GCC 16.2.0.
2. Execute `scripts/run_benchmarks.py`, running **3 repeats** per configuration on each dataset.
3. Measure both internal engine processing duration (`duration_ms` from `--json-summary` where available, excluding process startup) and total process wall time + peak RSS memory via `psutil`.
4. Store raw measurements in `docs/benchmark_data.json`.
