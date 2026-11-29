# NEXUS DPI — Benchmark Results

**Timestamp (UTC):** `2026-11-25T18:13:12.804941+00:00`  
**Platform:** `Windows-11-10.0.26200-SP0` (12 logical CPUs)  
**Compiler / Build:** GCC 16.2.0 (`MinGW-W64 x86_64-ucrt-posix-seh`), CMake `Release` (`-O3 -DNDEBUG`), 3 repeats averaged per configuration  
**Raw Data:** [benchmark_data.json](file:///c:/Users/Aadithya/OneDrive/Desktop/dpi%20engine/Packet_analyzer/docs/benchmark_data.json)

---

## 1. Small Dataset (`test-data/small_1k.pcap` — 1,000 packets, 75,001 bytes)

| Variant | Workers | Avg Time (ms) | Min / Max (ms) | PPS | MB/s | Speedup | Efficiency | Peak RSS (MB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `nexus_single` | 1 | **1.713** | 1.552 / 1.996 | **583,657.6** | **41.75** | 1.000× | 100.0% | 4.69 |
| `nexus_multi_1w` | 1 | 3.100 | 3.008 / 3.207 | 322,546.0 | 23.07 | 0.553× | 55.3% | 4.86 |
| `nexus_multi_2w` | 2 | 2.876 | 2.463 / 3.201 | 347,705.1 | 24.87 | 0.596× | 29.8% | 4.48 |
| `nexus_multi_4w` | 4 | 2.713 | 2.491 / 3.001 | 368,550.4 | 26.36 | 0.631× | 15.8% | 4.90 |
| `nexus_multi_8w` | 8 | 3.350 | 3.112 / 3.823 | 298,537.2 | 21.35 | 0.511× | 6.4% | 4.99 |
| `baseline_simple` | 1 | 32.144 | 25.497 / 44.903 | 31,110.2 | 2.23 | 0.053× | 5.3% | 3.52 |
| `baseline_mt_4w` | 4 | 541.402 | 535.168 / 551.870 | 1,847.1 | 0.13 | 0.003× | 0.1% | 5.33 |

---

## 2. Medium Dataset (`test-data/medium_20k.pcap` — 20,000 packets, 1,500,000 bytes)

| Variant | Workers | Avg Time (ms) | Min / Max (ms) | PPS | MB/s | Speedup | Efficiency | Peak RSS (MB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `nexus_single` | 1 | 28.627 | 27.874 / 29.298 | 698,649.3 | 49.97 | 1.000× | 100.0% | 7.07 |
| `nexus_multi_1w` | 1 | 31.164 | 30.290 / 32.765 | 641,773.0 | 45.90 | 0.919× | 91.9% | 10.69 |
| `nexus_multi_2w` | 2 | **22.697** | 21.297 / 23.636 | **881,186.7** | **63.03** | **1.261×** | **63.1%** | 8.38 |
| `nexus_multi_4w` | 4 | 27.479 | 24.268 / 30.380 | 727,828.5 | 52.06 | 1.042× | 26.0% | 8.47 |
| `nexus_multi_8w` | 8 | 28.336 | 26.403 / 30.446 | 705,807.6 | 50.48 | 1.010× | 12.6% | 8.89 |
| `baseline_simple` | 1 | 97.725 | 94.478 / 99.828 | 204,656.6 | 14.64 | 0.293× | 29.3% | 6.07 |
| `baseline_mt_4w` | 4 | 639.298 | 636.563 / 640.867 | 31,284.3 | 2.24 | 0.045× | 1.1% | 6.88 |

---

## 3. Large Dataset (`test-data/large_100k.pcap` — 100,000 packets, 7,500,000 bytes)

| Variant | Workers | Avg Time (ms) | Min / Max (ms) | PPS | MB/s | Speedup | Efficiency | Peak RSS (MB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `nexus_single` | 1 | 158.498 | 148.457 / 175.484 | 630,924.1 | 45.13 | 1.000× | 100.0% | 14.47 |
| `nexus_multi_1w` | 1 | 214.438 | 198.082 / 245.890 | 466,335.3 | 33.35 | 0.739× | 73.9% | 18.63 |
| `nexus_multi_2w` | 2 | **127.361** | 112.501 / 149.948 | **785,167.7** | **56.16** | **1.244×** | **62.2%** | 16.14 |
| `nexus_multi_4w` | 4 | 134.499 | 129.702 / 138.290 | 743,501.8 | 53.18 | 1.178× | 29.5% | 16.70 |
| `nexus_multi_8w` | 8 | 144.992 | 139.147 / 154.429 | 689,691.6 | 49.33 | 1.093× | 13.7% | 17.00 |
| `baseline_simple` | 1 | 484.302 | 395.781 / 621.685 | 206,482.7 | 14.77 | 0.327× | 32.7% | 12.11 |
| `baseline_mt_4w` | 4 | 1,041.264 | 1,005.206 / 1,084.406 | 96,037.2 | 6.87 | 0.152× | 3.8% | 13.12 |

---

## 4. Key Engineering Findings & Why More Threads Do Not Always Scale Linearly

1. **Small Workload Overhead (`small_1k.pcap`)**: Single-threaded execution (`1.713 ms`) outperforms all multi-threaded configurations (`2.713–3.350 ms`). Thread spawning, condition-variable wakeups, and cross-thread queue transfers dominate a sub-2 ms workload.
2. **Amdahl's Law & Single-Reader Serialization (`medium_20k` & `large_100k`)**:
   - In offline PCAP mode, a single reader thread performs sequential file I/O, L2/L3/L4 parsing, and `std::vector<uint8_t>` allocation before dispatching `PacketJob`s.
   - At **2 workers** (`lbs=1, workers=2`), parallel flow tracking, TCP reassembly, TLS SNI extraction, rule evaluation, and sharded threat analysis keep pace with the reader, yielding **1.261×** (`881k PPS`) on 20k packets and **1.244×** (`785k PPS`) on 100k packets.
   - Scaling to **4 or 8 workers** (`lbs=2, workers=2..4`) adds a second LoadBalancer queue hop (`Reader -> LB -> Worker`) and extra context switches without accelerating the single PCAP reader, reducing parallel efficiency from **62.2% (2w)** to **29.5% (4w)** and **13.7% (8w)**.
3. **NEXUS DPI vs. Original Baselines**:
   - Replacing the original `dpi_mt.cpp` global `app_mutex` lock, 500 ms drain sleep, and double-modulo `hash % 2` worker starvation improved multi-threaded throughput from **96,037 PPS** (`baseline_mt_4w` on 100k) to **785,168 PPS** (`nexus_multi_2w` on 100k) — an **8.18× speedup** over the original multi-threaded engine and **3.80×** over the original single-threaded `dpi_simple`.
