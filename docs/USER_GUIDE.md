# NEXUS DPI — Beginner's User Guide

Welcome to **NEXUS DPI**. This guide walks you through using the application from scratch — no prior networking tool experience required.

---

## 1. What Does NEXUS DPI Do?

Think of a **PCAP file** (`.pcap`) as a recording of network conversations (like a flight recorder for internet traffic). NEXUS DPI reads either a recorded `.pcap` file or live Windows network traffic (if Npcap is installed) and:

1. **Identifies applications & websites** (YouTube, Google, GitHub, Microsoft, HTTP, DNS, etc.).
2. **Tracks conversations ("flows")** between computers, showing how much data went each way.
3. **Filters unwanted traffic** into a new `.pcap` file using rules you configure.
4. **Flags suspicious patterns** (like port scanning or unusual connection bursts) with plain-English explanations.
5. **Measures speed** comparing single-threaded vs. multi-threaded processing.

---

## 2. Starting the Application

### Option A — One-Command Launch (Windows PowerShell)
From the project root folder:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\start_nexus.ps1
```

### Option B — Manual Launch (Two Terminals)
**Terminal 1 (Backend API & Engine Controller):**
```powershell
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```
**Terminal 2 (Web Dashboard):**
```powershell
cd frontend
npm run dev
```

Once both are running, open your browser to:
**http://localhost:5173/**

At the top bar, check the three status badges:
- `API ONLINE` (green): Backend is ready.
- `WS STREAM` (green): Live updates are connected.
- `ENGINE IDLE` / `CAPTURE ACTIVE`: Shows whether a packet scan is currently running.

---

## 3. Your First Packet Analysis (Step by Step)

1. Open **http://localhost:5173/** — you start on the **Overview** page.
2. If no data has been analyzed yet, click **Analyze test_dpi.pcap**.
   - Alternatively, click **Engine Settings** in the left sidebar, pick any `.pcap` file from **PCAP Input File**, and click **Start Engine**.
3. Within a second or two, the dashboard updates automatically with real telemetry:
   - **Total Packets** & **Total Volume**
   - **Active Flows** (unique conversations)
   - **Traffic & Processing Rate** chart
   - **Protocol Distribution** (TCP, UDP, ICMP) and **Application Distribution**

### Included Sample PCAP Files You Can Try
| File | What's Inside |
|---|---|
| `test_dpi.pcap` | Small sample (77 packets): YouTube, Google, Facebook, GitHub, Microsoft, Netflix, HTTP, DNS, and a blocked IP (`192.168.1.50`). |
| `test-data/security_lab.pcap` | Security test capture (143 packets): normal web traffic + simulated port scan, SYN burst, TCP RST failures, and suspicious DNS queries. |
| `test-data/small_1k.pcap` | 1,000 packets for quick tests. |
| `test-data/medium_20k.pcap` | 20,000 packets for medium benchmarks. |
| `test-data/large_100k.pcap` | 100,000 packets for multi-threaded scaling benchmarks. |

---

## 4. Exploring Each Page of the Dashboard

### 1. Overview
High-level summary cards and charts for the latest analysis session. Use **Export Report** in the top-right header anytime to download a JSON report of the session, flows, alerts, and rules.

### 2. Live Traffic
A live-updating table of traffic flows.
- Use the **search bar** to filter by IP address, website domain (`youtube.com`), or app (`GitHub`).
- Use the **Protocol dropdown** (`TCP`, `UDP`, `ICMP`).
- Click column headers to sort, or click **Pause** if rows update too quickly while you read.

### 3. Connections
Shows every bidirectional conversation (`Initiator -> Responder`).
- **Packets (C2S/S2C)** shows Client-to-Server vs. Server-to-Client counts.
- **Click any row** to open the slide-out **Flow Inspector** panel with exact timestamps, duration, classification method (e.g. `tls_sni`, `http_host`, `dns_query`), confidence level, and whether it was blocked.

### 4. Applications
Groups traffic by identified application (`YouTube`, `Microsoft`, `DNS`, etc.) along with associated domains and filtering status.
*(Note: Some encrypted protocols like QUIC or TLS with Encrypted Client Hello appear honestly as `Encrypted / Unclassified` because their domain names are hidden.)*

### 5. Threat Center
Shows suspicious behavioral alerts detected by the security heuristics.
- Try running `test-data/security_lab.pcap` from **Engine Settings**, then open **Threat Center**.
- Filter alerts by **Severity** (`Critical`, `High`, `Medium`, `Low`) or **Category** (`port_scan_indicator`, `unusual_syn_rate`, `dns_query_anomaly`, etc.).
- Each alert explains **Evidence** (the exact numbers observed) and **Reason** (why the threshold triggered). Remember these are suspicious indicators, not guaranteed attacks.

### 6. Firewall Rules
Lets you control what traffic gets filtered out when writing an output `.pcap` file.
- **Create a Rule**:
  1. Give it a **Name** (e.g., `Block TikTok`).
  2. Pick a **Type**: `Domain` (supports `*.tiktok.com`), `Application` (`YouTube`), `Source IP`, `Destination IP`, `Port`, or `Protocol`.
  3. Enter the **Value**, choose **Block** or **Allow**, and set a **Priority** (lower number = checked first, e.g. `10` overrides `100`).
  4. Click **Add Rule**.
- Click the green **ENABLED** badge on any rule to temporarily disable it, or use the edit/trash icons.
- **Offline Filtering vs. Live Browser Blocking**:
  - In offline PCAP mode, `BLOCK` rules exclude matching packets from the saved output `.pcap` inside `captures/`.
  - To block websites **live in your browser (Chrome/Edge)**, use the **Live Browser Blocking — Local HTTP/HTTPS Proxy** card at the top of **Firewall Rules**: click **Enable Live Blocking** (`127.0.0.1:8888`, automatically backed up and applied to Windows System Proxy), test opening a blocked domain such as `*.youtube.com`, and click **Stop & Restore** when finished to restore your original Windows proxy settings.

### 7. Analytics
Shows historical throughput trends, top source/destination IPs, top domains, and packet drop/error counters, with optional start/end date filters.

### 8. Performance Lab
Compare single-threaded vs. multi-threaded engine performance directly from the UI:
1. Choose a **PCAP Dataset** (e.g., `test-data/medium_20k.pcap` or `test-data/large_100k.pcap`).
2. Keep **MT Worker Counts** as `1, 2, 4, 8`.
3. Click **Run Benchmark**.
4. View real measured **Packets/sec (PPS)**, **Duration (ms)**, **Speedup**, **Efficiency**, and **Memory (RSS)** in the charts and table.

### 9. Engine Settings
Controls how captures run:
- Switch between **Offline PCAP File** and **Live Network Interface (Npcap)**.
- Choose **Multi-Threaded Pipeline** (and set Load Balancers / Workers per LB) or **Single-Threaded Baseline**.
- View system health (`Backend Status`, `Database`, `IPC Listener`, `C++ Engine Binary`, `Npcap Driver`).

---

## 5. Using the C++ Engine Directly from Command Line (Optional)

You can also run the C++ engine standalone without the backend or browser:

```powershell
# Analyze a PCAP with multi-threaded mode (2 LBs x 2 workers = 4 workers)
.\build\dpi-engine\nexus_dpi.exe --input test_dpi.pcap --output captures\out.pcap --mode multi --lbs 2 --workers 2

# Block YouTube and a specific IP while writing filtered output
.\build\dpi-engine\nexus_dpi.exe --input test_dpi.pcap --output captures\filtered.pcap --block-app YouTube --block-ip 192.168.1.50

# Run single-threaded mode and print JSON metrics
.\build\dpi-engine\nexus_dpi.exe --input test-data\medium_20k.pcap --mode single --json-summary

# Check whether Npcap is available for live Windows capture
.\build\dpi-engine\nexus_dpi.exe --list-interfaces
```

---

## 6. Enabling Live Network Capture on Windows (Optional)

By default, NEXUS DPI runs offline `.pcap` analysis without needing special drivers or administrator rights. If you want to capture live traffic from your Wi-Fi or Ethernet card:

1. Download and install **Npcap** from https://npcap.com/ (requires Administrator privileges).
2. Restart the NEXUS DPI backend (run as Administrator if Windows restricts adapter access).
3. Go to **Engine Settings** → **Live Network Interface (Npcap)**, pick your adapter, and click **Start Engine**.

---

## 7. Quick Troubleshooting

- **Dashboard shows "No Traffic Analysis Session Yet"**: Run `test_dpi.pcap` via the button on **Overview** or from **Engine Settings**.
- **Backend API error / red status badge**: Ensure Uvicorn is running on `127.0.0.1:8000` (`scripts\start_nexus.ps1`).
- **Live Capture button disabled**: Npcap is not installed on this Windows machine; switch to **Offline PCAP File** mode, which is always available.
