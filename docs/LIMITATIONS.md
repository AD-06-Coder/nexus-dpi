# NEXUS DPI — Technical Limitations & Honest Boundaries

1. **Encrypted Traffic Opacity (TLS 1.3 ECH, DoH, DoT, QUIC)**:
   - Standard TLS 1.2/1.3 exposes SNI in the plaintext ClientHello, allowing domain extraction.
   - **Encrypted Client Hello (ECH)** encrypts the ClientHello SNI; NEXUS DPI detects ECH (`0xfe0d`) and classifies the flow honestly as `Encrypted / Unclassified` rather than fabricating a domain.
   - **QUIC / HTTP/3** encrypts Initial CRYPTO frames using RFC 9001 keys; NEXUS DPI detects QUIC Long Headers on UDP/443 and marks the domain `Encrypted / Unclassified` instead of guessing from encrypted bytes.
   - **DNS-over-TLS (port 853)** and **DNS-over-HTTPS (port 443)** hide DNS query names inside encrypted tunnels.
2. **Offline Filtering, Passive Npcap, and Local Proxy Scope**:
   - In offline PCAP mode, `BLOCK` rules exclude matching packets from the filtered output `.pcap` file. This is **not** live inline network blocking.
   - Npcap provides passive packet capture (`wpcap.dll`), **not** inline packet dropping. True inline packet-level enforcement for arbitrary non-proxy applications on Windows would require a kernel-mode Windows Filtering Platform (WFP) callout driver or WinDivert driver.
   - The integrated **Live Web Proxy Enforcer** (`127.0.0.1:8888`) provides genuine user-space browser blocking (`403 Forbidden`) for HTTP/HTTPS `CONNECT` traffic when Windows System Proxy is enabled, without TLS MITM decryption; non-proxy-aware apps or raw UDP protocols bypass it.
3. **Host Live Capture Environment**:
   - On hosts without Npcap installed, `--list-interfaces` and `/api/engine/interfaces` report `npcap_available: false` cleanly while keeping all offline PCAP, security, rules, analytics, and benchmarking features fully operational.
4. **Heuristic Security Detections**:
   - Layer 6 heuristics (port scan, SYN rate, connection frequency, DNS entropy/NXDOMAIN, volume spike, RST bursts) detect **suspicious behavioral indicators** based on configurable thresholds. They are **not** signature-verified intrusion confirmations and require analyst context.
   - Cross-worker heuristic states are sharded by source IP; under heavy multi-worker burst reordering, window boundaries and cooldowns can vary slightly between single-threaded and multi-threaded schedules.
5. **PCAP Format Support**:
   - `PcapFileReader` supports classic libpcap (`.pcap`, microsecond & nanosecond magic, both endiannesses) with Ethernet (`DLT_EN10MB`) link headers. `.pcapng` files are not parsed natively unless converted to classic `.pcap`.
6. **Single-Reader Bottleneck**:
   - Offline PCAP benchmarking reads sequentially on one reader thread, causing multi-threaded speedup to peak around 2 workers (~1.24–1.26×) before reader I/O serialization limits further thread scaling (Amdahl's Law).
