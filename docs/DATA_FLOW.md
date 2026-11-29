# NEXUS DPI — Data Flow & IPC Protocol

## 1. Packet & Event Data Flow

```mermaid
sequenceDiagram
    participant Src as PCAP / Npcap Reader
    participant LB as Load Balancer
    participant W as FastPath Worker
    participant IPC as EventEmitter (TCP 9100)
    participant BE as FastAPI Backend + DB
    participant UI as React Dashboard (WS)

    Src->>Src: Parse L2/L3/L4 & compute CanonicalFlowKey
    Src->>LB: Push PacketJob (hash % num_lbs)
    LB->>W: Push PacketJob (mixHash % workers_per_lb)
    W->>W: FlowTable lookup/update + TCP reassembly
    W->>W: AppClassifier (TLS SNI / HTTP / DNS / QUIC)
    W->>W: RuleEngine evaluate (priority ALLOW/BLOCK)
    W->>W: ThreatDetector shard check (by src_ip)
    W-->>IPC: Aggregated JSONL events (flow/app/alert/rule/stats)
    IPC->>BE: NDJSON over 127.0.0.1:9100
    BE->>BE: Persist to SQLite/PostgreSQL
    BE->>UI: Broadcast over WebSocket /ws/live
```

## 2. IPC Protocol Specification (JSON Lines / NDJSON)

Transport: Localhost TCP (`127.0.0.1:9100` by default) or optional `.jsonl` file (`--ipc-jsonl`).  
Independence: `EventEmitter` uses a bounded non-blocking queue (`8192` items) and a 250 ms send timeout. If the backend is offline or disconnects, events drop safely without blocking packet processing.

### Event Types
1. `session_started` — `session_id`, `mode`, `source`, `num_lbs`, `num_workers`
2. `flow_created` / `flow_updated` / `app_classified` — `flow_id`, `worker_id`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `packets_c2s`, `packets_s2c`, `bytes_c2s`, `bytes_s2c`, `first_seen_us`, `last_seen_us`, `state`, `app`, `domain`, `classification_method`, `classification_confidence`, `blocked`, `block_reason`
   - *Note*: `flow_updated` is emitted only every 25 packets or on state closure/block to prevent per-packet IPC flooding.
3. `alert_generated` — `alert_id`, `timestamp_us`, `severity`, `src_ip`, `dst_ip`, `category`, `description`, `evidence`, `detection_reason`
4. `rule_triggered` — `flow_id`, `rule_id`, `rule_name`, `rule_type`, `action`, `src_ip`, `dst_ip`, `app`, `domain`, `reason`
5. `capture_stats` — periodic aggregated counters (`total_packets`, `total_bytes`, `forwarded_packets`, `blocked_packets`, `pps`, `mbps`)
6. `session_completed` — final session counters, error counts, duration, and throughput.
