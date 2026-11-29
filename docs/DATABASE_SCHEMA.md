# NEXUS DPI — Database Schema

The backend uses SQLAlchemy 2.0 declarative models (`backend/app/models/db_models.py`), initialized on SQLite (`backend/nexus_dpi.db` with WAL mode & foreign keys) and compatible with PostgreSQL by setting `NEXUS_DATABASE_URL`.

Raw packets are **never** stored in the database; only aggregated session, flow, application, domain, alert, rule, and benchmark metadata are persisted.

## Entity Relationship Diagram

```mermaid
erDiagram
    engine_sessions ||--o{ flows : "has"
    engine_sessions ||--o{ applications : "aggregates"
    engine_sessions ||--o{ domains : "observes"
    engine_sessions ||--o{ alerts : "triggers"
    engine_sessions ||--o{ traffic_stats : "samples"

    engine_sessions {
        string id PK
        string mode
        string source
        string status
        int num_lbs
        int total_workers
        bigint total_packets
        bigint total_bytes
        bigint forwarded_packets
        bigint blocked_packets
        float duration_ms
        float packets_per_sec
        float megabytes_per_sec
    }
    flows {
        int id PK
        string session_id FK
        bigint engine_flow_id
        string src_ip
        string dst_ip
        int src_port
        int dst_port
        int protocol
        bigint packets_c2s
        bigint packets_s2c
        bigint bytes_c2s
        bigint bytes_s2c
        bigint first_seen_us
        bigint last_seen_us
        string state
        string app_name
        string domain
        bool blocked
    }
    applications {
        int id PK
        string session_id FK
        string name
        string protocol
        bigint flow_count
        bigint packet_count
        bigint byte_count
        bigint blocked_flows
    }
    domains {
        int id PK
        string session_id FK
        string domain
        string app_name
        bigint flow_count
        bigint first_seen_us
        bigint last_seen_us
    }
    firewall_rules {
        string id PK
        string name
        string rule_type
        string value
        string action
        bool enabled
        int priority
        string enforcement_scope
        datetime created_at
        datetime expires_at
    }
    alerts {
        int id PK
        string session_id FK
        string alert_id
        bigint timestamp_us
        string severity
        string src_ip
        string dst_ip
        string category
        text description
        text evidence
        text detection_reason
    }
    traffic_stats {
        int id PK
        string session_id FK
        datetime recorded_at
        bigint total_packets
        bigint total_bytes
        float packets_per_sec
        float megabytes_per_sec
    }
    benchmark_runs {
        int id PK
        string pcap_file
        string engine_variant
        int total_workers
        float duration_ms
        float packets_per_sec
        float speedup
        float efficiency
    }
```

## Indexes
- `flows`: unique `(session_id, engine_flow_id)`, composite `(session_id, last_seen_us)`, plus `src_ip`, `dst_ip`, `protocol`, `app_name`, `domain`, `blocked`.
- `alerts`: `session_id`, `timestamp_us`, `severity`, `src_ip`, `category`.
- `firewall_rules`: `rule_type`, `enabled`, `priority`.
