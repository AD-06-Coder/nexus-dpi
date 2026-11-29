# NEXUS DPI — API Documentation

Base URL: `http://127.0.0.1:8000` (interactive OpenAPI docs at `/docs`).

## Health & Engine Control
- `GET /api/health` — Returns backend, SQLite/PostgreSQL, IPC server (`127.0.0.1:9100`), and `nexus_dpi.exe` status.
- `GET /api/engine/status` — Returns active engine status, Npcap availability, and latest session summary.
- `GET /api/engine/interfaces` — Queries `nexus_dpi.exe --list-interfaces` for Windows Npcap adapters.
- `GET /api/engine/pcaps` — Lists validated `.pcap` files inside repository root, `test-data/`, and `captures/`.
- `POST /api/engine/start` — Launches `nexus_dpi.exe` with validated `source_type` (`pcap` | `live`), `pcap_file` or `interface_name`, `mode` (`single` | `multi`), `num_lbs`, `workers_per_lb`, `output_pcap`, `enable_security`.
- `POST /api/engine/stop` — Terminates active engine subprocess gracefully.

## Dashboard & Telemetry
- `GET /api/dashboard/overview?session_id=...` — Totals, protocol distribution, application distribution, timeseries, and top IPs.
- `GET /api/traffic/live?search=...&protocol=...&limit=100&offset=0` — Searchable/paginated live flow telemetry.
- `GET /api/flows?app=...&blocked=...` — Bidirectional flow list.
- `GET /api/flows/{flow_id}` — Detailed single flow record.
- `GET /api/applications` — Identified applications with packet/byte counts and associated domains.
- `GET /api/domains` — Observed domains (SNI, HTTP Host, DNS queries).
- `GET /api/alerts?severity=...&category=...` — Heuristic security alerts and severity counts.
- `GET /api/export/report?session_id=...` — JSON export of session metadata, flows, alerts, and rules.

## Firewall Rules
- `GET /api/rules` — List all rules ordered by `priority` ascending.
- `POST /api/rules` — Create rule (`name`, `rule_type`: `src_ip|dst_ip|app|domain|protocol|port`, `value`, `action`: `allow|block`, `enabled`, `priority`, optional `expires_at`).
- `PUT /api/rules/{rule_id}` — Update rule fields or enable/disable toggle.
- `DELETE /api/rules/{rule_id}` — Delete rule.

## Analytics & Performance Lab
- `GET /api/analytics/traffic?start_iso=...&end_iso=...` — Timeseries, top sources/destinations/domains, drop/error counters.
- `GET /api/analytics/protocols` — Protocol & application breakdowns.
- `GET /api/analytics/performance` — Historical benchmark runs & engine sessions.
- `POST /api/analytics/benchmark` — Executes controlled ST vs. MT benchmarks on a selected `.pcap` (`worker_counts`, `include_legacy_baselines`, `repeats`).

## Live Browser Proxy Enforcer
- `GET /api/proxy/status` — Returns HTTP/HTTPS proxy state (`127.0.0.1:8888`), Windows system proxy toggle status, allow/block counters, and recent events.
- `POST /api/proxy/start` — Starts the local `CONNECT` proxy (`enable_system_proxy: true|false`, backing up original Windows proxy settings before enabling).
- `POST /api/proxy/stop` — Stops the proxy and automatically restores original Windows proxy settings.
- `POST /api/proxy/restore` — Manually restores backed-up Windows Internet Settings.

## WebSocket
- `WS /ws/live` — Broadcasts real-time JSON messages (`session_started`, `flow_created`, `flow_updated`, `app_classified`, `alert_generated`, `rule_triggered`, `proxy_blocked`, `capture_stats`, `session_completed`, `engine_stopped`).
