import asyncio
from pathlib import Path
import sys
import time

import pytest
from fastapi.testclient import TestClient

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.config import settings
import app.database.session as db_session
from app.database.session import Base, _make_engine, init_db
from app.main import app
from app.services.event_ingestor import EventIngestor
from app.services.ipc_server import ipc_server
from app.services.proxy_enforcer import proxy_enforcer


@pytest.fixture(autouse=True)
def reset_db(tmp_path):
    # Isolate test DB, IPC port, and Proxy port so pytest never touches a running live server
    test_db = tmp_path / "test_nexus.db"
    test_engine = _make_engine(f"sqlite:///{test_db.as_posix()}")
    orig_engine = db_session.engine
    orig_session_local = db_session.SessionLocal
    orig_ipc_port = ipc_server.port
    orig_proxy_port = proxy_enforcer.port

    db_session.engine = test_engine
    db_session.SessionLocal.configure(bind=test_engine)
    init_db(test_engine)
    ipc_server.port = 0
    proxy_enforcer.port = 18888
    try:
        yield
    finally:
        ipc_server.port = orig_ipc_port
        proxy_enforcer.port = orig_proxy_port
        db_session.engine = orig_engine
        db_session.SessionLocal.configure(bind=orig_engine)
        test_engine.dispose()


def test_health_and_empty_overview():
    with TestClient(app) as client:
        r = client.get("/api/health")
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "healthy"
        assert data["database"] == "ok"
        assert data["ipc_listening"] is True
        assert data["engine_binary_found"] is True

        ov = client.get("/api/dashboard/overview")
        assert ov.status_code == 200
        assert ov.json()["totals"]["total_packets"] == 0


def test_rule_crud_and_validation():
    with TestClient(app) as client:
        r = client.post(
            "/api/rules",
            json={
                "name": "Block YouTube",
                "rule_type": "app",
                "value": "YouTube",
                "action": "block",
                "priority": 50,
            },
        )
        assert r.status_code == 201
        created = r.json()
        rid = created["id"]
        assert created["enforcement_scope"] == "offline_pcap_filter"

        listed = client.get("/api/rules").json()
        assert len(listed) == 1 and listed[0]["id"] == rid

        upd = client.put(f"/api/rules/{rid}", json={"enabled": False, "priority": 20})
        assert upd.status_code == 200
        assert upd.json()["enabled"] is False
        assert upd.json()["priority"] == 20

        bad = client.post(
            "/api/rules",
            json={"name": "Bad", "rule_type": "invalid_type", "value": "x"},
        )
        assert bad.status_code == 422

        d = client.delete(f"/api/rules/{rid}")
        assert d.status_code == 200
        assert client.get("/api/rules").json() == []


def test_path_traversal_rejected():
    with TestClient(app) as client:
        r = client.post(
            "/api/engine/start",
            json={"source_type": "pcap", "pcap_file": "../../Windows/System32/cmd.exe"},
        )
        assert r.status_code == 400


def test_event_ingestor_and_analytics_queries():
    ingestor = EventIngestor()
    with db_session.SessionLocal() as db:
        ingestor.ingest(
            db,
            {
                "event": "session_started",
                "session_id": "s-test",
                "mode": "multi",
                "source": "test_dpi.pcap",
                "num_lbs": 2,
                "num_workers": 4,
            },
        )
        ingestor.ingest(
            db,
            {
                "event": "flow_created",
                "session_id": "s-test",
                "flow_id": 101,
                "worker_id": 0,
                "src_ip": "192.168.1.100",
                "dst_ip": "142.250.185.110",
                "src_port": 50000,
                "dst_port": 443,
                "protocol": 6,
                "packets_c2s": 3,
                "packets_s2c": 1,
                "bytes_c2s": 400,
                "bytes_s2c": 60,
                "first_seen_us": 1000,
                "last_seen_us": 5000,
                "state": "CLASSIFIED",
                "app": "YouTube",
                "domain": "www.youtube.com",
                "classification_method": "tls_sni",
                "classification_confidence": "high",
                "blocked": True,
                "block_reason": "block via app=YouTube",
            },
        )
        ingestor.ingest(
            db,
            {
                "event": "alert_generated",
                "session_id": "s-test",
                "alert_id": "alt-0-1",
                "timestamp_us": 5000,
                "severity": "high",
                "src_ip": "192.168.1.99",
                "dst_ip": "10.0.0.1",
                "category": "port_scan_indicator",
                "description": "Multi-port SYN probe",
                "evidence": "unique_dst_ports=20",
                "detection_reason": "Threshold exceeded",
            },
        )
        ingestor.ingest(
            db,
            {
                "event": "session_completed",
                "session_id": "s-test",
                "total_packets": 4,
                "total_bytes": 460,
                "forwarded_packets": 3,
                "blocked_packets": 1,
                "total_flows": 1,
                "total_alerts": 1,
                "duration_ms": 1.2,
                "packets_per_sec": 3333.3,
                "megabytes_per_sec": 0.36,
            },
        )

    with TestClient(app) as client:
        ov = client.get("/api/dashboard/overview?session_id=s-test").json()
        assert ov["totals"]["total_packets"] == 4
        assert ov["totals"]["blocked_packets"] == 1
        assert ov["totals"]["security_alerts"] == 1

        flows = client.get("/api/flows?session_id=s-test").json()
        assert flows["total"] == 1
        assert flows["items"][0]["domain"] == "www.youtube.com"

        apps = client.get("/api/applications?session_id=s-test").json()
        assert apps["items"][0]["name"] == "YouTube"

        alerts = client.get("/api/alerts?session_id=s-test&severity=high").json()
        assert len(alerts["items"]) == 1


def test_end_to_end_engine_ipc_and_websocket():
    with TestClient(app) as client:
        # Add rule via REST API -> enforced by C++ nexus_dpi.exe!
        r = client.post(
            "/api/rules",
            json={
                "name": "Block YouTube",
                "rule_type": "app",
                "value": "YouTube",
                "action": "block",
                "priority": 50,
            },
        )
        assert r.status_code == 201

        with client.websocket_connect("/ws/live") as ws:
            start = client.post(
                "/api/engine/start",
                json={
                    "source_type": "pcap",
                    "pcap_file": "test_dpi.pcap",
                    "output_pcap": "pytest_filtered.pcap",
                    "mode": "multi",
                    "num_lbs": 2,
                    "workers_per_lb": 2,
                },
            )
            assert start.status_code == 200
            sid = start.json()["session_id"]

            # Wait up to 8s for engine subprocess + IPC completion
            deadline = time.time() + 8.0
            status_data = None
            while time.time() < deadline:
                st = client.get("/api/engine/status").json()
                if not st["running"] and st["latest_session"] and st["latest_session"]["id"] == sid:
                    status_data = st
                    if st["latest_session"]["status"] == "completed":
                        break
                time.sleep(0.15)

            assert status_data is not None
            assert status_data["latest_session"]["status"] == "completed"
            assert status_data["latest_session"]["total_packets"] == 77
            assert status_data["latest_session"]["blocked_packets"] == 1

            # Verify WebSocket received live engine events
            ws_msg = ws.receive_json()
            assert "type" in ws_msg

        deadline_flows = time.time() + 3.0
        ov = client.get(f"/api/dashboard/overview?session_id={sid}").json()
        while ov["totals"]["active_flows"] < 27 and time.time() < deadline_flows:
            time.sleep(0.1)
            ov = client.get(f"/api/dashboard/overview?session_id={sid}").json()
        assert ov["totals"]["active_flows"] == 27
        assert ov["totals"]["applications_identified"] >= 16

        rep = client.get(f"/api/export/report?session_id={sid}")
        assert rep.status_code == 200
        assert len(rep.json()["flows"]) == 27

        # Cleanup generated output pcap
        out_p = settings.captures_dir / "pytest_filtered.pcap"
        if out_p.exists():
            out_p.unlink()


def test_security_lab_alerts_and_benchmark_api():
    with TestClient(app) as client:
        start = client.post(
            "/api/engine/start",
            json={
                "source_type": "pcap",
                "pcap_file": "test-data/security_lab.pcap",
                "output_pcap": "",
                "mode": "multi",
                "num_lbs": 2,
                "workers_per_lb": 2,
                "enable_security": True,
            },
        )
        assert start.status_code == 200
        sid = start.json()["session_id"]

        deadline = time.time() + 10.0
        while time.time() < deadline:
            st = client.get("/api/engine/status").json()
            if not st["running"] and st["latest_session"] and st["latest_session"]["id"] == sid:
                if st["latest_session"]["status"] == "completed":
                    break
            time.sleep(0.1)

        alerts_res = client.get(f"/api/alerts?session_id={sid}")
        assert alerts_res.status_code == 200
        alerts = alerts_res.json()["items"]
        cats = {a["category"] for a in alerts}
        assert "port_scan_indicator" in cats
        assert "unusual_syn_rate" in cats
        assert "dns_query_anomaly" in cats
        assert "repeated_connection_failures" in cats

        bench = client.post(
            "/api/analytics/benchmark",
            json={
                "pcap_file": "test-data/small_1k.pcap",
                "worker_counts": [1, 2],
                "include_legacy_baselines": False,
                "repeats": 1,
            },
        )
        assert bench.status_code == 200
        runs = bench.json()["runs"]
        assert len(runs) == 3
        assert runs[0]["total_packets"] == 1000


def test_live_proxy_enforcer_blocks_matching_domain():
    import socket

    with TestClient(app) as client:
        r = client.post(
            "/api/rules",
            json={
                "name": "Block YouTube",
                "rule_type": "domain",
                "value": "*.youtube.com",
                "action": "block",
                "priority": 10,
            },
        )
        assert r.status_code == 201

        st = client.post("/api/proxy/start", json={"enable_system_proxy": False})
        assert st.status_code == 200
        assert st.json()["running"] is True

        # Simulate a browser HTTPS CONNECT www.youtube.com:443 request against test proxy port
        with socket.create_connection(("127.0.0.1", proxy_enforcer.port), timeout=3) as sock:
            sock.sendall(b"CONNECT www.youtube.com:443 HTTP/1.1\r\nHost: www.youtube.com:443\r\n\r\n")
            resp = sock.recv(4096).decode("latin-1", errors="replace")
        assert "403 Forbidden" in resp
        assert "X-Blocked-By: NEXUS-DPI" in resp

        pst = client.get("/api/proxy/status").json()
        assert pst["blocked_requests"] >= 1
        assert pst["recent_events"][0]["host"] == "www.youtube.com"

        stop_res = client.post("/api/proxy/stop")
        assert stop_res.status_code == 200
        assert stop_res.json()["running"] is False


