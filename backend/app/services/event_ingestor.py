from datetime import datetime, timezone
from typing import Any
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.db_models import (
    AlertModel,
    ApplicationModel,
    DomainModel,
    EngineSessionModel,
    FlowModel,
    TrafficStatModel,
)


def _proto_name(proto_num: int) -> str:
    if proto_num == 6:
        return "TCP"
    if proto_num == 17:
        return "UDP"
    if proto_num in (1, 58):
        return "ICMP"
    return f"Proto({proto_num})"


class EventIngestor:
    """Persists aggregated NDJSON events emitted by the C++ NexusEngine."""

    def ingest(self, db: Session, event: dict[str, Any]) -> dict[str, Any] | None:
        etype = event.get("event")
        session_id = str(event.get("session_id") or "default")
        if not etype:
            return None

        self._ensure_session(db, session_id, event)

        if etype == "session_started":
            sess = db.get(EngineSessionModel, session_id)
            if sess:
                sess.mode = str(event.get("mode", sess.mode))
                sess.source = str(event.get("source", sess.source))
                sess.num_lbs = int(event.get("num_lbs", sess.num_lbs))
                sess.total_workers = int(event.get("num_workers", sess.total_workers))
                sess.status = "running"
            db.commit()
            return {"type": "session_started", "data": event}

        if etype in ("flow_created", "flow_updated", "app_classified"):
            flow_id = int(event.get("flow_id", 0))
            stmt = select(FlowModel).where(
                FlowModel.session_id == session_id,
                FlowModel.engine_flow_id == flow_id,
            )
            flow = db.execute(stmt).scalar_one_or_none()
            prev_app = flow.app_name if flow else None
            prev_domain = flow.domain if flow else ""
            prev_packets = (flow.packets_c2s + flow.packets_s2c) if flow else 0
            prev_bytes = (flow.bytes_c2s + flow.bytes_s2c) if flow else 0
            prev_blocked = flow.blocked if flow else False

            if not flow:
                flow = FlowModel(
                    session_id=session_id,
                    engine_flow_id=flow_id,
                    worker_id=int(event.get("worker_id", 0)),
                    src_ip=str(event.get("src_ip", "")),
                    dst_ip=str(event.get("dst_ip", "")),
                    src_port=int(event.get("src_port", 0)),
                    dst_port=int(event.get("dst_port", 0)),
                    protocol=int(event.get("protocol", 6)),
                    packets_c2s=0,
                    packets_s2c=0,
                    bytes_c2s=0,
                    bytes_s2c=0,
                    first_seen_us=0,
                    last_seen_us=0,
                    state="NEW",
                    app_name="Unknown",
                    domain="",
                    classification_method="none",
                    classification_confidence="none",
                    blocked=False,
                    block_reason="",
                )
                db.add(flow)

            flow.packets_c2s = int(event.get("packets_c2s", flow.packets_c2s))
            flow.packets_s2c = int(event.get("packets_s2c", flow.packets_s2c))
            flow.bytes_c2s = int(event.get("bytes_c2s", flow.bytes_c2s))
            flow.bytes_s2c = int(event.get("bytes_s2c", flow.bytes_s2c))
            flow.first_seen_us = int(event.get("first_seen_us", flow.first_seen_us))
            flow.last_seen_us = int(event.get("last_seen_us", flow.last_seen_us))
            flow.state = str(event.get("state", flow.state))
            flow.app_name = str(event.get("app", flow.app_name))
            flow.domain = str(event.get("domain", flow.domain))
            flow.classification_method = str(event.get("classification_method", flow.classification_method))
            flow.classification_confidence = str(event.get("classification_confidence", flow.classification_confidence))
            flow.blocked = bool(event.get("blocked", flow.blocked))
            flow.block_reason = str(event.get("block_reason", flow.block_reason))
            flow.updated_at = datetime.now(timezone.utc)

            cur_packets = flow.packets_c2s + flow.packets_s2c
            cur_bytes = flow.bytes_c2s + flow.bytes_s2c
            delta_packets = max(0, cur_packets - prev_packets)
            delta_bytes = max(0, cur_bytes - prev_bytes)

            self._update_application(
                db,
                session_id=session_id,
                app_name=flow.app_name,
                prev_app=prev_app,
                protocol=_proto_name(flow.protocol),
                is_new_flow=(prev_app is None),
                delta_packets=delta_packets,
                delta_bytes=delta_bytes,
                cur_packets=cur_packets,
                cur_bytes=cur_bytes,
                blocked_now=(flow.blocked and not prev_blocked),
            )

            if flow.domain and flow.domain != "Encrypted / Unclassified":
                self._update_domain(
                    db,
                    session_id=session_id,
                    domain=flow.domain,
                    app_name=flow.app_name,
                    is_new_domain=(flow.domain != prev_domain),
                    first_seen_us=flow.first_seen_us,
                    last_seen_us=flow.last_seen_us,
                )

            db.commit()
            return {"type": etype, "data": event}

        if etype == "alert_generated":
            alert = AlertModel(
                session_id=session_id,
                alert_id=str(event.get("alert_id", "")),
                timestamp_us=int(event.get("timestamp_us", 0)),
                severity=str(event.get("severity", "low")),
                src_ip=str(event.get("src_ip", "")),
                dst_ip=str(event.get("dst_ip", "")),
                category=str(event.get("category", "")),
                description=str(event.get("description", "")),
                evidence=str(event.get("evidence", "")),
                detection_reason=str(event.get("detection_reason", "")),
            )
            db.add(alert)
            db.commit()
            return {"type": "alert_generated", "data": event}

        if etype == "rule_triggered":
            flow_id = int(event.get("flow_id", 0))
            flow = db.execute(
                select(FlowModel).where(
                    FlowModel.session_id == session_id,
                    FlowModel.engine_flow_id == flow_id,
                )
            ).scalar_one_or_none()
            if flow and event.get("action") == "block":
                flow.blocked = True
                flow.state = "BLOCKED"
                flow.block_reason = str(event.get("reason", ""))
            db.commit()
            return {"type": "rule_triggered", "data": event}

        if etype == "capture_stats":
            stat = TrafficStatModel(
                session_id=session_id,
                total_packets=int(event.get("total_packets", 0)),
                total_bytes=int(event.get("total_bytes", 0)),
                forwarded_packets=int(event.get("forwarded_packets", 0)),
                blocked_packets=int(event.get("blocked_packets", 0)),
                tcp_packets=int(event.get("tcp_packets", 0)),
                udp_packets=int(event.get("udp_packets", 0)),
                icmp_packets=int(event.get("icmp_packets", 0)),
                packets_per_sec=float(event.get("packets_per_sec", 0.0)),
                megabytes_per_sec=float(event.get("megabytes_per_sec", 0.0)),
            )
            db.add(stat)
            sess = db.get(EngineSessionModel, session_id)
            if sess:
                sess.total_packets = stat.total_packets
                sess.total_bytes = stat.total_bytes
                sess.forwarded_packets = stat.forwarded_packets
                sess.blocked_packets = stat.blocked_packets
                sess.tcp_packets = stat.tcp_packets
                sess.udp_packets = stat.udp_packets
                sess.icmp_packets = stat.icmp_packets
                sess.total_flows = int(event.get("total_flows", sess.total_flows))
                sess.total_alerts = int(event.get("total_alerts", sess.total_alerts))
                sess.duration_ms = float(event.get("duration_ms", sess.duration_ms))
                sess.packets_per_sec = stat.packets_per_sec
                sess.megabytes_per_sec = stat.megabytes_per_sec
            db.commit()
            return {"type": "capture_stats", "data": event}

        if etype == "session_completed":
            sess = db.get(EngineSessionModel, session_id)
            if sess:
                sess.status = "completed"
                sess.ended_at = datetime.now(timezone.utc)
                sess.total_packets = int(event.get("total_packets", sess.total_packets))
                sess.total_bytes = int(event.get("total_bytes", sess.total_bytes))
                sess.forwarded_packets = int(event.get("forwarded_packets", sess.forwarded_packets))
                sess.blocked_packets = int(event.get("blocked_packets", sess.blocked_packets))
                sess.parse_errors = int(event.get("parse_errors", sess.parse_errors))
                sess.queue_drops = int(event.get("queue_drops", sess.queue_drops))
                sess.total_flows = int(event.get("total_flows", sess.total_flows))
                sess.total_alerts = int(event.get("total_alerts", sess.total_alerts))
                sess.duration_ms = float(event.get("duration_ms", sess.duration_ms))
                sess.packets_per_sec = float(event.get("packets_per_sec", sess.packets_per_sec))
                sess.megabytes_per_sec = float(event.get("megabytes_per_sec", sess.megabytes_per_sec))
            stat = TrafficStatModel(
                session_id=session_id,
                total_packets=int(event.get("total_packets", 0)),
                total_bytes=int(event.get("total_bytes", 0)),
                forwarded_packets=int(event.get("forwarded_packets", 0)),
                blocked_packets=int(event.get("blocked_packets", 0)),
                packets_per_sec=float(event.get("packets_per_sec", 0.0)),
                megabytes_per_sec=float(event.get("megabytes_per_sec", 0.0)),
            )
            db.add(stat)
            db.commit()
            return {"type": "session_completed", "data": event}

        return None

    def _ensure_session(self, db: Session, session_id: str, event: dict[str, Any]) -> None:
        sess = db.get(EngineSessionModel, session_id)
        if not sess:
            sess = EngineSessionModel(
                id=session_id,
                mode=str(event.get("mode", "multi")),
                source=str(event.get("source", "ipc")),
                status="running",
            )
            db.add(sess)
            db.flush()

    def _update_application(
        self,
        db: Session,
        session_id: str,
        app_name: str,
        prev_app: str | None,
        protocol: str,
        is_new_flow: bool,
        delta_packets: int,
        delta_bytes: int,
        cur_packets: int,
        cur_bytes: int,
        blocked_now: bool,
    ) -> None:
        if prev_app and prev_app != app_name:
            old_row = db.execute(
                select(ApplicationModel).where(
                    ApplicationModel.session_id == session_id,
                    ApplicationModel.name == prev_app,
                )
            ).scalar_one_or_none()
            if old_row:
                old_row.flow_count = max(0, old_row.flow_count - 1)
                old_row.packet_count = max(0, old_row.packet_count - max(0, cur_packets - delta_packets))
                old_row.byte_count = max(0, old_row.byte_count - max(0, cur_bytes - delta_bytes))

        row = db.execute(
            select(ApplicationModel).where(
                ApplicationModel.session_id == session_id,
                ApplicationModel.name == app_name,
            )
        ).scalar_one_or_none()
        if not row:
            row = ApplicationModel(
                session_id=session_id,
                name=app_name,
                protocol=protocol,
                flow_count=0,
                packet_count=0,
                byte_count=0,
                blocked_flows=0,
            )
            db.add(row)

        if is_new_flow or (prev_app is not None and prev_app != app_name):
            row.flow_count += 1
            if prev_app is not None and prev_app != app_name:
                row.packet_count += cur_packets
                row.byte_count += cur_bytes
            else:
                row.packet_count += delta_packets
                row.byte_count += delta_bytes
        else:
            row.packet_count += delta_packets
            row.byte_count += delta_bytes

        if blocked_now:
            row.blocked_flows += 1

    def _update_domain(
        self,
        db: Session,
        session_id: str,
        domain: str,
        app_name: str,
        is_new_domain: bool,
        first_seen_us: int,
        last_seen_us: int,
    ) -> None:
        row = db.execute(
            select(DomainModel).where(
                DomainModel.session_id == session_id,
                DomainModel.domain == domain,
            )
        ).scalar_one_or_none()
        if not row:
            row = DomainModel(
                session_id=session_id,
                domain=domain,
                app_name=app_name,
                flow_count=1,
                first_seen_us=first_seen_us,
                last_seen_us=last_seen_us,
            )
            db.add(row)
        else:
            row.app_name = app_name
            if is_new_domain:
                row.flow_count += 1
            if last_seen_us > row.last_seen_us:
                row.last_seen_us = last_seen_us
