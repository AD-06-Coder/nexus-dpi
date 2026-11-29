from datetime import datetime, timezone
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.session import get_db
from app.models.db_models import (
    AlertModel,
    ApplicationModel,
    BenchmarkRunModel,
    DomainModel,
    EngineSessionModel,
    FirewallRuleModel,
    FlowModel,
    TrafficStatModel,
)
from app.schemas.schemas import (
    BenchmarkRequest,
    EngineStartRequest,
    HealthResponse,
    RuleCreate,
    RuleOut,
    RuleUpdate,
)
from app.services.engine_manager import engine_manager
from app.services.ipc_server import ipc_server

router = APIRouter(prefix="/api")


def _latest_session_id(db: Session, requested: str | None = None) -> str | None:
    if requested:
        return requested
    row = db.execute(
        select(EngineSessionModel.id).order_by(desc(EngineSessionModel.started_at)).limit(1)
    ).scalar_one_or_none()
    return row


@router.get("/health", response_model=HealthResponse)
def health(db: Session = Depends(get_db)):
    db_ok = "ok"
    try:
        db.execute(select(1))
    except Exception:
        db_ok = "error"
    return HealthResponse(
        status="healthy" if db_ok == "ok" else "degraded",
        app=settings.app_name,
        version=settings.app_version,
        database=db_ok,
        ipc_listening=ipc_server.is_listening,
        ipc_port=ipc_server.port,
        engine_running=engine_manager.is_running,
        engine_binary_found=settings.nexus_dpi_exe.exists(),
    )


@router.get("/dashboard/overview")
def dashboard_overview(session_id: str | None = None, db: Session = Depends(get_db)):
    sid = _latest_session_id(db, session_id)
    if not sid:
        return {
            "session": None,
            "totals": {
                "total_packets": 0,
                "total_bytes": 0,
                "active_flows": 0,
                "applications_identified": 0,
                "blocked_packets": 0,
                "security_alerts": 0,
                "packets_per_sec": 0.0,
                "megabytes_per_sec": 0.0,
            },
            "protocol_distribution": [],
            "application_distribution": [],
            "traffic_timeseries": [],
            "top_ips": [],
        }

    sess = db.get(EngineSessionModel, sid)
    apps = db.execute(
        select(ApplicationModel)
        .where(ApplicationModel.session_id == sid)
        .order_by(desc(ApplicationModel.packet_count))
    ).scalars().all()
    flows = db.execute(select(FlowModel).where(FlowModel.session_id == sid)).scalars().all()
    alert_count = db.execute(
        select(func.count(AlertModel.id)).where(AlertModel.session_id == sid)
    ).scalar_one()
    stats_rows = db.execute(
        select(TrafficStatModel)
        .where(TrafficStatModel.session_id == sid)
        .order_by(TrafficStatModel.recorded_at)
    ).scalars().all()

    proto_counts: dict[str, int] = {"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}
    ip_bytes: dict[str, int] = {}
    for f in flows:
        p = "TCP" if f.protocol == 6 else "UDP" if f.protocol == 17 else "ICMP" if f.protocol in (1, 58) else "Other"
        pkts = f.packets_c2s + f.packets_s2c
        b = f.bytes_c2s + f.bytes_s2c
        proto_counts[p] += pkts
        ip_bytes[f.src_ip] = ip_bytes.get(f.src_ip, 0) + b
        ip_bytes[f.dst_ip] = ip_bytes.get(f.dst_ip, 0) + b

    top_ips = [
        {"ip": ip, "bytes": b}
        for ip, b in sorted(ip_bytes.items(), key=lambda x: x[1], reverse=True)[:10]
    ]

    identified_apps = sum(1 for a in apps if a.name not in ("Unknown", "Encrypted / Unclassified"))
    return {
        "session": {
            "id": sess.id,
            "mode": sess.mode,
            "source": sess.source,
            "status": sess.status,
            "num_lbs": sess.num_lbs,
            "total_workers": sess.total_workers,
            "started_at": sess.started_at.isoformat() if sess.started_at else None,
            "ended_at": sess.ended_at.isoformat() if sess.ended_at else None,
        }
        if sess
        else None,
        "totals": {
            "total_packets": sess.total_packets if sess else 0,
            "total_bytes": sess.total_bytes if sess else 0,
            "active_flows": len(flows),
            "applications_identified": identified_apps,
            "blocked_packets": sess.blocked_packets if sess else 0,
            "security_alerts": alert_count,
            "packets_per_sec": sess.packets_per_sec if sess else 0.0,
            "megabytes_per_sec": sess.megabytes_per_sec if sess else 0.0,
        },
        "protocol_distribution": [{"name": k, "packets": v} for k, v in proto_counts.items() if v > 0],
        "application_distribution": [
            {"name": a.name, "packets": a.packet_count, "bytes": a.byte_count, "flows": a.flow_count}
            for a in apps[:12]
        ],
        "traffic_timeseries": [
            {
                "timestamp": st.recorded_at.isoformat(),
                "total_packets": st.total_packets,
                "total_bytes": st.total_bytes,
                "packets_per_sec": st.packets_per_sec,
                "megabytes_per_sec": st.megabytes_per_sec,
            }
            for st in stats_rows[-60:]
        ],
        "top_ips": top_ips,
    }


@router.get("/traffic/live")
def live_traffic(
    session_id: str | None = None,
    search: str | None = None,
    protocol: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    sid = _latest_session_id(db, session_id)
    if not sid:
        return {"items": [], "total": 0}

    stmt = select(FlowModel).where(FlowModel.session_id == sid)
    if protocol:
        pmap = {"TCP": 6, "UDP": 17, "ICMP": 1}
        if protocol.upper() in pmap:
            stmt = stmt.where(FlowModel.protocol == pmap[protocol.upper()])
    if search:
        like = f"%{search}%"
        stmt = stmt.where(
            (FlowModel.src_ip.ilike(like))
            | (FlowModel.dst_ip.ilike(like))
            | (FlowModel.app_name.ilike(like))
            | (FlowModel.domain.ilike(like))
        )

    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(
        stmt.order_by(desc(FlowModel.last_seen_us)).offset(offset).limit(limit)
    ).scalars().all()
    items = [
        {
            "flow_id": r.engine_flow_id,
            "timestamp_us": r.last_seen_us,
            "src_ip": r.src_ip,
            "dst_ip": r.dst_ip,
            "src_port": r.src_port,
            "dst_port": r.dst_port,
            "protocol": "TCP" if r.protocol == 6 else "UDP" if r.protocol == 17 else f"Proto({r.protocol})",
            "application": r.app_name,
            "domain": r.domain,
            "bytes": r.bytes_c2s + r.bytes_s2c,
            "packets": r.packets_c2s + r.packets_s2c,
            "classification_status": r.classification_confidence,
            "classification_method": r.classification_method,
            "blocked": r.blocked,
        }
        for r in rows
    ]
    return {"items": items, "total": total}


@router.get("/flows")
def list_flows(
    session_id: str | None = None,
    app: str | None = None,
    blocked: bool | None = None,
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    sid = _latest_session_id(db, session_id)
    if not sid:
        return {"items": [], "total": 0}
    stmt = select(FlowModel).where(FlowModel.session_id == sid)
    if app:
        stmt = stmt.where(FlowModel.app_name == app)
    if blocked is not None:
        stmt = stmt.where(FlowModel.blocked == blocked)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(
        stmt.order_by(desc(FlowModel.last_seen_us)).offset(offset).limit(limit)
    ).scalars().all()
    return {"items": rows, "total": total}


@router.get("/flows/{flow_id}")
def get_flow_detail(flow_id: int, session_id: str | None = None, db: Session = Depends(get_db)):
    sid = _latest_session_id(db, session_id)
    if not sid:
        raise HTTPException(status_code=404, detail="No session found")
    row = db.execute(
        select(FlowModel).where(
            FlowModel.session_id == sid,
            (FlowModel.id == flow_id) | (FlowModel.engine_flow_id == flow_id),
        )
    ).scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=404, detail="Flow not found")
    return row


@router.get("/applications")
def list_applications(session_id: str | None = None, db: Session = Depends(get_db)):
    sid = _latest_session_id(db, session_id)
    if not sid:
        return {"items": []}
    apps = db.execute(
        select(ApplicationModel)
        .where(ApplicationModel.session_id == sid)
        .order_by(desc(ApplicationModel.byte_count))
    ).scalars().all()
    doms = db.execute(select(DomainModel).where(DomainModel.session_id == sid)).scalars().all()
    dom_by_app: dict[str, list[str]] = {}
    for d in doms:
        dom_by_app.setdefault(d.app_name, []).append(d.domain)
    return {
        "items": [
            {
                "name": a.name,
                "protocol": a.protocol,
                "flow_count": a.flow_count,
                "packet_count": a.packet_count,
                "byte_count": a.byte_count,
                "blocked_flows": a.blocked_flows,
                "domains": dom_by_app.get(a.name, []),
            }
            for a in apps
        ]
    }


@router.get("/domains")
def list_domains(session_id: str | None = None, db: Session = Depends(get_db)):
    sid = _latest_session_id(db, session_id)
    if not sid:
        return {"items": []}
    rows = db.execute(
        select(DomainModel)
        .where(DomainModel.session_id == sid)
        .order_by(desc(DomainModel.flow_count))
    ).scalars().all()
    return {"items": rows}


@router.get("/alerts")
def list_alerts(
    session_id: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    db: Session = Depends(get_db),
):
    sid = _latest_session_id(db, session_id)
    if not sid:
        return {"items": [], "counts_by_severity": {}}
    stmt = select(AlertModel).where(AlertModel.session_id == sid)
    if severity:
        stmt = stmt.where(AlertModel.severity == severity.lower())
    if category:
        stmt = stmt.where(AlertModel.category == category)
    rows = db.execute(stmt.order_by(desc(AlertModel.timestamp_us))).scalars().all()
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in rows:
        counts[r.severity] = counts.get(r.severity, 0) + 1
    return {"items": rows, "counts_by_severity": counts}


@router.get("/rules", response_model=list[RuleOut])
def list_rules(db: Session = Depends(get_db)):
    return db.execute(
        select(FirewallRuleModel).order_by(FirewallRuleModel.priority, FirewallRuleModel.created_at)
    ).scalars().all()


@router.post("/rules", response_model=RuleOut, status_code=201)
def create_rule(payload: RuleCreate, db: Session = Depends(get_db)):
    rule = FirewallRuleModel(
        id=f"rule-{uuid.uuid4().hex[:8]}",
        name=payload.name,
        rule_type=payload.rule_type,
        value=payload.value.strip(),
        action=payload.action,
        enabled=payload.enabled,
        priority=payload.priority,
        enforcement_scope="offline_pcap_filter",
        expires_at=payload.expires_at,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return rule


@router.put("/rules/{rule_id}", response_model=RuleOut)
def update_rule(rule_id: str, payload: RuleUpdate, db: Session = Depends(get_db)):
    rule = db.get(FirewallRuleModel, rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    for field, val in payload.model_dump(exclude_unset=True).items():
        setattr(rule, field, val)
    db.commit()
    db.refresh(rule)
    return rule


@router.delete("/rules/{rule_id}")
def delete_rule(rule_id: str, db: Session = Depends(get_db)):
    rule = db.get(FirewallRuleModel, rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    db.delete(rule)
    db.commit()
    return {"deleted": True, "id": rule_id}


@router.get("/analytics/traffic")
def analytics_traffic(
    session_id: str | None = None,
    start_iso: str | None = None,
    end_iso: str | None = None,
    db: Session = Depends(get_db),
):
    sid = _latest_session_id(db, session_id)
    if not sid:
        return {"timeseries": [], "top_sources": [], "top_destinations": [], "top_domains": [], "drops": {}}

    stmt = select(TrafficStatModel).where(TrafficStatModel.session_id == sid)
    if start_iso:
        stmt = stmt.where(TrafficStatModel.recorded_at >= datetime.fromisoformat(start_iso))
    if end_iso:
        stmt = stmt.where(TrafficStatModel.recorded_at <= datetime.fromisoformat(end_iso))
    stats = db.execute(stmt.order_by(TrafficStatModel.recorded_at)).scalars().all()

    flows = db.execute(select(FlowModel).where(FlowModel.session_id == sid)).scalars().all()
    src_map: dict[str, int] = {}
    dst_map: dict[str, int] = {}
    for f in flows:
        b = f.bytes_c2s + f.bytes_s2c
        src_map[f.src_ip] = src_map.get(f.src_ip, 0) + b
        dst_map[f.dst_ip] = dst_map.get(f.dst_ip, 0) + b

    doms = db.execute(
        select(DomainModel).where(DomainModel.session_id == sid).order_by(desc(DomainModel.flow_count)).limit(15)
    ).scalars().all()
    sess = db.get(EngineSessionModel, sid)
    return {
        "timeseries": [
            {
                "timestamp": s.recorded_at.isoformat(),
                "total_packets": s.total_packets,
                "total_bytes": s.total_bytes,
                "blocked_packets": s.blocked_packets,
                "packets_per_sec": s.packets_per_sec,
            }
            for s in stats
        ],
        "top_sources": [{"ip": k, "bytes": v} for k, v in sorted(src_map.items(), key=lambda x: x[1], reverse=True)[:10]],
        "top_destinations": [{"ip": k, "bytes": v} for k, v in sorted(dst_map.items(), key=lambda x: x[1], reverse=True)[:10]],
        "top_domains": [{"domain": d.domain, "app": d.app_name, "flows": d.flow_count} for d in doms],
        "drops": {
            "blocked_packets": sess.blocked_packets if sess else 0,
            "queue_drops": sess.queue_drops if sess else 0,
            "parse_errors": sess.parse_errors if sess else 0,
        },
    }


@router.get("/analytics/protocols")
def analytics_protocols(session_id: str | None = None, db: Session = Depends(get_db)):
    sid = _latest_session_id(db, session_id)
    if not sid:
        return {"protocols": [], "applications": []}
    flows = db.execute(select(FlowModel).where(FlowModel.session_id == sid)).scalars().all()
    protos: dict[str, dict] = {}
    for f in flows:
        name = "TCP" if f.protocol == 6 else "UDP" if f.protocol == 17 else "ICMP" if f.protocol in (1, 58) else f"Proto({f.protocol})"
        slot = protos.setdefault(name, {"name": name, "flows": 0, "packets": 0, "bytes": 0})
        slot["flows"] += 1
        slot["packets"] += f.packets_c2s + f.packets_s2c
        slot["bytes"] += f.bytes_c2s + f.bytes_s2c
    apps = db.execute(
        select(ApplicationModel).where(ApplicationModel.session_id == sid).order_by(desc(ApplicationModel.byte_count))
    ).scalars().all()
    return {
        "protocols": list(protos.values()),
        "applications": [
            {"name": a.name, "flows": a.flow_count, "packets": a.packet_count, "bytes": a.byte_count}
            for a in apps
        ],
    }


@router.get("/analytics/performance")
def analytics_performance(db: Session = Depends(get_db)):
    runs = db.execute(
        select(BenchmarkRunModel).order_by(desc(BenchmarkRunModel.created_at)).limit(50)
    ).scalars().all()
    sessions = db.execute(
        select(EngineSessionModel).order_by(desc(EngineSessionModel.started_at)).limit(20)
    ).scalars().all()
    return {"benchmarks": runs, "sessions": sessions}


@router.post("/analytics/benchmark")
def run_benchmark(payload: BenchmarkRequest, db: Session = Depends(get_db)):
    try:
        rows = engine_manager.run_benchmark_sync(payload, db)
        return {"runs": rows}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/engine/status")
def engine_status(db: Session = Depends(get_db)):
    return engine_manager.status(db)


@router.get("/engine/interfaces")
def engine_interfaces():
    return engine_manager.list_interfaces()


@router.get("/engine/pcaps")
def engine_pcaps():
    return {"pcaps": engine_manager.list_available_pcaps()}


@router.post("/engine/start")
async def engine_start(payload: EngineStartRequest, db: Session = Depends(get_db)):
    try:
        sess = await engine_manager.start(payload, db)
        return {"started": True, "session_id": sess.id, "mode": sess.mode, "source": sess.source}
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/engine/stop")
async def engine_stop():
    return await engine_manager.stop()


@router.get("/export/report")
def export_report(session_id: str | None = None, db: Session = Depends(get_db)):
    sid = _latest_session_id(db, session_id)
    if not sid:
        raise HTTPException(status_code=404, detail="No analysis session available to export")
    sess = db.get(EngineSessionModel, sid)
    flows = db.execute(select(FlowModel).where(FlowModel.session_id == sid)).scalars().all()
    alerts = db.execute(select(AlertModel).where(AlertModel.session_id == sid)).scalars().all()
    rules = db.execute(select(FirewallRuleModel)).scalars().all()
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "session": sess,
        "flows": flows,
        "alerts": alerts,
        "rules": rules,
    }
