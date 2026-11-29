from datetime import datetime, timezone
from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class EngineSessionModel(Base):
    __tablename__ = "engine_sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    mode: Mapped[str] = mapped_column(String(32), nullable=False)  # single | multi | live-single | live-multi
    source: Mapped[str] = mapped_column(String(512), nullable=False)
    output_pcap: Mapped[str | None] = mapped_column(String(512), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="running", index=True)
    num_lbs: Mapped[int] = mapped_column(Integer, default=0)
    total_workers: Mapped[int] = mapped_column(Integer, default=1)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    total_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    total_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    forwarded_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    blocked_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    tcp_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    udp_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    icmp_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    parse_errors: Mapped[int] = mapped_column(BigInteger, default=0)
    queue_drops: Mapped[int] = mapped_column(BigInteger, default=0)
    total_flows: Mapped[int] = mapped_column(BigInteger, default=0)
    total_alerts: Mapped[int] = mapped_column(BigInteger, default=0)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    packets_per_sec: Mapped[float] = mapped_column(Float, default=0.0)
    megabytes_per_sec: Mapped[float] = mapped_column(Float, default=0.0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class FlowModel(Base):
    __tablename__ = "flows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("engine_sessions.id", ondelete="CASCADE"), index=True
    )
    engine_flow_id: Mapped[int] = mapped_column(BigInteger, index=True)
    worker_id: Mapped[int] = mapped_column(Integer, default=0)

    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True)
    src_port: Mapped[int] = mapped_column(Integer, default=0)
    dst_port: Mapped[int] = mapped_column(Integer, default=0)
    protocol: Mapped[int] = mapped_column(Integer, default=6, index=True)

    packets_c2s: Mapped[int] = mapped_column(BigInteger, default=0)
    packets_s2c: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_c2s: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_s2c: Mapped[int] = mapped_column(BigInteger, default=0)
    first_seen_us: Mapped[int] = mapped_column(BigInteger, default=0)
    last_seen_us: Mapped[int] = mapped_column(BigInteger, default=0, index=True)

    state: Mapped[str] = mapped_column(String(32), default="NEW", index=True)
    app_name: Mapped[str] = mapped_column(String(64), default="Unknown", index=True)
    domain: Mapped[str] = mapped_column(String(255), default="", index=True)
    classification_method: Mapped[str] = mapped_column(String(32), default="none")
    classification_confidence: Mapped[str] = mapped_column(String(16), default="none")
    blocked: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    block_reason: Mapped[str] = mapped_column(String(255), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint("session_id", "engine_flow_id", name="uq_session_flow"),
        Index("ix_flows_session_last_seen", "session_id", "last_seen_us"),
    )


class ApplicationModel(Base):
    __tablename__ = "applications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("engine_sessions.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(64), index=True)
    protocol: Mapped[str] = mapped_column(String(32), default="TCP")
    flow_count: Mapped[int] = mapped_column(BigInteger, default=0)
    packet_count: Mapped[int] = mapped_column(BigInteger, default=0)
    byte_count: Mapped[int] = mapped_column(BigInteger, default=0)
    blocked_flows: Mapped[int] = mapped_column(BigInteger, default=0)

    __table_args__ = (UniqueConstraint("session_id", "name", name="uq_session_app"),)


class DomainModel(Base):
    __tablename__ = "domains"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("engine_sessions.id", ondelete="CASCADE"), index=True
    )
    domain: Mapped[str] = mapped_column(String(255), index=True)
    app_name: Mapped[str] = mapped_column(String(64), default="Unknown")
    flow_count: Mapped[int] = mapped_column(BigInteger, default=0)
    first_seen_us: Mapped[int] = mapped_column(BigInteger, default=0)
    last_seen_us: Mapped[int] = mapped_column(BigInteger, default=0)

    __table_args__ = (UniqueConstraint("session_id", "domain", name="uq_session_domain"),)


class FirewallRuleModel(Base):
    __tablename__ = "firewall_rules"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    rule_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(255), nullable=False)
    action: Mapped[str] = mapped_column(String(16), default="block")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    priority: Mapped[int] = mapped_column(Integer, default=100, index=True)
    enforcement_scope: Mapped[str] = mapped_column(String(32), default="offline_pcap_filter")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AlertModel(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("engine_sessions.id", ondelete="CASCADE"), index=True
    )
    alert_id: Mapped[str] = mapped_column(String(64), index=True)
    timestamp_us: Mapped[int] = mapped_column(BigInteger, default=0, index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), default="")
    category: Mapped[str] = mapped_column(String(64), index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    evidence: Mapped[str] = mapped_column(Text, default="")
    detection_reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TrafficStatModel(Base):
    __tablename__ = "traffic_stats"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("engine_sessions.id", ondelete="CASCADE"), index=True
    )
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    total_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    total_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    forwarded_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    blocked_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    tcp_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    udp_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    icmp_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    packets_per_sec: Mapped[float] = mapped_column(Float, default=0.0)
    megabytes_per_sec: Mapped[float] = mapped_column(Float, default=0.0)


class BenchmarkRunModel(Base):
    __tablename__ = "benchmark_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    pcap_file: Mapped[str] = mapped_column(String(512), nullable=False)
    engine_variant: Mapped[str] = mapped_column(String(64), nullable=False)  # nexus_single | nexus_multi | baseline_simple | baseline_mt
    mode: Mapped[str] = mapped_column(String(32), nullable=False)
    num_lbs: Mapped[int] = mapped_column(Integer, default=0)
    workers_per_lb: Mapped[int] = mapped_column(Integer, default=1)
    total_workers: Mapped[int] = mapped_column(Integer, default=1)
    total_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    total_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    packets_per_sec: Mapped[float] = mapped_column(Float, default=0.0)
    megabytes_per_sec: Mapped[float] = mapped_column(Float, default=0.0)
    speedup: Mapped[float] = mapped_column(Float, default=1.0)
    efficiency: Mapped[float] = mapped_column(Float, default=1.0)
    cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    peak_rss_mb: Mapped[float | None] = mapped_column(Float, nullable=True)
    queue_drops: Mapped[int] = mapped_column(BigInteger, default=0)
    parse_errors: Mapped[int] = mapped_column(BigInteger, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
