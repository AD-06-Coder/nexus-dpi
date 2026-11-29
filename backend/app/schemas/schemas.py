from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field


RuleTypeLiteral = Literal["src_ip", "dst_ip", "app", "domain", "protocol", "port"]
RuleActionLiteral = Literal["allow", "block"]


class HealthResponse(BaseModel):
    status: str
    app: str
    version: str
    database: str
    ipc_listening: bool
    ipc_port: int
    engine_running: bool
    engine_binary_found: bool


class RuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    rule_type: RuleTypeLiteral
    value: str = Field(min_length=1, max_length=255)
    action: RuleActionLiteral = "block"
    enabled: bool = True
    priority: int = Field(default=100, ge=1, le=10000)
    expires_at: datetime | None = None


class RuleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    rule_type: RuleTypeLiteral | None = None
    value: str | None = Field(default=None, min_length=1, max_length=255)
    action: RuleActionLiteral | None = None
    enabled: bool | None = None
    priority: int | None = Field(default=None, ge=1, le=10000)
    expires_at: datetime | None = None


class RuleOut(BaseModel):
    id: str
    name: str
    rule_type: str
    value: str
    action: str
    enabled: bool
    priority: int
    enforcement_scope: str
    created_at: datetime
    expires_at: datetime | None

    model_config = {"from_attributes": True}


class FlowOut(BaseModel):
    id: int
    session_id: str
    engine_flow_id: int
    worker_id: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    packets_c2s: int
    packets_s2c: int
    bytes_c2s: int
    bytes_s2c: int
    first_seen_us: int
    last_seen_us: int
    state: str
    app_name: str
    domain: str
    classification_method: str
    classification_confidence: str
    blocked: bool
    block_reason: str

    model_config = {"from_attributes": True}


class ApplicationOut(BaseModel):
    name: str
    protocol: str
    flow_count: int
    packet_count: int
    byte_count: int
    blocked_flows: int
    domains: list[str] = []


class DomainOut(BaseModel):
    domain: str
    app_name: str
    flow_count: int
    first_seen_us: int
    last_seen_us: int


class AlertOut(BaseModel):
    id: int
    session_id: str
    alert_id: str
    timestamp_us: int
    severity: str
    src_ip: str
    dst_ip: str
    category: str
    description: str
    evidence: str
    detection_reason: str

    model_config = {"from_attributes": True}


class EngineStartRequest(BaseModel):
    source_type: Literal["pcap", "live"] = "pcap"
    pcap_file: str | None = "test_dpi.pcap"
    interface_name: str | None = None
    output_pcap: str | None = "output_filtered.pcap"
    mode: Literal["single", "multi"] = "multi"
    num_lbs: int = Field(default=2, ge=0, le=16)
    workers_per_lb: int = Field(default=2, ge=1, le=32)
    max_packets: int = Field(default=0, ge=0, le=10_000_000)
    enable_security: bool = True


class EngineStatusResponse(BaseModel):
    running: bool
    active_session_id: str | None
    mode: str | None
    source: str | None
    ipc_connected_clients: int
    npcap_available: bool
    npcap_diagnostic: str | None = None
    latest_session: dict | None = None


class BenchmarkRequest(BaseModel):
    pcap_file: str = "test_dpi.pcap"
    worker_counts: list[int] = Field(default=[1, 2, 4])
    include_legacy_baselines: bool = True
    repeats: int = Field(default=1, ge=1, le=5)
