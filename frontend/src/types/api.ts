export type PageId =
  | 'overview'
  | 'live-traffic'
  | 'connections'
  | 'applications'
  | 'threats'
  | 'rules'
  | 'analytics'
  | 'performance'
  | 'settings';

export interface HealthStatus {
  status: string;
  app: string;
  version: string;
  database: string;
  ipc_listening: boolean;
  ipc_port: number;
  engine_running: boolean;
  engine_binary_found: boolean;
}

export interface SessionSummary {
  id: string;
  mode: string;
  source: string;
  status: string;
  num_lbs?: number;
  total_workers?: number;
  total_packets?: number;
  total_bytes?: number;
  forwarded_packets?: number;
  blocked_packets?: number;
  total_flows?: number;
  total_alerts?: number;
  duration_ms?: number;
  packets_per_sec?: number;
  megabytes_per_sec?: number;
  started_at: string | null;
  ended_at: string | null;
}

export interface EngineStatus {
  running: boolean;
  active_session_id: string | null;
  mode: string | null;
  source: string | null;
  ipc_connected_clients: number;
  npcap_available: boolean;
  npcap_diagnostic: string | null;
  latest_session: SessionSummary | null;
}

export interface DashboardOverview {
  session: SessionSummary | null;
  totals: {
    total_packets: number;
    total_bytes: number;
    active_flows: number;
    applications_identified: number;
    blocked_packets: number;
    security_alerts: number;
    packets_per_sec: number;
    megabytes_per_sec: number;
  };
  protocol_distribution: { name: string; packets: number }[];
  application_distribution: { name: string; packets: number; bytes: number; flows: number }[];
  traffic_timeseries: {
    timestamp: string;
    total_packets: number;
    total_bytes: number;
    packets_per_sec: number;
    megabytes_per_sec: number;
  }[];
  top_ips: { ip: string; bytes: number }[];
}

export interface LiveTrafficItem {
  flow_id: number;
  timestamp_us: number;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  application: string;
  domain: string;
  bytes: number;
  packets: number;
  classification_status: string;
  classification_method: string;
  blocked: boolean;
}

export interface FlowRecord {
  id: number;
  session_id: string;
  engine_flow_id: number;
  worker_id: number;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: number;
  packets_c2s: number;
  packets_s2c: number;
  bytes_c2s: number;
  bytes_s2c: number;
  first_seen_us: number;
  last_seen_us: number;
  state: string;
  app_name: string;
  domain: string;
  classification_method: string;
  classification_confidence: string;
  blocked: boolean;
  block_reason: string;
}

export interface ApplicationStat {
  name: string;
  protocol: string;
  flow_count: number;
  packet_count: number;
  byte_count: number;
  blocked_flows: number;
  domains: string[];
}

export interface AlertRecord {
  id: number;
  session_id: string;
  alert_id: string;
  timestamp_us: number;
  severity: 'critical' | 'high' | 'medium' | 'low';
  src_ip: string;
  dst_ip: string;
  category: string;
  description: string;
  evidence: string;
  detection_reason: string;
}

export type RuleType = 'src_ip' | 'dst_ip' | 'app' | 'domain' | 'protocol' | 'port';
export type RuleAction = 'allow' | 'block';

export interface FirewallRule {
  id: string;
  name: string;
  rule_type: RuleType;
  value: string;
  action: RuleAction;
  enabled: boolean;
  priority: number;
  enforcement_scope: string;
  created_at: string;
  expires_at: string | null;
}

export interface BenchmarkRun {
  id: number;
  pcap_file: string;
  engine_variant: string;
  mode: string;
  num_lbs: number;
  workers_per_lb: number;
  total_workers: number;
  total_packets: number;
  total_bytes: number;
  duration_ms: number;
  packets_per_sec: number;
  megabytes_per_sec: number;
  speedup: number;
  efficiency: number;
  cpu_percent: number | null;
  peak_rss_mb: number | null;
  queue_drops: number;
  parse_errors: number;
  created_at: string;
}

export interface PcapFileEntry {
  name: string;
  path: string;
  size_bytes: number;
}

export interface NetworkInterfaceEntry {
  name: string;
  description: string;
  is_loopback: boolean;
  ipv4: string[];
}

export interface AnalyticsTrafficResponse {
  timeseries: {
    timestamp: string;
    total_packets: number;
    total_bytes: number;
    blocked_packets: number;
    packets_per_sec: number;
  }[];
  top_sources: { ip: string; bytes: number }[];
  top_destinations: { ip: string; bytes: number }[];
  top_domains: { domain: string; app: string; flows: number }[];
  drops: {
    blocked_packets: number;
    queue_drops: number;
    parse_errors: number;
  };
}

export interface ProxyEventEntry {
  timestamp: string;
  method: string;
  host: string;
  port: number;
  app: string;
  blocked: boolean;
  reason: string;
}

export interface ProxyStatus {
  running: boolean;
  host: string;
  port: number;
  system_proxy_active: boolean;
  backup_present: boolean;
  allowed_requests: number;
  blocked_requests: number;
  recent_events: ProxyEventEntry[];
}

export interface ToastMessage {
  id: string;
  kind: 'success' | 'error' | 'info';
  title: string;
  detail?: string;
}
