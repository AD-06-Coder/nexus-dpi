import type {
  AlertRecord,
  AnalyticsTrafficResponse,
  ApplicationStat,
  BenchmarkRun,
  DashboardOverview,
  EngineStatus,
  FirewallRule,
  FlowRecord,
  HealthStatus,
  LiveTrafficItem,
  NetworkInterfaceEntry,
  PcapFileEntry,
  ProxyStatus,
  RuleAction,
  RuleType,
} from '../types/api';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      detail = body.detail || JSON.stringify(body);
    } catch {
      // ignore parse failure
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<HealthStatus>('/api/health'),
  engineStatus: () => request<EngineStatus>('/api/engine/status'),
  enginePcaps: () => request<{ pcaps: PcapFileEntry[] }>('/api/engine/pcaps'),
  engineInterfaces: () =>
    request<{ available: boolean; error?: string; interfaces: NetworkInterfaceEntry[] }>('/api/engine/interfaces'),
  startEngine: (body: {
    source_type: 'pcap' | 'live';
    pcap_file?: string;
    interface_name?: string;
    output_pcap?: string;
    mode: 'single' | 'multi';
    num_lbs: number;
    workers_per_lb: number;
    max_packets?: number;
    enable_security?: boolean;
  }) => request<{ started: boolean; session_id: string }>('/api/engine/start', { method: 'POST', body: JSON.stringify(body) }),
  stopEngine: () => request<{ stopped: boolean }>('/api/engine/stop', { method: 'POST' }),

  overview: (sessionId?: string) =>
    request<DashboardOverview>(`/api/dashboard/overview${sessionId ? `?session_id=${encodeURIComponent(sessionId)}` : ''}`),

  liveTraffic: (params: { search?: string; protocol?: string; limit?: number; offset?: number }) => {
    const q = new URLSearchParams();
    if (params.search) q.set('search', params.search);
    if (params.protocol) q.set('protocol', params.protocol);
    if (params.limit) q.set('limit', String(params.limit));
    if (params.offset) q.set('offset', String(params.offset));
    return request<{ items: LiveTrafficItem[]; total: number }>(`/api/traffic/live?${q.toString()}`);
  },

  flows: (params?: { app?: string; blocked?: boolean }) => {
    const q = new URLSearchParams();
    if (params?.app) q.set('app', params.app);
    if (params?.blocked !== undefined) q.set('blocked', String(params.blocked));
    return request<{ items: FlowRecord[]; total: number }>(`/api/flows?${q.toString()}`);
  },

  flowDetail: (id: number) => request<FlowRecord>(`/api/flows/${id}`),
  applications: () => request<{ items: ApplicationStat[] }>('/api/applications'),
  alerts: (params?: { severity?: string; category?: string }) => {
    const q = new URLSearchParams();
    if (params?.severity) q.set('severity', params.severity);
    if (params?.category) q.set('category', params.category);
    return request<{ items: AlertRecord[]; counts_by_severity: Record<string, number> }>(`/api/alerts?${q.toString()}`);
  },

  rules: () => request<FirewallRule[]>('/api/rules'),
  createRule: (body: {
    name: string;
    rule_type: RuleType;
    value: string;
    action: RuleAction;
    enabled: boolean;
    priority: number;
    expires_at?: string | null;
  }) => request<FirewallRule>('/api/rules', { method: 'POST', body: JSON.stringify(body) }),
  updateRule: (id: string, body: Partial<FirewallRule>) =>
    request<FirewallRule>(`/api/rules/${id}`, { method: 'PUT', body: JSON.stringify(body) }),
  deleteRule: (id: string) => request<{ deleted: boolean }>(`/api/rules/${id}`, { method: 'DELETE' }),

  analyticsTraffic: (range?: { start_iso?: string; end_iso?: string }) => {
    const q = new URLSearchParams();
    if (range?.start_iso) q.set('start_iso', range.start_iso);
    if (range?.end_iso) q.set('end_iso', range.end_iso);
    return request<AnalyticsTrafficResponse>(`/api/analytics/traffic?${q.toString()}`);
  },
  analyticsProtocols: () =>
    request<{
      protocols: { name: string; flows: number; packets: number; bytes: number }[];
      applications: { name: string; flows: number; packets: number; bytes: number }[];
    }>('/api/analytics/protocols'),

  performance: () => request<{ benchmarks: BenchmarkRun[] }>('/api/analytics/performance'),
  runBenchmark: (body: {
    pcap_file: string;
    worker_counts: number[];
    include_legacy_baselines: boolean;
    repeats: number;
  }) => request<{ runs: BenchmarkRun[] }>('/api/analytics/benchmark', { method: 'POST', body: JSON.stringify(body) }),

  exportReport: () => request<Record<string, unknown>>('/api/export/report'),

  proxyStatus: () => request<ProxyStatus>('/api/proxy/status'),
  proxyStart: (enableSystemProxy: boolean) =>
    request<ProxyStatus>('/api/proxy/start', {
      method: 'POST',
      body: JSON.stringify({ enable_system_proxy: enableSystemProxy }),
    }),
  proxyStop: () => request<ProxyStatus>('/api/proxy/stop', { method: 'POST' }),
  proxyRestore: () => request<{ restored: boolean; status: ProxyStatus }>('/api/proxy/restore', { method: 'POST' }),
};
