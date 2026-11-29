import React, { useEffect, useState } from 'react';
import {
  Activity,
  Ban,
  Database,
  Network,
  Play,
  ShieldAlert,
  Zap,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import type { DashboardOverview, EngineStatus, PageId } from '../types/api';
import {
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Panel,
  StatCard,
  StatusBadge,
  formatBytes,
  formatNumber,
} from '../components/ui';

const CHART_COLORS = ['#06b6d4', '#3b82f6', '#10b981', '#f59e0b', '#8b5cf6', '#ec4899'];

export const OverviewPage: React.FC<{
  engineStatus: EngineStatus | null;
  refreshToken: number;
  onNavigate: (page: PageId) => void;
  onQuickAnalyze: () => void;
}> = ({ engineStatus, refreshToken, onNavigate, onQuickAnalyze }) => {
  const [data, setData] = useState<DashboardOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      setError(null);
      const ov = await api.overview();
      setData(ov);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load overview');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [refreshToken]);

  if (loading && !data) return <LoadingBlock />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (!data || !data.session) {
    return (
      <EmptyState
        title="No Traffic Analysis Session Yet"
        detail="Run an offline PCAP capture (e.g. test_dpi.pcap) or start live capture from Engine Settings to populate real telemetry."
        action={
          <div className="flex gap-2">
            <button
              onClick={onQuickAnalyze}
              className="inline-flex items-center gap-1.5 rounded-md bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500"
            >
              <Play className="h-3.5 w-3.5" />
              Analyze test_dpi.pcap
            </button>
            <button
              onClick={() => onNavigate('settings')}
              className="rounded-md border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              Open Engine Settings
            </button>
          </div>
        }
      />
    );
  }

  const t = data.totals;
  const tsData = data.traffic_timeseries.map((p, idx) => ({
    idx: idx + 1,
    time: new Date(p.timestamp).toLocaleTimeString(),
    packets: p.total_packets,
    pps: Math.round(p.packets_per_sec),
    mbps: Number(p.megabytes_per_sec.toFixed(2)),
  }));

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4 xl:grid-cols-5">
        <StatCard
          label="Total Packets"
          value={formatNumber(t.total_packets)}
          sub={`Mode: ${data.session.mode}`}
          tone="cyan"
          icon={<Activity className="h-4 w-4" />}
        />
        <StatCard
          label="Total Volume"
          value={formatBytes(t.total_bytes)}
          sub={`PPS: ${formatNumber(Math.round(t.packets_per_sec))}`}
          icon={<Database className="h-4 w-4" />}
        />
        <StatCard
          label="Active Flows"
          value={formatNumber(t.active_flows)}
          sub={`Apps identified: ${t.applications_identified}`}
          tone="green"
          icon={<Network className="h-4 w-4" />}
        />
        <StatCard
          label="Blocked Packets"
          value={formatNumber(t.blocked_packets)}
          sub="Offline PCAP filter"
          tone={t.blocked_packets > 0 ? 'amber' : 'default'}
          icon={<Ban className="h-4 w-4" />}
        />
        <StatCard
          label="Security Alerts"
          value={formatNumber(t.security_alerts)}
          sub={`Throughput: ${t.megabytes_per_sec.toFixed(2)} MB/s`}
          tone={t.security_alerts > 0 ? 'red' : 'green'}
          icon={<ShieldAlert className="h-4 w-4" />}
        />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-slate-800 bg-[#0f1623] px-4 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <span className="text-slate-400">Engine:</span>
          <StatusBadge
            label={engineStatus?.running ? 'RUNNING' : data.session.status.toUpperCase()}
            variant={engineStatus?.running ? 'cyan' : data.session.status === 'completed' ? 'green' : 'amber'}
          />
          <span className="font-mono text-slate-300">Source: {data.session.source}</span>
          <span className="font-mono text-slate-400">
            Workers: {data.session.total_workers ?? 1} (LBs: {data.session.num_lbs ?? 0})
          </span>
        </div>
        <div className="flex items-center gap-2">
          <Zap className="h-3.5 w-3.5 text-cyan-400" />
          <span className="font-mono text-cyan-300">
            {formatNumber(Math.round(t.packets_per_sec))} PPS / {t.megabytes_per_sec.toFixed(2)} MB/s
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Panel title="Traffic & Processing Rate" subtitle="Packets & PPS across session ticks" className="lg:col-span-2">
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={tsData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f1623', borderColor: '#334155', fontSize: 12 }}
                />
                <Area
                  type="monotone"
                  dataKey="pps"
                  name="Packets/sec"
                  stroke="#06b6d4"
                  fill="#06b6d4"
                  fillOpacity={0.18}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Protocol Distribution" subtitle="Transport layer breakdown">
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data.protocol_distribution}
                  dataKey="packets"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={48}
                  outerRadius={78}
                  paddingAngle={3}
                >
                  {data.protocol_distribution.map((_, idx) => (
                    <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#0f1623', borderColor: '#334155', fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-2 flex flex-wrap justify-center gap-3 text-xs">
            {data.protocol_distribution.map((p, idx) => (
              <div key={p.name} className="flex items-center gap-1.5">
                <span
                  className="h-2.5 w-2.5 rounded-sm"
                  style={{ backgroundColor: CHART_COLORS[idx % CHART_COLORS.length] }}
                />
                <span className="text-slate-300">{p.name}</span>
                <span className="font-mono text-slate-400">({p.packets})</span>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Panel title="Application Distribution" subtitle="Top classified applications by packet count">
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.application_distribution.slice(0, 8)} layout="vertical" margin={{ left: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis dataKey="name" type="category" stroke="#94a3b8" tick={{ fontSize: 11 }} width={95} />
                <Tooltip contentStyle={{ backgroundColor: '#0f1623', borderColor: '#334155', fontSize: 12 }} />
                <Bar dataKey="packets" name="Packets" fill="#3b82f6" radius={[0, 3, 3, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Top Communicating IP Addresses" subtitle="Combined bytes sent and received">
          <div className="space-y-2">
            {data.top_ips.length === 0 ? (
              <p className="text-xs text-slate-400">No IP telemetry recorded yet.</p>
            ) : (
              data.top_ips.map((entry) => {
                const maxBytes = data.top_ips[0]?.bytes || 1;
                const pct = Math.max(4, Math.round((entry.bytes / maxBytes) * 100));
                return (
                  <div key={entry.ip} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-mono text-slate-200">{entry.ip}</span>
                      <span className="font-mono text-slate-400">{formatBytes(entry.bytes)}</span>
                    </div>
                    <div className="h-1.5 w-full rounded bg-slate-800">
                      <div className="h-1.5 rounded bg-cyan-500" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </Panel>
      </div>
    </div>
  );
};
