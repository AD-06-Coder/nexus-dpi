import React, { useEffect, useState } from 'react';
import { Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../services/api';
import type { AnalyticsTrafficResponse } from '../types/api';
import { EmptyState, ErrorBanner, LoadingBlock, Panel, StatCard, formatBytes, formatNumber } from '../components/ui';

export const AnalyticsPage: React.FC<{ refreshToken: number }> = ({ refreshToken }) => {
  const [traffic, setTraffic] = useState<AnalyticsTrafficResponse | null>(null);
  const [protocols, setProtocols] = useState<{ name: string; flows: number; packets: number; bytes: number }[]>([]);
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      setError(null);
      const [tRes, pRes] = await Promise.all([
        api.analyticsTraffic({
          start_iso: startDate ? new Date(startDate).toISOString() : undefined,
          end_iso: endDate ? new Date(endDate).toISOString() : undefined,
        }),
        api.analyticsProtocols(),
      ]);
      setTraffic(tRes);
      setProtocols(pRes.protocols);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load analytics');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [refreshToken, startDate, endDate]);

  if (loading && !traffic) return <LoadingBlock />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (!traffic) return <EmptyState title="No Analytics Data" detail="Run an analysis session to inspect historical trends." />;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-slate-800 bg-[#0f1623] px-4 py-3 text-xs">
        <span className="font-medium text-slate-300">Filter Date Range</span>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="datetime-local"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
            className="rounded border border-slate-800 bg-[#090d14] px-2.5 py-1 text-xs text-slate-200"
          />
          <span className="text-slate-500">to</span>
          <input
            type="datetime-local"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
            className="rounded border border-slate-800 bg-[#090d14] px-2.5 py-1 text-xs text-slate-200"
          />
          {(startDate || endDate) && (
            <button
              onClick={() => {
                setStartDate('');
                setEndDate('');
              }}
              className="rounded border border-slate-700 px-2.5 py-1 text-slate-300 hover:bg-slate-800"
            >
              Reset
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <StatCard label="Blocked by Filter" value={formatNumber(traffic.drops.blocked_packets)} tone="amber" />
        <StatCard label="Queue Drops" value={formatNumber(traffic.drops.queue_drops)} tone="default" />
        <StatCard label="Parse Errors" value={formatNumber(traffic.drops.parse_errors)} tone={traffic.drops.parse_errors > 0 ? 'red' : 'green'} />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Panel title="Throughput Trend (PPS)" subtitle="Recorded engine telemetry snapshots">
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart
                data={traffic.timeseries.map((s) => ({
                  time: new Date(s.timestamp).toLocaleTimeString(),
                  pps: Math.round(s.packets_per_sec),
                  bytes: s.total_bytes,
                }))}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
                <Tooltip contentStyle={{ backgroundColor: '#0f1623', borderColor: '#334155', fontSize: 12 }} />
                <Line type="monotone" dataKey="pps" name="PPS" stroke="#06b6d4" strokeWidth={2} dot={{ r: 3 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Protocol Volume" subtitle="Packets and bytes by transport protocol">
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={protocols}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
                <Tooltip contentStyle={{ backgroundColor: '#0f1623', borderColor: '#334155', fontSize: 12 }} />
                <Bar dataKey="packets" name="Packets" fill="#3b82f6" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Panel title="Top Source IPs">
          <div className="space-y-2 text-xs">
            {traffic.top_sources.map((s) => (
              <div key={s.ip} className="flex justify-between border-b border-slate-800/60 pb-1.5 font-mono">
                <span className="text-slate-200">{s.ip}</span>
                <span className="text-slate-400">{formatBytes(s.bytes)}</span>
              </div>
            ))}
          </div>
        </Panel>

        <Panel title="Top Destination IPs">
          <div className="space-y-2 text-xs">
            {traffic.top_destinations.map((d) => (
              <div key={d.ip} className="flex justify-between border-b border-slate-800/60 pb-1.5 font-mono">
                <span className="text-slate-200">{d.ip}</span>
                <span className="text-slate-400">{formatBytes(d.bytes)}</span>
              </div>
            ))}
          </div>
        </Panel>

        <Panel title="Top Observed Domains">
          <div className="space-y-2 text-xs">
            {traffic.top_domains.map((dom) => (
              <div key={dom.domain} className="flex items-center justify-between border-b border-slate-800/60 pb-1.5">
                <span className="truncate font-mono text-cyan-300">{dom.domain}</span>
                <span className="ml-2 shrink-0 font-mono text-slate-400">{dom.flows} flows</span>
              </div>
            ))}
          </div>
        </Panel>
      </div>
    </div>
  );
};
