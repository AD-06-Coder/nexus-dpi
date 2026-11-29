import React, { useEffect, useState } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../services/api';
import type { ApplicationStat } from '../types/api';
import { EmptyState, ErrorBanner, LoadingBlock, Panel, StatusBadge, formatBytes, formatNumber } from '../components/ui';

export const ApplicationsPage: React.FC<{ refreshToken: number }> = ({ refreshToken }) => {
  const [apps, setApps] = useState<ApplicationStat[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      setError(null);
      const res = await api.applications();
      setApps(res.items);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load applications');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [refreshToken]);

  if (loading && apps.length === 0) return <LoadingBlock />;
  if (error) return <ErrorBanner message={error} onRetry={load} />;
  if (apps.length === 0) {
    return <EmptyState title="No Applications Identified" detail="Analyze a PCAP or live traffic stream to classify applications." />;
  }

  return (
    <div className="space-y-4">
      <Panel title="Application Traffic Volume" subtitle="Classified byte volume per application">
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={apps.slice(0, 12)}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="name" stroke="#64748b" tick={{ fontSize: 11 }} />
              <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
              <Tooltip contentStyle={{ backgroundColor: '#0f1623', borderColor: '#334155', fontSize: 12 }} />
              <Bar dataKey="byte_count" name="Bytes" fill="#06b6d4" radius={[3, 3, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </Panel>

      <Panel title="Identified Applications Directory" subtitle="Observed metadata, associated domains, and filtering status">
        <div className="overflow-auto rounded border border-slate-800">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="bg-[#111927] text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-3 py-2.5">Application</th>
                <th className="px-3 py-2.5">Protocol</th>
                <th className="px-3 py-2.5 text-right">Connections</th>
                <th className="px-3 py-2.5 text-right">Packets</th>
                <th className="px-3 py-2.5 text-right">Traffic Volume</th>
                <th className="px-3 py-2.5">Associated Domains</th>
                <th className="px-3 py-2.5">Filter Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {apps.map((app) => (
                <tr key={app.name} className="hover:bg-slate-800/40">
                  <td className="px-3 py-2.5 font-medium text-slate-100">{app.name}</td>
                  <td className="px-3 py-2.5 font-mono text-slate-400">{app.protocol}</td>
                  <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-300">
                    {formatNumber(app.flow_count)}
                  </td>
                  <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-300">
                    {formatNumber(app.packet_count)}
                  </td>
                  <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-300">
                    {formatBytes(app.byte_count)}
                  </td>
                  <td className="max-w-xs truncate px-3 py-2.5 font-mono text-slate-400">
                    {app.domains.length > 0 ? app.domains.join(', ') : '—'}
                  </td>
                  <td className="px-3 py-2.5">
                    <StatusBadge
                      label={app.blocked_flows > 0 ? `BLOCKED (${app.blocked_flows})` : 'ALLOWED'}
                      variant={app.blocked_flows > 0 ? 'red' : 'green'}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
};
