import React, { useEffect, useState } from 'react';
import { X } from 'lucide-react';
import { api } from '../services/api';
import type { FlowRecord } from '../types/api';
import {
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Panel,
  StatusBadge,
  formatBytes,
  formatDurationUs,
  formatTimestampUs,
} from '../components/ui';

export const ConnectionsPage: React.FC<{ refreshToken: number }> = ({ refreshToken }) => {
  const [flows, setFlows] = useState<FlowRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<FlowRecord | null>(null);
  const [filterBlocked, setFilterBlocked] = useState<'all' | 'blocked' | 'allowed'>('all');

  const load = async () => {
    try {
      setError(null);
      const blockedParam = filterBlocked === 'all' ? undefined : filterBlocked === 'blocked';
      const res = await api.flows({ blocked: blockedParam });
      setFlows(res.items);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load flows');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [refreshToken, filterBlocked]);

  return (
    <div className="space-y-4">
      <Panel
        title="Bidirectional Connection Flows"
        subtitle="Click any flow row to inspect directional counters, timestamps, and classification metadata"
        right={
          <select
            value={filterBlocked}
            onChange={(e) => setFilterBlocked(e.target.value as 'all' | 'blocked' | 'allowed')}
            className="rounded border border-slate-800 bg-[#090d14] px-2.5 py-1 text-xs text-slate-200"
          >
            <option value="all">All Flows</option>
            <option value="allowed">Allowed Only</option>
            <option value="blocked">Blocked Only</option>
          </select>
        }
      >
        {loading && flows.length === 0 ? (
          <LoadingBlock />
        ) : error ? (
          <ErrorBanner message={error} onRetry={load} />
        ) : flows.length === 0 ? (
          <EmptyState title="No Connections Recorded" detail="Run an analysis session to inspect tracked flows." />
        ) : (
          <div className="max-h-[580px] overflow-auto rounded border border-slate-800">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="sticky top-0 bg-[#111927] text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">Initiator</th>
                  <th className="px-3 py-2.5">Responder</th>
                  <th className="px-3 py-2.5">Proto</th>
                  <th className="px-3 py-2.5 text-right">Packets (C2S/S2C)</th>
                  <th className="px-3 py-2.5 text-right">Volume</th>
                  <th className="px-3 py-2.5 text-right">Duration</th>
                  <th className="px-3 py-2.5">Application</th>
                  <th className="px-3 py-2.5">Domain</th>
                  <th className="px-3 py-2.5">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {flows.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => setSelected(f)}
                    className="cursor-pointer transition-colors hover:bg-slate-800/50"
                  >
                    <td className="px-3 py-2 font-mono text-slate-200">
                      {f.src_ip}:{f.src_port}
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-200">
                      {f.dst_ip}:{f.dst_port}
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-400">
                      {f.protocol === 6 ? 'TCP' : f.protocol === 17 ? 'UDP' : f.protocol}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-slate-300">
                      {f.packets_c2s} / {f.packets_s2c}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-slate-300">
                      {formatBytes(f.bytes_c2s + f.bytes_s2c)}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-slate-400">
                      {formatDurationUs(Math.max(0, f.last_seen_us - f.first_seen_us))}
                    </td>
                    <td className="px-3 py-2">
                      <StatusBadge label={f.app_name} variant={f.blocked ? 'red' : 'cyan'} />
                    </td>
                    <td className="max-w-[180px] truncate px-3 py-2 font-mono text-slate-300">
                      {f.domain || '—'}
                    </td>
                    <td className="px-3 py-2">
                      <StatusBadge
                        label={f.blocked ? 'BLOCKED' : f.state}
                        variant={f.blocked ? 'red' : f.state === 'CLASSIFIED' ? 'green' : 'neutral'}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {selected && (
        <div className="fixed inset-0 z-40 flex items-center justify-end bg-black/60" onClick={() => setSelected(null)}>
          <div
            className="h-full w-full max-w-md overflow-y-auto border-l border-slate-800 bg-[#0f1623] p-5"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">Flow #{selected.engine_flow_id}</h3>
                <p className="text-xs text-slate-400">Worker {selected.worker_id} • Session {selected.session_id}</p>
              </div>
              <button onClick={() => setSelected(null)} className="rounded p-1 text-slate-400 hover:bg-slate-800">
                <X className="h-4 w-4" />
              </button>
            </div>

            <dl className="mt-4 space-y-3 text-xs">
              {[
                ['Initiator', `${selected.src_ip}:${selected.src_port}`],
                ['Responder', `${selected.dst_ip}:${selected.dst_port}`],
                ['Transport', selected.protocol === 6 ? 'TCP (6)' : selected.protocol === 17 ? 'UDP (17)' : String(selected.protocol)],
                ['Application', selected.app_name],
                ['Domain / SNI', selected.domain || 'None'],
                ['Classification Method', selected.classification_method],
                ['Confidence', selected.classification_confidence],
                ['Client → Server', `${selected.packets_c2s} pkts / ${formatBytes(selected.bytes_c2s)}`],
                ['Server → Client', `${selected.packets_s2c} pkts / ${formatBytes(selected.bytes_s2c)}`],
                ['First Seen', formatTimestampUs(selected.first_seen_us)],
                ['Last Seen', formatTimestampUs(selected.last_seen_us)],
                ['Duration', formatDurationUs(Math.max(0, selected.last_seen_us - selected.first_seen_us))],
                ['State', selected.blocked ? 'BLOCKED' : selected.state],
                ['Filter Reason', selected.block_reason || 'Allowed'],
              ].map(([k, v]) => (
                <div key={k} className="flex justify-between gap-4 border-b border-slate-800/60 pb-2">
                  <dt className="text-slate-400">{k}</dt>
                  <dd className="text-right font-mono text-slate-200">{v}</dd>
                </div>
              ))}
            </dl>
          </div>
        </div>
      )}
    </div>
  );
};
