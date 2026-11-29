import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowUpDown, Pause, Play, Search } from 'lucide-react';
import { api } from '../services/api';
import type { LiveTrafficItem } from '../types/api';
import {
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Panel,
  StatusBadge,
  formatBytes,
  formatTimestampUs,
} from '../components/ui';

type SortKey = 'timestamp_us' | 'bytes' | 'packets' | 'application';

export const LiveTrafficPage: React.FC<{ refreshToken: number }> = ({ refreshToken }) => {
  const [items, setItems] = useState<LiveTrafficItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [protocol, setProtocol] = useState('');
  const [paused, setPaused] = useState(false);
  const [autoScroll, setAutoScroll] = useState(true);
  const [sortKey, setSortKey] = useState<SortKey>('timestamp_us');
  const [sortDesc, setSortDesc] = useState(true);
  const [page, setPage] = useState(0);
  const pageSize = 25;
  const tableRef = useRef<HTMLDivElement>(null);

  const load = async () => {
    try {
      setError(null);
      const res = await api.liveTraffic({ search, protocol, limit: 300, offset: 0 });
      setItems(res.items);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load live traffic');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!paused) {
      void load();
    }
  }, [refreshToken, search, protocol, paused]);

  useEffect(() => {
    if (autoScroll && !paused && tableRef.current) {
      tableRef.current.scrollTop = 0;
    }
  }, [items, autoScroll, paused]);

  const sorted = useMemo(() => {
    const copy = [...items];
    copy.sort((a, b) => {
      const va = a[sortKey];
      const vb = b[sortKey];
      const cmp = typeof va === 'number' && typeof vb === 'number' ? va - vb : String(va).localeCompare(String(vb));
      return sortDesc ? -cmp : cmp;
    });
    return copy;
  }, [items, sortKey, sortDesc]);

  const totalPages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const paged = sorted.slice(page * pageSize, (page + 1) * pageSize);

  const toggleSort = (k: SortKey) => {
    if (sortKey === k) setSortDesc((d) => !d);
    else {
      setSortKey(k);
      setSortDesc(true);
    }
  };

  return (
    <Panel
      title="Live Traffic Telemetry"
      subtitle="Aggregated bidirectional flow summaries updated via WebSocket"
      right={
        <div className="flex items-center gap-2">
          <label className="flex cursor-pointer items-center gap-1.5 text-xs text-slate-400">
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={(e) => setAutoScroll(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900 text-cyan-500"
            />
            Auto-scroll
          </label>
          <button
            onClick={() => setPaused((p) => !p)}
            className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-medium ${
              paused
                ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                : 'border-slate-700 bg-slate-800 text-slate-200'
            }`}
          >
            {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            {paused ? 'Resume' : 'Pause'}
          </button>
        </div>
      }
    >
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <div className="relative min-w-[220px] flex-1">
          <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-500" />
          <input
            value={search}
            onChange={(e) => {
              setPage(0);
              setSearch(e.target.value);
            }}
            placeholder="Filter by IP, domain, or application..."
            className="w-full rounded-md border border-slate-800 bg-[#090d14] py-1.5 pl-8 pr-3 text-xs text-slate-200 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <select
          value={protocol}
          onChange={(e) => {
            setPage(0);
            setProtocol(e.target.value);
          }}
          className="rounded-md border border-slate-800 bg-[#090d14] px-3 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="">All Protocols</option>
          <option value="TCP">TCP</option>
          <option value="UDP">UDP</option>
          <option value="ICMP">ICMP</option>
        </select>
      </div>

      {loading && items.length === 0 ? (
        <LoadingBlock />
      ) : error ? (
        <ErrorBanner message={error} onRetry={load} />
      ) : paged.length === 0 ? (
        <EmptyState title="No Matching Traffic" detail="Run an offline PCAP or live capture session to stream traffic events." />
      ) : (
        <>
          <div ref={tableRef} className="max-h-[540px] overflow-auto rounded border border-slate-800">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="sticky top-0 bg-[#111927] text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">
                    <button onClick={() => toggleSort('timestamp_us')} className="inline-flex items-center gap-1">
                      Timestamp <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5">Source</th>
                  <th className="px-3 py-2.5">Destination</th>
                  <th className="px-3 py-2.5">Proto</th>
                  <th className="px-3 py-2.5">
                    <button onClick={() => toggleSort('application')} className="inline-flex items-center gap-1">
                      Application <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5">Domain / SNI</th>
                  <th className="px-3 py-2.5 text-right">
                    <button onClick={() => toggleSort('bytes')} className="inline-flex items-center gap-1">
                      Bytes <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {paged.map((row) => (
                  <tr key={row.flow_id} className="hover:bg-slate-800/40">
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-slate-400">
                      {formatTimestampUs(row.timestamp_us)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-200">
                      {row.src_ip}:{row.src_port}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-200">
                      {row.dst_ip}:{row.dst_port}
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-300">{row.protocol}</td>
                    <td className="px-3 py-2">
                      <StatusBadge label={row.application} variant={row.blocked ? 'red' : 'cyan'} />
                    </td>
                    <td className="max-w-[220px] truncate px-3 py-2 font-mono text-slate-300">
                      {row.domain || '—'}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-slate-300">
                      {formatBytes(row.bytes)} ({row.packets})
                    </td>
                    <td className="px-3 py-2">
                      <StatusBadge
                        label={row.blocked ? 'BLOCKED' : row.classification_status.toUpperCase()}
                        variant={row.blocked ? 'red' : row.classification_status === 'high' ? 'green' : 'neutral'}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="mt-3 flex items-center justify-between text-xs text-slate-400">
            <span>
              Showing {page * pageSize + 1}–{Math.min((page + 1) * pageSize, sorted.length)} of {sorted.length}
            </span>
            <div className="flex gap-1.5">
              <button
                disabled={page === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                className="rounded border border-slate-700 px-2.5 py-1 disabled:opacity-40"
              >
                Prev
              </button>
              <button
                disabled={page + 1 >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                className="rounded border border-slate-700 px-2.5 py-1 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </>
      )}
    </Panel>
  );
};
