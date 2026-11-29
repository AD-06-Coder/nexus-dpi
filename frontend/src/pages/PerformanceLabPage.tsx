import React, { useEffect, useState } from 'react';
import { Gauge, Play } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api } from '../services/api';
import type { BenchmarkRun, PcapFileEntry } from '../types/api';
import { EmptyState, ErrorBanner, LoadingBlock, Panel, StatusBadge, formatNumber } from '../components/ui';

export const PerformanceLabPage: React.FC<{
  onToast: (kind: 'success' | 'error' | 'info', title: string, detail?: string) => void;
}> = ({ onToast }) => {
  const [runs, setRuns] = useState<BenchmarkRun[]>([]);
  const [pcaps, setPcaps] = useState<PcapFileEntry[]>([]);
  const [selectedPcap, setSelectedPcap] = useState('test_dpi.pcap');
  const [workerStr, setWorkerStr] = useState('1, 2, 4, 8');
  const [includeLegacy, setIncludeLegacy] = useState(true);
  const [repeats, setRepeats] = useState(2);
  const [running, setRunning] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      setError(null);
      const [perf, pc] = await Promise.all([api.performance(), api.enginePcaps()]);
      setRuns(perf.benchmarks);
      setPcaps(pc.pcaps);
      if (pc.pcaps.length > 0 && !pc.pcaps.some((p) => p.path === selectedPcap)) {
        setSelectedPcap(pc.pcaps[0].path);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load performance benchmarks');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const executeBenchmark = async (e: React.FormEvent) => {
    e.preventDefault();
    const workers = workerStr
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 32);

    if (workers.length === 0) {
      onToast('error', 'Invalid worker counts', 'Provide comma-separated worker counts such as 1, 2, 4');
      return;
    }

    setRunning(true);
    try {
      const res = await api.runBenchmark({
        pcap_file: selectedPcap,
        worker_counts: workers,
        include_legacy_baselines: includeLegacy,
        repeats,
      });
      onToast('success', 'Benchmark completed', `${res.runs.length} measured configurations recorded`);
      await load();
    } catch (err) {
      onToast('error', 'Benchmark failed', err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const chartData = runs.slice(0, 12).reverse().map((r) => ({
    label: `${r.engine_variant} (${r.total_workers}w)`,
    pps: Math.round(r.packets_per_sec),
    duration_ms: Number(r.duration_ms.toFixed(2)),
    speedup: r.speedup,
  }));

  return (
    <div className="space-y-4">
      <Panel
        title="Controlled Benchmark Runner"
        subtitle="Executes real single-threaded and multi-threaded C++ binaries against identical PCAP files (no synthetic numbers)"
      >
        <form onSubmit={executeBenchmark} className="grid grid-cols-1 gap-3 md:grid-cols-5">
          <div>
            <label className="mb-1 block text-[11px] text-slate-400">Input PCAP Dataset</label>
            <select
              value={selectedPcap}
              onChange={(e) => setSelectedPcap(e.target.value)}
              className="w-full rounded border border-slate-800 bg-[#090d14] px-2.5 py-1.5 text-xs text-slate-200"
            >
              {pcaps.map((p) => (
                <option key={p.path} value={p.path}>
                  {p.path} ({Math.round(p.size_bytes / 1024)} KB)
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="mb-1 block text-[11px] text-slate-400">MT Worker Counts</label>
            <input
              value={workerStr}
              onChange={(e) => setWorkerStr(e.target.value)}
              className="w-full rounded border border-slate-800 bg-[#090d14] px-3 py-1.5 font-mono text-xs text-slate-200"
            />
          </div>
          <div>
            <label className="mb-1 block text-[11px] text-slate-400">Repeats (Averaged)</label>
            <input
              type="number"
              min={1}
              max={5}
              value={repeats}
              onChange={(e) => setRepeats(Number(e.target.value))}
              className="w-full rounded border border-slate-800 bg-[#090d14] px-3 py-1.5 font-mono text-xs text-slate-200"
            />
          </div>
          <label className="flex items-center gap-2 self-end pb-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={includeLegacy}
              onChange={(e) => setIncludeLegacy(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900 text-cyan-500"
            />
            Include legacy baselines
          </label>
          <div className="flex items-end justify-end">
            <button
              type="submit"
              disabled={running || pcaps.length === 0}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded bg-cyan-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
            >
              {running ? <Gauge className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
              {running ? 'Running Benchmark...' : 'Run Benchmark'}
            </button>
          </div>
        </form>
      </Panel>

      {loading ? (
        <LoadingBlock />
      ) : error ? (
        <ErrorBanner message={error} onRetry={load} />
      ) : runs.length === 0 ? (
        <EmptyState
          title="No Benchmark Measurements Recorded"
          detail="Select a PCAP dataset above and click Run Benchmark to measure actual ST vs. MT throughput and speedup."
        />
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <Panel title="Throughput Comparison (Packets/sec)" subtitle="Measured across engine variants and worker counts">
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="label" stroke="#64748b" tick={{ fontSize: 10 }} />
                    <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f1623', borderColor: '#334155', fontSize: 12 }} />
                    <Legend />
                    <Bar dataKey="pps" name="Packets/sec" fill="#06b6d4" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Panel>

            <Panel title="Processing Duration (ms)" subtitle="Lower is faster; reflects queue/thread overhead vs. parallelism">
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="label" stroke="#64748b" tick={{ fontSize: 10 }} />
                    <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f1623', borderColor: '#334155', fontSize: 12 }} />
                    <Bar dataKey="duration_ms" name="Duration (ms)" fill="#3b82f6" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Panel>
          </div>

          <Panel title="Measured Benchmark Runs" subtitle="Actual wall-clock timings, PPS, MB/s, speedup, and efficiency">
            <div className="overflow-auto rounded border border-slate-800">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="bg-[#111927] text-[11px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-3 py-2.5">Variant</th>
                    <th className="px-3 py-2.5">PCAP</th>
                    <th className="px-3 py-2.5 text-right">Workers</th>
                    <th className="px-3 py-2.5 text-right">Packets</th>
                    <th className="px-3 py-2.5 text-right">Duration</th>
                    <th className="px-3 py-2.5 text-right">PPS</th>
                    <th className="px-3 py-2.5 text-right">MB/s</th>
                    <th className="px-3 py-2.5 text-right">Speedup</th>
                    <th className="px-3 py-2.5 text-right">Efficiency</th>
                    <th className="px-3 py-2.5 text-right">RSS / CPU</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {runs.map((r) => (
                    <tr key={r.id} className="hover:bg-slate-800/40">
                      <td className="px-3 py-2">
                        <StatusBadge
                          label={r.engine_variant}
                          variant={r.engine_variant.startsWith('nexus_multi') ? 'cyan' : r.engine_variant === 'nexus_single' ? 'green' : 'neutral'}
                        />
                      </td>
                      <td className="px-3 py-2 font-mono text-slate-300">{r.pcap_file}</td>
                      <td className="px-3 py-2 text-right font-mono">{r.total_workers}</td>
                      <td className="px-3 py-2 text-right font-mono tabular-nums">{formatNumber(r.total_packets)}</td>
                      <td className="px-3 py-2 text-right font-mono tabular-nums">{r.duration_ms.toFixed(2)} ms</td>
                      <td className="px-3 py-2 text-right font-mono tabular-nums text-cyan-300">
                        {formatNumber(Math.round(r.packets_per_sec))}
                      </td>
                      <td className="px-3 py-2 text-right font-mono tabular-nums">{r.megabytes_per_sec.toFixed(2)}</td>
                      <td className="px-3 py-2 text-right font-mono tabular-nums">{r.speedup.toFixed(2)}×</td>
                      <td className="px-3 py-2 text-right font-mono tabular-nums">{(r.efficiency * 100).toFixed(1)}%</td>
                      <td className="px-3 py-2 text-right font-mono text-slate-400">
                        {r.peak_rss_mb ? `${r.peak_rss_mb.toFixed(1)} MB` : '—'}
                        {r.cpu_percent !== null ? ` / ${r.cpu_percent.toFixed(0)}%` : ''}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </>
      )}
    </div>
  );
};
