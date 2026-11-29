import React, { useEffect, useState } from 'react';
import { Play, RefreshCw, Square } from 'lucide-react';
import { api } from '../services/api';
import type { EngineStatus, HealthStatus, NetworkInterfaceEntry, PcapFileEntry } from '../types/api';
import { Panel, StatusBadge } from '../components/ui';

export const EngineSettingsPage: React.FC<{
  health: HealthStatus | null;
  engineStatus: EngineStatus | null;
  onRefresh: () => void;
  onToast: (kind: 'success' | 'error' | 'info', title: string, detail?: string) => void;
}> = ({ health, engineStatus, onRefresh, onToast }) => {
  const [sourceType, setSourceType] = useState<'pcap' | 'live'>('pcap');
  const [pcaps, setPcaps] = useState<PcapFileEntry[]>([]);
  const [interfaces, setInterfaces] = useState<NetworkInterfaceEntry[]>([]);
  const [npcapDiag, setNpcapDiag] = useState<string | null>(null);
  const [pcapFile, setPcapFile] = useState('test_dpi.pcap');
  const [ifaceName, setIfaceName] = useState('');
  const [outputPcap, setOutputPcap] = useState('output_filtered.pcap');
  const [mode, setMode] = useState<'single' | 'multi'>('multi');
  const [numLbs, setNumLbs] = useState(2);
  const [workersPerLb, setWorkersPerLb] = useState(2);
  const [maxPackets, setMaxPackets] = useState(0);
  const [enableSecurity, setEnableSecurity] = useState(true);
  const [busy, setBusy] = useState(false);

  const loadSources = async () => {
    try {
      const [pRes, iRes] = await Promise.all([api.enginePcaps(), api.engineInterfaces()]);
      setPcaps(pRes.pcaps);
      if (pRes.pcaps.length > 0 && !pRes.pcaps.some((p) => p.path === pcapFile)) {
        setPcapFile(pRes.pcaps[0].path);
      }
      setInterfaces(iRes.interfaces || []);
      setNpcapDiag(iRes.error ?? null);
      if (iRes.interfaces?.length > 0 && !ifaceName) {
        setIfaceName(iRes.interfaces[0].name);
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void loadSources();
  }, []);

  const handleStart = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.startEngine({
        source_type: sourceType,
        pcap_file: sourceType === 'pcap' ? pcapFile : undefined,
        interface_name: sourceType === 'live' ? ifaceName : undefined,
        output_pcap: outputPcap || undefined,
        mode,
        num_lbs: mode === 'multi' ? numLbs : 0,
        workers_per_lb: mode === 'multi' ? workersPerLb : 1,
        max_packets: sourceType === 'live' ? maxPackets : 0,
        enable_security: enableSecurity,
      });
      onToast('success', 'Engine started', `Session ${res.session_id}`);
      onRefresh();
    } catch (err) {
      onToast('error', 'Failed to start engine', err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    try {
      await api.stopEngine();
      onToast('info', 'Stop signal sent to engine');
      onRefresh();
    } catch (err) {
      onToast('error', 'Stop failed', err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
      <Panel
        title="Capture & Processing Control"
        subtitle="Configure offline PCAP analysis or Windows Npcap live capture"
        className="lg:col-span-2"
      >
        <form onSubmit={handleStart} className="space-y-4 text-xs">
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => setSourceType('pcap')}
              className={`rounded border px-3 py-1.5 font-medium ${
                sourceType === 'pcap'
                  ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300'
                  : 'border-slate-800 text-slate-400'
              }`}
            >
              Offline PCAP File
            </button>
            <button
              type="button"
              onClick={() => setSourceType('live')}
              className={`rounded border px-3 py-1.5 font-medium ${
                sourceType === 'live'
                  ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300'
                  : 'border-slate-800 text-slate-400'
              }`}
            >
              Live Network Interface (Npcap)
            </button>
          </div>

          {sourceType === 'pcap' ? (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-slate-400">PCAP Input File</label>
                <select
                  value={pcapFile}
                  onChange={(e) => setPcapFile(e.target.value)}
                  className="w-full rounded border border-slate-800 bg-[#090d14] px-2.5 py-2 text-xs text-slate-200"
                >
                  {pcaps.map((p) => (
                    <option key={p.path} value={p.path}>
                      {p.path} ({Math.round(p.size_bytes / 1024)} KB)
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-slate-400">Filtered Output PCAP (in captures/)</label>
                <input
                  value={outputPcap}
                  onChange={(e) => setOutputPcap(e.target.value)}
                  className="w-full rounded border border-slate-800 bg-[#090d14] px-3 py-2 font-mono text-xs text-slate-200"
                />
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              {!engineStatus?.npcap_available && (
                <div className="rounded border border-amber-500/40 bg-amber-950/20 p-3 text-amber-200">
                  {npcapDiag || 'Npcap is not installed on this Windows host. Offline PCAP mode remains fully available.'}
                </div>
              )}
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div>
                  <label className="mb-1 block text-slate-400">Capture Interface</label>
                  <select
                    value={ifaceName}
                    onChange={(e) => setIfaceName(e.target.value)}
                    disabled={interfaces.length === 0}
                    className="w-full rounded border border-slate-800 bg-[#090d14] px-2.5 py-2 text-xs text-slate-200 disabled:opacity-50"
                  >
                    {interfaces.length === 0 ? (
                      <option value="">No Npcap interfaces detected</option>
                    ) : (
                      interfaces.map((i) => (
                        <option key={i.name} value={i.name}>
                          {i.description} ({i.ipv4.join(', ') || i.name})
                        </option>
                      ))
                    )}
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-slate-400">Max Packets (0 = until stopped)</label>
                  <input
                    type="number"
                    min={0}
                    value={maxPackets}
                    onChange={(e) => setMaxPackets(Number(e.target.value))}
                    className="w-full rounded border border-slate-800 bg-[#090d14] px-3 py-2 font-mono text-xs text-slate-200"
                  />
                </div>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div>
              <label className="mb-1 block text-slate-400">Processing Mode</label>
              <select
                value={mode}
                onChange={(e) => setMode(e.target.value as 'single' | 'multi')}
                className="w-full rounded border border-slate-800 bg-[#090d14] px-2.5 py-2 text-xs text-slate-200"
              >
                <option value="multi">Multi-Threaded Pipeline</option>
                <option value="single">Single-Threaded Baseline</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-slate-400">Load Balancers (0 = Direct)</label>
              <input
                type="number"
                min={0}
                max={16}
                disabled={mode === 'single'}
                value={numLbs}
                onChange={(e) => setNumLbs(Number(e.target.value))}
                className="w-full rounded border border-slate-800 bg-[#090d14] px-3 py-2 font-mono text-xs text-slate-200 disabled:opacity-40"
              />
            </div>
            <div>
              <label className="mb-1 block text-slate-400">Workers per LB</label>
              <input
                type="number"
                min={1}
                max={32}
                disabled={mode === 'single'}
                value={workersPerLb}
                onChange={(e) => setWorkersPerLb(Number(e.target.value))}
                className="w-full rounded border border-slate-800 bg-[#090d14] px-3 py-2 font-mono text-xs text-slate-200 disabled:opacity-40"
              />
            </div>
          </div>

          <label className="flex items-center gap-2 text-slate-300">
            <input
              type="checkbox"
              checked={enableSecurity}
              onChange={(e) => setEnableSecurity(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900 text-cyan-500"
            />
            Enable heuristic security analysis (port scan, SYN rate, DNS anomalies, volume spikes)
          </label>

          <div className="flex items-center gap-2 pt-2">
            <button
              type="submit"
              disabled={busy || Boolean(engineStatus?.running) || (sourceType === 'live' && !engineStatus?.npcap_available)}
              className="inline-flex items-center gap-1.5 rounded bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              Start Engine
            </button>
            <button
              type="button"
              onClick={handleStop}
              disabled={busy || !engineStatus?.running}
              className="inline-flex items-center gap-1.5 rounded border border-rose-500/40 bg-rose-950/30 px-4 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-900/40 disabled:opacity-40"
            >
              <Square className="h-3.5 w-3.5" />
              Stop Engine
            </button>
            <button
              type="button"
              onClick={() => {
                void loadSources();
                onRefresh();
              }}
              className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          </div>
        </form>
      </Panel>

      <Panel title="System Diagnostics" subtitle="Engine, IPC, and Backend health">
        <dl className="space-y-3 text-xs">
          {[
            ['Backend Status', <StatusBadge key="b" label={health?.status?.toUpperCase() ?? 'UNKNOWN'} variant={health?.status === 'healthy' ? 'green' : 'red'} />],
            ['Database', <span key="d" className="font-mono text-slate-200">{health?.database ?? '—'}</span>],
            ['IPC Listener', <span key="i" className="font-mono text-slate-200">{health?.ipc_listening ? `127.0.0.1:${health.ipc_port}` : 'Stopped'}</span>],
            ['C++ Engine Binary', <StatusBadge key="c" label={health?.engine_binary_found ? 'FOUND' : 'MISSING'} variant={health?.engine_binary_found ? 'green' : 'red'} />],
            ['Capture Status', <StatusBadge key="s" label={engineStatus?.running ? 'RUNNING' : 'IDLE'} variant={engineStatus?.running ? 'cyan' : 'neutral'} />],
            ['Npcap Driver', <StatusBadge key="n" label={engineStatus?.npcap_available ? 'INSTALLED' : 'UNAVAILABLE'} variant={engineStatus?.npcap_available ? 'green' : 'amber'} />],
            ['Active Session', <span key="a" className="font-mono text-slate-300">{engineStatus?.active_session_id || engineStatus?.latest_session?.id || 'None'}</span>],
          ].map(([k, v]) => (
            <div key={String(k)} className="flex items-center justify-between border-b border-slate-800/60 pb-2">
              <dt className="text-slate-400">{k}</dt>
              <dd>{v}</dd>
            </div>
          ))}
        </dl>
      </Panel>
    </div>
  );
};
