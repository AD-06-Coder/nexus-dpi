import React, { useEffect, useState } from 'react';
import { Globe, Play, RotateCcw, ShieldBan, Square } from 'lucide-react';
import { api } from '../services/api';
import type { ProxyStatus } from '../types/api';
import { Panel, StatusBadge } from './ui';

export const LiveProxyPanel: React.FC<{
  refreshToken?: number;
  onToast: (kind: 'success' | 'error' | 'info', title: string, detail?: string) => void;
}> = ({ refreshToken = 0, onToast }) => {
  const [status, setStatus] = useState<ProxyStatus | null>(null);
  const [applySystemProxy, setApplySystemProxy] = useState(true);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    try {
      setStatus(await api.proxyStatus());
    } catch {
      // ignore initial poll error
    }
  };

  useEffect(() => {
    void load();
  }, [refreshToken]);

  const handleStart = async () => {
    setBusy(true);
    try {
      const s = await api.proxyStart(applySystemProxy);
      setStatus(s);
      onToast(
        'success',
        'Live Web Proxy Enforcer Active',
        s.system_proxy_active
          ? `Listening on ${s.host}:${s.port} and applied to Windows System Proxy`
          : `Listening on ${s.host}:${s.port} (manual browser/curl proxy mode)`,
      );
    } catch (err) {
      onToast('error', 'Failed to start proxy', err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    try {
      const s = await api.proxyStop();
      setStatus(s);
      onToast('info', 'Live Web Proxy Stopped', 'Original Windows proxy settings restored');
    } catch (err) {
      onToast('error', 'Failed to stop proxy', err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRestore = async () => {
    setBusy(true);
    try {
      const res = await api.proxyRestore();
      setStatus(res.status);
      onToast(
        'info',
        res.restored ? 'Windows Proxy Restored' : 'No Backup Needed',
        res.restored ? 'Restored original Windows Internet Settings' : 'Windows proxy was already clean',
      );
    } catch (err) {
      onToast('error', 'Restore failed', err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel
      title="Live Browser Blocking — Local HTTP/HTTPS Proxy (Option 3)"
      subtitle="Intercepts browser HTTP/HTTPS CONNECT requests on 127.0.0.1:8888 and enforces your active rules live (auto-restores Windows proxy on stop)"
      right={
        <div className="flex items-center gap-2">
          <StatusBadge
            label={status?.running ? `PROXY ${status.host}:${status.port}` : 'PROXY STOPPED'}
            variant={status?.running ? 'cyan' : 'neutral'}
          />
          {status?.system_proxy_active && <StatusBadge label="WINDOWS PROXY ON" variant="amber" />}
        </div>
      }
    >
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-4">
          <label className="flex items-center gap-2 text-slate-300">
            <input
              type="checkbox"
              checked={applySystemProxy}
              disabled={Boolean(status?.running)}
              onChange={(e) => setApplySystemProxy(e.target.checked)}
              className="rounded border-slate-700 bg-slate-900 text-cyan-500"
            />
            Apply to Windows System Proxy (Chrome / Edge)
          </label>
          <span className="font-mono text-slate-400">
            Allowed: <strong className="text-emerald-400">{status?.allowed_requests ?? 0}</strong> • Blocked:{' '}
            <strong className="text-rose-400">{status?.blocked_requests ?? 0}</strong>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy || Boolean(status?.running)}
            onClick={handleStart}
            className="inline-flex items-center gap-1.5 rounded bg-cyan-600 px-3 py-1.5 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            Enable Live Blocking
          </button>
          <button
            type="button"
            disabled={busy || !status?.running}
            onClick={handleStop}
            className="inline-flex items-center gap-1.5 rounded border border-rose-500/40 bg-rose-950/30 px-3 py-1.5 font-semibold text-rose-200 hover:bg-rose-900/40 disabled:opacity-40"
          >
            <Square className="h-3.5 w-3.5" />
            Stop &amp; Restore
          </button>
          {status?.backup_present && (
            <button
              type="button"
              disabled={busy}
              onClick={handleRestore}
              className="inline-flex items-center gap-1.5 rounded border border-amber-500/40 px-2.5 py-1.5 text-amber-200 hover:bg-amber-950/30"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Restore Proxy
            </button>
          )}
        </div>
      </div>

      {status?.recent_events && status.recent_events.length > 0 && (
        <div className="mt-3 max-h-40 overflow-auto rounded border border-slate-800 bg-[#090d14] p-2 text-[11px]">
          {status.recent_events.slice(0, 10).map((ev, i) => (
            <div key={i} className="flex items-center justify-between gap-2 border-b border-slate-800/50 py-1 last:border-0">
              <div className="flex items-center gap-2 truncate">
                {ev.blocked ? (
                  <ShieldBan className="h-3.5 w-3.5 shrink-0 text-rose-400" />
                ) : (
                  <Globe className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                )}
                <span className="font-mono text-slate-200">{ev.host}:{ev.port}</span>
                <span className="text-slate-400">({ev.app})</span>
              </div>
              <StatusBadge label={ev.blocked ? 'BLOCKED' : 'ALLOWED'} variant={ev.blocked ? 'red' : 'green'} />
            </div>
          ))}
        </div>
      )}
    </Panel>
  );
};
