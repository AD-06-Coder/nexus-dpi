import React, { useEffect, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { api } from '../services/api';
import type { AlertRecord } from '../types/api';
import {
  EmptyState,
  ErrorBanner,
  LoadingBlock,
  Panel,
  StatCard,
  StatusBadge,
  formatTimestampUs,
} from '../components/ui';

export const ThreatCenterPage: React.FC<{ refreshToken: number }> = ({ refreshToken }) => {
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [severity, setSeverity] = useState('');
  const [category, setCategory] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      setError(null);
      const res = await api.alerts({ severity: severity || undefined, category: category || undefined });
      setAlerts(res.items);
      setCounts(res.counts_by_severity);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load security alerts');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [refreshToken, severity, category]);

  const sevVariant = (s: string) => {
    if (s === 'critical' || s === 'high') return 'red';
    if (s === 'medium') return 'amber';
    return 'cyan';
  };

  return (
    <div className="space-y-4">
      <div className="rounded-md border border-amber-500/30 bg-amber-950/20 px-4 py-2.5 text-xs text-amber-200">
        Heuristic alerts highlight <strong>suspicious behavioral indicators</strong> (port scans, SYN spikes, DNS anomalies,
        resets, volume spikes) for analyst triage — they are not confirmed compromises.
      </div>

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatCard label="Critical" value={counts.critical ?? 0} tone="red" icon={<ShieldAlert className="h-4 w-4" />} />
        <StatCard label="High" value={counts.high ?? 0} tone="red" />
        <StatCard label="Medium" value={counts.medium ?? 0} tone="amber" />
        <StatCard label="Low" value={counts.low ?? 0} tone="cyan" />
      </div>

      <Panel
        title="Security Event Log"
        subtitle="Explainable defensive heuristic detections with supporting evidence"
        right={
          <div className="flex gap-2">
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="rounded border border-slate-800 bg-[#090d14] px-2.5 py-1 text-xs text-slate-200"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="rounded border border-slate-800 bg-[#090d14] px-2.5 py-1 text-xs text-slate-200"
            >
              <option value="">All Categories</option>
              <option value="port_scan_indicator">Port Scan Indicator</option>
              <option value="unusual_syn_rate">Unusual SYN Rate</option>
              <option value="suspicious_connection_frequency">Connection Frequency</option>
              <option value="dns_query_anomaly">DNS Query Anomaly</option>
              <option value="unusual_traffic_volume">Unusual Traffic Volume</option>
              <option value="repeated_connection_failures">Repeated Failures</option>
            </select>
          </div>
        }
      >
        {loading && alerts.length === 0 ? (
          <LoadingBlock />
        ) : error ? (
          <ErrorBanner message={error} onRetry={load} />
        ) : alerts.length === 0 ? (
          <EmptyState
            title="No Suspicious Heuristic Indicators Detected"
            detail="No heuristic thresholds were crossed in the active session."
          />
        ) : (
          <div className="space-y-2.5">
            {alerts.map((a) => (
              <div key={a.id} className="rounded-md border border-slate-800 bg-[#0b101b] p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <StatusBadge label={a.severity.toUpperCase()} variant={sevVariant(a.severity)} />
                    <span className="font-mono text-xs font-semibold text-slate-100">{a.category}</span>
                    <span className="font-mono text-xs text-cyan-300">
                      {a.src_ip}
                      {a.dst_ip ? ` → ${a.dst_ip}` : ''}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-400">
                    {a.alert_id} • {formatTimestampUs(a.timestamp_us)}
                  </span>
                </div>
                <p className="mt-2 text-xs text-slate-200">{a.description}</p>
                <div className="mt-2 grid gap-2 text-[11px] md:grid-cols-2">
                  <div className="rounded border border-slate-800/80 bg-[#090d14] p-2">
                    <span className="font-semibold text-slate-400">Evidence: </span>
                    <span className="font-mono text-slate-300">{a.evidence}</span>
                  </div>
                  <div className="rounded border border-slate-800/80 bg-[#090d14] p-2">
                    <span className="font-semibold text-slate-400">Reason: </span>
                    <span className="text-slate-300">{a.detection_reason}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
};
