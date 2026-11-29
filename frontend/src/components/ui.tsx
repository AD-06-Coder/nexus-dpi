import React from 'react';
import { AlertCircle, CheckCircle2, Info, Loader2, X } from 'lucide-react';
import type { ToastMessage } from '../types/api';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / 1024 ** idx;
  return `${val.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}

export function formatNumber(n: number): string {
  return new Intl.NumberFormat('en-US').format(n || 0);
}

export function formatDurationUs(us: number): string {
  if (us <= 0) return '0 ms';
  if (us < 1000) return `${us} µs`;
  if (us < 1_000_000) return `${(us / 1000).toFixed(2)} ms`;
  return `${(us / 1_000_000).toFixed(2)} s`;
}

export function formatTimestampUs(us: number): string {
  if (!us) return '—';
  const d = new Date(Math.floor(us / 1000));
  return d.toISOString().replace('T', ' ').slice(0, 19);
}

export const Panel: React.FC<{
  title?: string;
  subtitle?: string;
  right?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}> = ({ title, subtitle, right, children, className = '' }) => (
  <section className={`rounded-md border border-slate-800 bg-[#0f1623] ${className}`}>
    {(title || right) && (
      <div className="flex items-center justify-between border-b border-slate-800/80 px-4 py-3">
        <div>
          {title && <h2 className="text-sm font-semibold tracking-tight text-slate-100">{title}</h2>}
          {subtitle && <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>}
        </div>
        {right && <div className="flex items-center gap-2">{right}</div>}
      </div>
    )}
    <div className="p-4">{children}</div>
  </section>
);

export const StatCard: React.FC<{
  label: string;
  value: string | number;
  sub?: string;
  tone?: 'default' | 'cyan' | 'green' | 'amber' | 'red';
  icon?: React.ReactNode;
}> = ({ label, value, sub, tone = 'default', icon }) => {
  const toneText = {
    default: 'text-slate-100',
    cyan: 'text-cyan-400',
    green: 'text-emerald-400',
    amber: 'text-amber-400',
    red: 'text-rose-400',
  }[tone];

  return (
    <div className="rounded-md border border-slate-800 bg-[#0f1623] px-4 py-3.5">
      <div className="flex items-center justify-between">
        <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">{label}</span>
        {icon && <span className="text-slate-500">{icon}</span>}
      </div>
      <div className={`mt-1.5 font-mono text-xl font-semibold tabular-nums ${toneText}`}>{value}</div>
      {sub && <div className="mt-1 text-xs text-slate-400">{sub}</div>}
    </div>
  );
};

export const StatusBadge: React.FC<{
  label: string;
  variant?: 'neutral' | 'cyan' | 'green' | 'amber' | 'red';
}> = ({ label, variant = 'neutral' }) => {
  const cls = {
    neutral: 'border-slate-700 bg-slate-800/70 text-slate-300',
    cyan: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
    green: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
    amber: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
    red: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  }[variant];
  return (
    <span className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${cls}`}>
      {label}
    </span>
  );
};

export const LoadingBlock: React.FC<{ label?: string }> = ({ label = 'Loading telemetry...' }) => (
  <div className="flex items-center justify-center gap-2 py-10 text-xs text-slate-400">
    <Loader2 className="h-4 w-4 animate-spin text-cyan-400" />
    <span>{label}</span>
  </div>
);

export const EmptyState: React.FC<{ title: string; detail: string; action?: React.ReactNode }> = ({
  title,
  detail,
  action,
}) => (
  <div className="flex flex-col items-center justify-center rounded-md border border-dashed border-slate-800 bg-[#0b101b] px-6 py-10 text-center">
    <p className="text-sm font-medium text-slate-200">{title}</p>
    <p className="mt-1 max-w-md text-xs text-slate-400">{detail}</p>
    {action && <div className="mt-4">{action}</div>}
  </div>
);

export const ErrorBanner: React.FC<{ message: string; onRetry?: () => void }> = ({ message, onRetry }) => (
  <div className="flex items-center justify-between rounded-md border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
    <div className="flex items-center gap-2">
      <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
      <span>{message}</span>
    </div>
    {onRetry && (
      <button
        onClick={onRetry}
        className="rounded border border-rose-500/40 px-2.5 py-1 text-xs font-medium text-rose-200 hover:bg-rose-500/20"
      >
        Retry
      </button>
    )}
  </div>
);

export const ToastContainer: React.FC<{
  toasts: ToastMessage[];
  onDismiss: (id: string) => void;
}> = ({ toasts, onDismiss }) => {
  if (toasts.length === 0) return null;
  return (
    <div className="fixed bottom-4 right-4 z-50 flex w-80 flex-col gap-2">
      {toasts.map((t) => (
        <div
          key={t.id}
          className="flex items-start gap-2.5 rounded-md border border-slate-700 bg-[#111927] p-3 shadow-lg"
        >
          {t.kind === 'success' && <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />}
          {t.kind === 'error' && <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />}
          {t.kind === 'info' && <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />}
          <div className="min-w-0 flex-1">
            <p className="text-xs font-semibold text-slate-100">{t.title}</p>
            {t.detail && <p className="mt-0.5 text-[11px] text-slate-400">{t.detail}</p>}
          </div>
          <button onClick={() => onDismiss(t.id)} className="text-slate-500 hover:text-slate-300">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
};
