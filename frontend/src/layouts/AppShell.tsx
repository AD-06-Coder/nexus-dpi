import React, { useState } from 'react';
import {
  Activity,
  BarChart3,
  Cpu,
  Download,
  Gauge,
  LayoutDashboard,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Radio,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sliders,
} from 'lucide-react';
import type { EngineStatus, HealthStatus, PageId } from '../types/api';
import { StatusBadge } from '../components/ui';

interface NavItem {
  id: PageId;
  label: string;
  icon: React.ReactNode;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', icon: <LayoutDashboard className="h-4 w-4" /> },
  { id: 'live-traffic', label: 'Live Traffic', icon: <Radio className="h-4 w-4" /> },
  { id: 'connections', label: 'Connections', icon: <Network className="h-4 w-4" /> },
  { id: 'applications', label: 'Applications', icon: <Activity className="h-4 w-4" /> },
  { id: 'threats', label: 'Threat Center', icon: <ShieldAlert className="h-4 w-4" /> },
  { id: 'rules', label: 'Firewall Rules', icon: <Sliders className="h-4 w-4" /> },
  { id: 'analytics', label: 'Analytics', icon: <BarChart3 className="h-4 w-4" /> },
  { id: 'performance', label: 'Performance Lab', icon: <Gauge className="h-4 w-4" /> },
  { id: 'settings', label: 'Engine Settings', icon: <Settings className="h-4 w-4" /> },
];

interface AppShellProps {
  activePage: PageId;
  onSelectPage: (page: PageId) => void;
  health: HealthStatus | null;
  engineStatus: EngineStatus | null;
  wsConnected: boolean;
  onExportReport: () => void;
  children: React.ReactNode;
}

export const AppShell: React.FC<AppShellProps> = ({
  activePage,
  onSelectPage,
  health,
  engineStatus,
  wsConnected,
  onExportReport,
  children,
}) => {
  const [collapsed, setCollapsed] = useState(false);

  const currentNav = NAV_ITEMS.find((n) => n.id === activePage);

  return (
    <div className="flex min-h-screen bg-[#090d14] text-slate-100">
      <aside
        className={`flex flex-col border-r border-slate-800 bg-[#0c121e] transition-all duration-150 ${
          collapsed ? 'w-16' : 'w-60'
        }`}
      >
        <div className="flex h-14 items-center justify-between border-b border-slate-800 px-3">
          {!collapsed && (
            <div className="flex items-center gap-2">
              <div className="flex h-7 w-7 items-center justify-center rounded border border-cyan-500/40 bg-cyan-500/10 text-cyan-400">
                <ShieldCheck className="h-4 w-4" />
              </div>
              <div>
                <div className="text-xs font-bold tracking-wider text-slate-100">NEXUS DPI</div>
                <div className="text-[10px] text-slate-400">Traffic &amp; Threat Engine</div>
              </div>
            </div>
          )}
          <button
            onClick={() => setCollapsed((c) => !c)}
            className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? <PanelLeftOpen className="h-4 w-4" /> : <PanelLeftClose className="h-4 w-4" />}
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-2">
          {NAV_ITEMS.map((item) => {
            const active = item.id === activePage;
            return (
              <button
                key={item.id}
                onClick={() => onSelectPage(item.id)}
                className={`flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-xs font-medium transition-colors ${
                  active
                    ? 'border border-cyan-500/30 bg-cyan-500/10 text-cyan-300'
                    : 'border border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                }`}
                title={collapsed ? item.label : undefined}
              >
                <span className="shrink-0">{item.icon}</span>
                {!collapsed && <span className="truncate">{item.label}</span>}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800 p-3 text-[11px] text-slate-500">
          {!collapsed ? (
            <div className="space-y-1">
              <div className="flex items-center justify-between">
                <span>Engine Core</span>
                <span className="font-mono text-slate-300">C++17</span>
              </div>
              <div className="flex items-center justify-between">
                <span>Npcap Capture</span>
                <span className={engineStatus?.npcap_available ? 'text-emerald-400' : 'text-amber-400'}>
                  {engineStatus?.npcap_available ? 'Ready' : 'Offline Only'}
                </span>
              </div>
            </div>
          ) : (
            <Cpu className="mx-auto h-4 w-4 text-slate-500" />
          )}
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 items-center justify-between border-b border-slate-800 bg-[#0c121e]/90 px-5">
          <div className="flex items-center gap-3">
            <h1 className="text-sm font-semibold text-slate-100">{currentNav?.label}</h1>
            {engineStatus?.latest_session && (
              <span className="hidden font-mono text-xs text-slate-400 md:inline">
                Session: {engineStatus.latest_session.id} ({engineStatus.latest_session.source})
              </span>
            )}
          </div>

          <div className="flex items-center gap-2.5">
            <StatusBadge
              label={health?.status === 'healthy' ? 'API ONLINE' : 'API DEGRADED'}
              variant={health?.status === 'healthy' ? 'green' : 'red'}
            />
            <StatusBadge
              label={engineStatus?.running ? 'CAPTURE ACTIVE' : 'ENGINE IDLE'}
              variant={engineStatus?.running ? 'cyan' : 'neutral'}
            />
            <StatusBadge
              label={wsConnected ? 'WS STREAM' : 'WS RECONNECTING'}
              variant={wsConnected ? 'green' : 'amber'}
            />
            <button
              onClick={onExportReport}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-cyan-300"
            >
              <Download className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Export Report</span>
            </button>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto p-5">{children}</main>
      </div>
    </div>
  );
};
