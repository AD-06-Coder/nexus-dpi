import React, { useCallback, useEffect, useState } from 'react';
import { ToastContainer } from './components/ui';
import { useLiveWebSocket } from './hooks/useWebSocket';
import { AppShell } from './layouts/AppShell';
import { AnalyticsPage } from './pages/AnalyticsPage';
import { ApplicationsPage } from './pages/ApplicationsPage';
import { ConnectionsPage } from './pages/ConnectionsPage';
import { EngineSettingsPage } from './pages/EngineSettingsPage';
import { LiveTrafficPage } from './pages/LiveTrafficPage';
import { OverviewPage } from './pages/OverviewPage';
import { PerformanceLabPage } from './pages/PerformanceLabPage';
import { RulesPage } from './pages/RulesPage';
import { ThreatCenterPage } from './pages/ThreatCenterPage';
import { api } from './services/api';
import type { EngineStatus, HealthStatus, PageId, ToastMessage } from './types/api';

export const App: React.FC = () => {
  const [page, setPage] = useState<PageId>('overview');
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [engineStatus, setEngineStatus] = useState<EngineStatus | null>(null);
  const [refreshToken, setRefreshToken] = useState(0);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const addToast = useCallback((kind: ToastMessage['kind'], title: string, detail?: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-3), { id, kind, title, detail }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  const refreshGlobal = useCallback(async () => {
    try {
      const [h, st] = await Promise.all([api.health(), api.engineStatus()]);
      setHealth(h);
      setEngineStatus(st);
    } catch {
      setHealth(null);
    }
  }, []);

  useEffect(() => {
    void refreshGlobal();
    const timer = window.setInterval(() => {
      void refreshGlobal();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [refreshGlobal]);

  const { connected: wsConnected } = useLiveWebSocket((evt) => {
    if (evt.type === 'session_completed' || evt.type === 'engine_stopped') {
      void refreshGlobal();
    }
    if (evt.type === 'alert_generated') {
      addToast('error', 'Security Alert Detected', String(evt.data.description ?? evt.data.category ?? ''));
    }
    if (evt.type === 'proxy_blocked') {
      addToast('info', `Blocked ${String(evt.data.host ?? '')}`, String(evt.data.reason ?? ''));
    }
    setRefreshToken((n) => n + 1);
  });

  const handleQuickAnalyze = async () => {
    try {
      const res = await api.startEngine({
        source_type: 'pcap',
        pcap_file: 'test_dpi.pcap',
        output_pcap: 'output_filtered.pcap',
        mode: 'multi',
        num_lbs: 2,
        workers_per_lb: 2,
        enable_security: true,
      });
      addToast('success', 'PCAP analysis started', `Session ${res.session_id}`);
      await refreshGlobal();
    } catch (err) {
      addToast('error', 'Failed to start analysis', err instanceof Error ? err.message : String(err));
    }
  };

  const handleExportReport = async () => {
    try {
      const report = await api.exportReport();
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `nexus_dpi_report_${Date.now()}.json`;
      a.click();
      URL.revokeObjectURL(url);
      addToast('success', 'Report exported');
    } catch (err) {
      addToast('error', 'Export unavailable', err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <>
      <AppShell
        activePage={page}
        onSelectPage={setPage}
        health={health}
        engineStatus={engineStatus}
        wsConnected={wsConnected}
        onExportReport={handleExportReport}
      >
        {page === 'overview' && (
          <OverviewPage
            engineStatus={engineStatus}
            refreshToken={refreshToken}
            onNavigate={setPage}
            onQuickAnalyze={handleQuickAnalyze}
          />
        )}
        {page === 'live-traffic' && <LiveTrafficPage refreshToken={refreshToken} />}
        {page === 'connections' && <ConnectionsPage refreshToken={refreshToken} />}
        {page === 'applications' && <ApplicationsPage refreshToken={refreshToken} />}
        {page === 'threats' && <ThreatCenterPage refreshToken={refreshToken} />}
        {page === 'rules' && <RulesPage refreshToken={refreshToken} onToast={addToast} />}
        {page === 'analytics' && <AnalyticsPage refreshToken={refreshToken} />}
        {page === 'performance' && <PerformanceLabPage onToast={addToast} />}
        {page === 'settings' && (
          <EngineSettingsPage
            health={health}
            engineStatus={engineStatus}
            onRefresh={() => {
              void refreshGlobal();
              setRefreshToken((n) => n + 1);
            }}
            onToast={addToast}
          />
        )}
      </AppShell>
      <ToastContainer toasts={toasts} onDismiss={(id) => setToasts((p) => p.filter((t) => t.id !== id))} />
    </>
  );
};

export default App;
