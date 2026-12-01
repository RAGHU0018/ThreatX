import React, { useCallback, useEffect, useState } from 'react';
import { SidebarLayout } from './layouts/SidebarLayout';
import { AboutProjectPage } from './pages/AboutProjectPage';
import { AlertsPage } from './pages/AlertsPage';
import { DfaVisualizerPage } from './pages/DfaVisualizerPage';
import { IntrusionDetectionPage } from './pages/IntrusionDetectionPage';
import { OverviewPage } from './pages/OverviewPage';
import { ScanHistoryPage } from './pages/ScanHistoryPage';
import { SignaturesPage } from './pages/SignaturesPage';
import { TrafficSimulatorPage } from './pages/TrafficSimulatorPage';
import { nidsApi } from './services/api';
import type {
  AutomatonData,
  DashboardSummary,
  NavPage,
  ScanResponse,
  SignatureItem,
} from './types/nids';

export const App: React.FC = () => {
  const [activePage, setActivePage] = useState<NavPage>('overview');
  const [dashboard, setDashboard] = useState<DashboardSummary | null>(null);
  const [signatures, setSignatures] = useState<SignatureItem[]>([]);
  const [automaton, setAutomaton] = useState<AutomatonData | null>(null);
  const [lastScan, setLastScan] = useState<ScanResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [backendConnected, setBackendConnected] = useState<boolean>(true);

  const refreshDashboard = useCallback(async () => {
    try {
      const data = await nidsApi.getDashboard();
      setDashboard(data);
      setBackendConnected(true);
    } catch {
      setBackendConnected(false);
    } finally {
      setLoading(false);
    }
  }, []);

  const refreshSignaturesAndAutomaton = useCallback(async () => {
    try {
      const [sigRes, autoRes] = await Promise.all([
        nidsApi.getSignatures(),
        nidsApi.getAutomaton(),
      ]);
      setSignatures(sigRes.signatures);
      setAutomaton(autoRes);
      setBackendConnected(true);
    } catch {
      setBackendConnected(false);
    }
  }, []);

  const refreshAll = useCallback(async () => {
    await Promise.all([refreshDashboard(), refreshSignaturesAndAutomaton()]);
  }, [refreshDashboard, refreshSignaturesAndAutomaton]);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const handleScanComplete = useCallback(
    (result: ScanResponse) => {
      setLastScan(result);
      refreshDashboard();
    },
    [refreshDashboard]
  );

  const handleQuickScan = async (sequence: string) => {
    const res = await nidsApi.detectSequence({
      sequence,
      source: 'demo',
      scenario_name: 'Quick Demo Overlapping Scan',
    });
    setLastScan(res);
    await refreshDashboard();
  };

  const handleResetDemo = async () => {
    const res = await nidsApi.resetDemoData();
    setDashboard(res.dashboard);
    setLastScan(null);
    await refreshSignaturesAndAutomaton();
  };

  return (
    <SidebarLayout
      activePage={activePage}
      onNavigate={setActivePage}
      automatonMetrics={dashboard?.automaton_metrics || automaton?.metrics || null}
      unreviewedAlerts={dashboard?.unreviewed_alerts ?? 0}
      backendConnected={backendConnected}
    >
      {!backendConnected && (
        <div className="mb-6 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          Backend API is currently unreachable. Start the Flask server on port 5000 (`python
          backend/app.py`) to run live automata scans.
        </div>
      )}

      {activePage === 'overview' && (
        <OverviewPage
          dashboard={dashboard}
          loading={loading}
          onRefresh={refreshAll}
          onResetDemo={handleResetDemo}
          onQuickScan={handleQuickScan}
          onNavigate={setActivePage}
        />
      )}

      {activePage === 'simulator' && (
        <TrafficSimulatorPage
          onScanComplete={handleScanComplete}
          onNavigate={setActivePage}
        />
      )}

      {activePage === 'detection' && (
        <IntrusionDetectionPage
          lastScan={lastScan}
          onScanComplete={handleScanComplete}
          onNavigate={setActivePage}
        />
      )}

      {activePage === 'visualizer' && (
        <DfaVisualizerPage
          automaton={automaton}
          lastScan={lastScan}
          onScanComplete={handleScanComplete}
          onRefreshAutomaton={refreshSignaturesAndAutomaton}
        />
      )}

      {activePage === 'signatures' && (
        <SignaturesPage
          signatures={signatures}
          automatonMetrics={automaton?.metrics || dashboard?.automaton_metrics || null}
          onSignaturesChanged={refreshAll}
        />
      )}

      {activePage === 'alerts' && <AlertsPage onAlertUpdated={refreshDashboard} />}

      {activePage === 'history' && <ScanHistoryPage />}

      {activePage === 'about' && <AboutProjectPage automaton={automaton} />}
    </SidebarLayout>
  );
};

export default App;
