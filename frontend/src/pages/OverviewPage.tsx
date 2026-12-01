import React, { useState } from 'react';
import {
  Activity,
  AlertOctagon,
  Cpu,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  ShieldOff,
  Sliders,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { SeverityBadge } from '../components/SeverityBadge';
import { StatCard } from '../components/StatCard';
import type { DashboardSummary, NavPage } from '../types/nids';

interface OverviewPageProps {
  dashboard: DashboardSummary | null;
  loading: boolean;
  onRefresh: () => void;
  onResetDemo: () => Promise<void>;
  onQuickScan: (sequence: string) => Promise<void>;
  onNavigate: (page: NavPage) => void;
}

const BAR_COLORS = ['#10b981', '#06b6d4', '#f59e0b', '#f97316', '#f43f5e', '#a855f7'];

export const OverviewPage: React.FC<OverviewPageProps> = ({
  dashboard,
  loading,
  onRefresh,
  onResetDemo,
  onQuickScan,
  onNavigate,
}) => {
  const [resetting, setResetting] = useState(false);
  const [quickScanning, setQuickScanning] = useState(false);

  const handleReset = async () => {
    setResetting(true);
    try {
      await onResetDemo();
    } finally {
      setResetting(false);
    }
  };

  const handleQuickDemoScan = async () => {
    setQuickScanning(true);
    try {
      await onQuickScan('F F F S E D');
    } finally {
      setQuickScanning(false);
    }
  };

  if (loading && !dashboard) {
    return (
      <div className="space-y-6 animate-pulse">
        <div className="h-12 w-72 rounded-lg bg-slate-800/70" />
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-4">
          {Array.from({ length: 6 }).map((_, idx) => (
            <div key={idx} className="h-28 rounded-xl bg-slate-800/50" />
          ))}
        </div>
      </div>
    );
  }

  const threatActive = (dashboard?.unreviewed_alerts ?? 0) > 0;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <div className="flex items-center gap-3 flex-wrap">
            <h1 className="text-2xl font-extrabold tracking-tight text-white">
              Threat<span className="text-transparent bg-clip-text bg-gradient-to-r from-emerald-400 to-cyan-400">X</span>
            </h1>
            <span className="text-xs font-medium text-cyan-300/90 bg-cyan-500/10 border border-cyan-500/25 px-2.5 py-0.5 rounded-md">
              Security Operations Overview
            </span>
            <span
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold border ${
                threatActive
                  ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                  : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  threatActive ? 'bg-rose-400 animate-ping' : 'bg-emerald-400'
                }`}
              />
              {threatActive
                ? `${dashboard?.unreviewed_alerts} Unreviewed Alert(s)`
                : 'DFA Engine Ready'}
            </span>
          </div>
          <p className="mt-1 text-sm text-slate-400">
            Automata-Powered Network Intrusion Detection System — Real-time metrics from the
            combined Aho-Corasick DFA (M = (Q, Σ, δ, q₀, F)).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={handleQuickDemoScan}
            disabled={quickScanning}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 transition disabled:opacity-60"
          >
            <Play className="h-3.5 w-3.5" />
            {quickScanning ? 'Scanning...' : 'Run Demo Scan (F F F S E D)'}
          </button>

          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800/80 hover:bg-slate-700 text-slate-200 border border-slate-700 transition"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>

          <button
            type="button"
            onClick={handleReset}
            disabled={resetting}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 border border-rose-500/30 transition disabled:opacity-60"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            {resetting ? 'Resetting...' : 'Reset Demo Data'}
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-4">
        <StatCard
          title="Total Events Processed"
          value={dashboard?.total_events_processed ?? 0}
          subtitle="Symbols evaluated sequentially across Σ"
          icon={Activity}
          accent="cyan"
        />
        <StatCard
          title="Total Scans Performed"
          value={dashboard?.total_scans_performed ?? 0}
          subtitle="Persisted in SQLite scan history"
          icon={Cpu}
          accent="emerald"
        />
        <StatCard
          title="Threats Detected"
          value={dashboard?.threats_detected ?? 0}
          subtitle={`${dashboard?.threat_scans ?? 0} sequence(s) flagged`}
          icon={AlertOctagon}
          accent="rose"
        />
        <StatCard
          title="Safe Sequences"
          value={dashboard?.safe_sequences ?? 0}
          subtitle="Zero configured attack signatures matched"
          icon={ShieldCheck}
          accent="emerald"
        />
        <StatCard
          title="Active Attack Signatures"
          value={dashboard?.active_signatures ?? 0}
          subtitle={`${dashboard?.automaton_metrics.state_count ?? 1} DFA states · ${
            dashboard?.automaton_metrics.construction_time_ms ?? 0
          } ms build`}
          icon={Sliders}
          accent="cyan"
        />
        <StatCard
          title="Threat Detection Rate"
          value={`${dashboard?.threat_detection_rate ?? 0}%`}
          subtitle="Percentage of scans containing signature matches"
          icon={ShieldOff}
          accent="amber"
        />
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="cyber-panel rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Attack Distribution</h2>
              <p className="text-xs text-slate-400">
                Detected signature occurrences grouped by attack class
              </p>
            </div>
          </div>
          {dashboard && dashboard.attack_distribution.length > 0 ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={dashboard.attack_distribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="attack_name"
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                    axisLine={{ stroke: '#334155' }}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                    axisLine={{ stroke: '#334155' }}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                      color: '#e2e8f0',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                    {dashboard.attack_distribution.map((entry, idx) => (
                      <Cell key={entry.attack_name} fill={BAR_COLORS[idx % BAR_COLORS.length]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex flex-col items-center justify-center text-center border border-dashed border-slate-800 rounded-lg p-4">
              <p className="text-sm text-slate-400">No attack detections recorded yet.</p>
              <p className="text-xs text-slate-500 mt-1">
                Run the demo scan or use the Traffic Simulator to inspect multi-pattern detection.
              </p>
            </div>
          )}
        </div>

        <div className="cyber-panel rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Network Event Activity</h2>
              <p className="text-xs text-slate-400">
                Events processed vs. threats matched across recent scans
              </p>
            </div>
          </div>
          {dashboard && dashboard.event_activity.length > 0 ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={dashboard.event_activity}>
                  <defs>
                    <linearGradient id="eventsGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="threatsGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="scan_label"
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                    axisLine={{ stroke: '#334155' }}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                    axisLine={{ stroke: '#334155' }}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                      color: '#e2e8f0',
                      fontSize: '12px',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="events"
                    name="Events"
                    stroke="#06b6d4"
                    fillOpacity={1}
                    fill="url(#eventsGrad)"
                  />
                  <Area
                    type="monotone"
                    dataKey="threats"
                    name="Threats"
                    stroke="#f43f5e"
                    fillOpacity={1}
                    fill="url(#threatsGrad)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex flex-col items-center justify-center text-center border border-dashed border-slate-800 rounded-lg p-4">
              <p className="text-sm text-slate-400">No scan activity recorded yet.</p>
              <p className="text-xs text-slate-500 mt-1">
                Scan activity will populate automatically as sequences are processed.
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Recent Alerts & Recent Scans */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="cyber-panel rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Recent Security Alerts</h2>
            <button
              type="button"
              onClick={() => onNavigate('alerts')}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              View All Alerts →
            </button>
          </div>
          {dashboard && dashboard.recent_alerts.length > 0 ? (
            <div className="space-y-2.5">
              {dashboard.recent_alerts.slice(0, 5).map((alert) => (
                <div
                  key={alert.id}
                  className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/60 px-3.5 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-slate-100 truncate">
                        {alert.attack_name}
                      </span>
                      <span className="font-mono text-xs px-1.5 py-0.5 rounded bg-slate-800 text-emerald-300">
                        {alert.pattern}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Positions {alert.start_pos}–{alert.end_pos} · Scan #{alert.scan_id}
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <SeverityBadge severity={alert.severity} />
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="py-10 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-lg">
              No security alerts generated yet.
            </div>
          )}
        </div>

        <div className="cyber-panel rounded-xl p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Recent Scan History</h2>
            <button
              type="button"
              onClick={() => onNavigate('history')}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Full History →
            </button>
          </div>
          {dashboard && dashboard.recent_scans.length > 0 ? (
            <div className="space-y-2.5">
              {dashboard.recent_scans.slice(0, 5).map((scan) => (
                <div
                  key={scan.id}
                  className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900/60 px-3.5 py-2.5"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-slate-400">#{scan.id}</span>
                      <span className="font-mono text-xs text-slate-100 truncate">
                        {scan.input_sequence.split('').join(' ')}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 mt-0.5">
                      {scan.event_count} events · {scan.processing_time_ms.toFixed(3)} ms ·{' '}
                      {scan.source}
                    </p>
                  </div>
                  <span
                    className={`shrink-0 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
                      scan.is_threat
                        ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                        : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                    }`}
                  >
                    {scan.is_threat ? `${scan.threat_count} Match(es)` : 'Safe'}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div className="py-10 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-lg">
              No scans executed yet.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
