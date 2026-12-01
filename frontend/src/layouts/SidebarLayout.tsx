import React from 'react';
import {
  Activity,
  AlertTriangle,
  BookOpen,
  FileClock,
  GitBranch,
  LayoutDashboard,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Sliders,
} from 'lucide-react';
import type { AutomatonMetrics, NavPage } from '../types/nids';

interface SidebarLayoutProps {
  activePage: NavPage;
  onNavigate: (page: NavPage) => void;
  automatonMetrics: AutomatonMetrics | null;
  unreviewedAlerts: number;
  backendConnected: boolean;
  children: React.ReactNode;
}

const NAV_ITEMS: { id: NavPage; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'simulator', label: 'Traffic Simulator', icon: Radio },
  { id: 'detection', label: 'Intrusion Detection', icon: ShieldAlert },
  { id: 'visualizer', label: 'DFA Visualizer', icon: GitBranch },
  { id: 'signatures', label: 'Attack Signatures', icon: Sliders },
  { id: 'alerts', label: 'Security Alerts', icon: AlertTriangle },
  { id: 'history', label: 'Scan History', icon: FileClock },
  { id: 'about', label: 'About Project', icon: BookOpen },
];

export const SidebarLayout: React.FC<SidebarLayoutProps> = ({
  activePage,
  onNavigate,
  automatonMetrics,
  unreviewedAlerts,
  backendConnected,
  children,
}) => {
  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-[#060b14] text-slate-100">
      {/* Sidebar */}
      <aside className="w-full lg:w-64 shrink-0 border-b lg:border-b-0 lg:border-r border-slate-800/80 bg-[#080f1d] flex flex-col">
        <div className="p-5 border-b border-slate-800/80 flex items-center gap-3">
          <div className="h-10 w-10 rounded-xl bg-gradient-to-br from-emerald-500/20 to-cyan-500/20 border border-emerald-500/40 flex items-center justify-center shadow-inner">
            <ShieldCheck className="h-6 w-6 text-emerald-400" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-extrabold text-lg tracking-tight text-white">
                Threat<span className="text-transparent bg-clip-text bg-gradient-to-r from-emerald-400 to-cyan-400">X</span>
              </span>
              <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                PS11
              </span>
            </div>
            <p className="text-[10px] leading-snug text-slate-400">
              Automata-Powered Network Intrusion Detection System
            </p>
          </div>
        </div>

        <nav className="p-3 flex lg:flex-col gap-1 overflow-x-auto lg:overflow-visible flex-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                className={`flex items-center justify-between gap-2.5 px-3.5 py-2.5 rounded-lg text-sm font-medium whitespace-nowrap transition ${
                  isActive
                    ? 'bg-gradient-to-r from-emerald-500/15 to-cyan-500/10 text-emerald-300 border border-emerald-500/30'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className={`h-4 w-4 ${isActive ? 'text-emerald-400' : 'text-slate-400'}`} />
                  {item.label}
                </span>
                {item.id === 'alerts' && unreviewedAlerts > 0 && (
                  <span className="px-1.5 py-0.5 text-[10px] font-bold rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/40">
                    {unreviewedAlerts}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="hidden lg:block p-4 border-t border-slate-800/80 space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="text-slate-400 flex items-center gap-1.5">
              <Activity className="h-3.5 w-3.5 text-cyan-400" />
              Engine Status
            </span>
            <span
              className={`inline-flex items-center gap-1.5 font-medium ${
                backendConnected ? 'text-emerald-400' : 'text-rose-400'
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  backendConnected ? 'bg-emerald-400 animate-pulse' : 'bg-rose-400'
                }`}
              />
              {backendConnected ? 'Online' : 'Offline'}
            </span>
          </div>

          {automatonMetrics && (
            <div className="rounded-lg bg-slate-900/80 border border-slate-800 p-2.5 space-y-1 text-[11px]">
              <div className="flex justify-between text-slate-400">
                <span>DFA States |Q|</span>
                <span className="font-mono text-cyan-300">{automatonMetrics.state_count}</span>
              </div>
              <div className="flex justify-between text-slate-400">
                <span>Active Patterns</span>
                <span className="font-mono text-emerald-300">
                  {automatonMetrics.active_signature_count}
                </span>
              </div>
              <div className="flex justify-between text-slate-400">
                <span>Transitions |δ|</span>
                <span className="font-mono text-slate-200">
                  {automatonMetrics.transition_count}
                </span>
              </div>
            </div>
          )}

          <p className="text-[10px] text-slate-500 leading-relaxed">
            <strong className="text-slate-400">ThreatX</strong> · Automata-Powered Network
            Intrusion Detection System. Educational Aho-Corasick DFA prototype; simulated traffic
            only.
          </p>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 min-w-0 cyber-grid-bg">
        <div className="max-w-7xl mx-auto p-4 sm:p-6 lg:p-8">{children}</div>
      </main>
    </div>
  );
};
