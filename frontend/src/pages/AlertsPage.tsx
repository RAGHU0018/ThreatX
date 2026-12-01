import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Filter, RefreshCw } from 'lucide-react';
import { SeverityBadge } from '../components/SeverityBadge';
import { nidsApi } from '../services/api';
import type { AlertItem } from '../types/nids';

interface AlertsPageProps {
  onAlertUpdated: () => void;
}

export const AlertsPage: React.FC<AlertsPageProps> = ({ onAlertUpdated }) => {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [severity, setSeverity] = useState<string>('All');
  const [attackName, setAttackName] = useState<string>('All');
  const [dateFilter, setDateFilter] = useState<string>('');
  const [loading, setLoading] = useState(false);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const res = await nidsApi.getAlerts({
        severity,
        attack_name: attackName,
        date: dateFilter || undefined,
      });
      setAlerts(res.alerts);
    } finally {
      setLoading(false);
    }
  }, [severity, attackName, dateFilter]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const handleMarkReviewed = async (alert: AlertItem) => {
    const nextStatus = alert.status === 'Reviewed' ? 'Unreviewed' : 'Reviewed';
    await nidsApi.reviewAlert(alert.id, nextStatus);
    await loadAlerts();
    onAlertUpdated();
  };

  const uniqueAttackNames = Array.from(new Set(alerts.map((a) => a.attack_name)));

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Intrusion Alert Center</h1>
          <p className="mt-1 text-sm text-slate-400">
            Educational security alerts generated from DFA pattern recognitions. Filter by
            severity, attack class, or UTC date and mark alerts as reviewed.
          </p>
        </div>

        <button
          type="button"
          onClick={loadAlerts}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 self-start"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh Alerts
        </button>
      </div>

      {/* Filters */}
      <div className="cyber-panel rounded-xl p-4 flex flex-wrap items-center gap-3">
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-300">
          <Filter className="h-3.5 w-3.5 text-cyan-400" />
          Filters:
        </span>

        <select
          aria-label="Filter by severity"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200"
        >
          <option value="All">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        <select
          aria-label="Filter by attack type"
          value={attackName}
          onChange={(e) => setAttackName(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200"
        >
          <option value="All">All Attack Types</option>
          {uniqueAttackNames.map((name) => (
            <option key={name} value={name}>
              {name}
            </option>
          ))}
        </select>

        <input
          type="date"
          aria-label="Filter by date"
          value={dateFilter}
          onChange={(e) => setDateFilter(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200"
        />

        {(severity !== 'All' || attackName !== 'All' || dateFilter) && (
          <button
            type="button"
            onClick={() => {
              setSeverity('All');
              setAttackName('All');
              setDateFilter('');
            }}
            className="text-xs text-cyan-400 hover:text-cyan-300 ml-auto"
          >
            Clear Filters
          </button>
        )}
      </div>

      {/* Alerts Table */}
      <div className="cyber-panel rounded-xl overflow-hidden">
        {loading ? (
          <div className="p-8 text-center text-xs text-slate-400">Loading alerts...</div>
        ) : alerts.length === 0 ? (
          <div className="p-10 text-center text-xs text-slate-400">
            No alerts match the current filter criteria. Run a scan or adjust filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/90 text-slate-400 uppercase tracking-wider">
                <tr>
                  <th className="px-4 py-3">Alert ID</th>
                  <th className="px-4 py-3">Attack Name</th>
                  <th className="px-4 py-3">Signature</th>
                  <th className="px-4 py-3">Matched Sequence</th>
                  <th className="px-4 py-3">Start</th>
                  <th className="px-4 py-3">End</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {alerts.map((alert) => (
                  <tr key={alert.id} className="hover:bg-slate-900/40">
                    <td className="px-4 py-3 font-mono text-slate-300">ALT-{alert.id}</td>
                    <td className="px-4 py-3 font-semibold text-white">{alert.attack_name}</td>
                    <td className="px-4 py-3 font-mono text-emerald-300">{alert.pattern}</td>
                    <td className="px-4 py-3 font-mono text-slate-200">
                      {alert.matched_sequence}
                    </td>
                    <td className="px-4 py-3 font-mono text-cyan-300">{alert.start_pos}</td>
                    <td className="px-4 py-3 font-mono text-cyan-300">{alert.end_pos}</td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400">{alert.created_at}</td>
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                          alert.status === 'Reviewed'
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-amber-500/15 text-amber-300'
                        }`}
                      >
                        {alert.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => handleMarkReviewed(alert)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
                      >
                        <CheckCircle2 className="h-3 w-3 text-emerald-400" />
                        {alert.status === 'Reviewed' ? 'Reopen' : 'Mark Reviewed'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
