import React, { useEffect, useState } from 'react';
import { Download, Eye, X } from 'lucide-react';
import { nidsApi } from '../services/api';
import type { ScanHistoryItem } from '../types/nids';

export const ScanHistoryPage: React.FC = () => {
  const [scans, setScans] = useState<ScanHistoryItem[]>([]);
  const [selectedScan, setSelectedScan] = useState<ScanHistoryItem | null>(null);
  const [loading, setLoading] = useState(false);

  const loadScans = async () => {
    setLoading(true);
    try {
      const res = await nidsApi.getScans(200);
      setScans(res.scans);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadScans();
  }, []);

  const inspectScan = async (scanId: number) => {
    const res = await nidsApi.getScanById(scanId);
    setSelectedScan(res.scan);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Scan History & Reports</h1>
          <p className="mt-1 text-sm text-slate-400">
            All processed event sequences, matched attack patterns, and execution metrics stored
            in SQLite.
          </p>
        </div>

        <a
          href={nidsApi.getCsvExportUrl()}
          download="nids_scan_report.csv"
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 transition self-start"
        >
          <Download className="h-3.5 w-3.5" />
          Export CSV Report
        </a>
      </div>

      <div className="cyber-panel rounded-xl overflow-hidden">
        {loading ? (
          <div className="p-8 text-center text-xs text-slate-400">Loading scan history...</div>
        ) : scans.length === 0 ? (
          <div className="p-10 text-center text-xs text-slate-400">
            No scans persisted yet. Run a scan in Intrusion Detection or Traffic Simulator.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-900/90 text-slate-400 uppercase tracking-wider">
                <tr>
                  <th className="px-4 py-3">Scan ID</th>
                  <th className="px-4 py-3">Scan Input</th>
                  <th className="px-4 py-3">Events</th>
                  <th className="px-4 py-3">Result</th>
                  <th className="px-4 py-3">Detected Patterns</th>
                  <th className="px-4 py-3">Processing Time</th>
                  <th className="px-4 py-3">Timestamp (UTC)</th>
                  <th className="px-4 py-3 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {scans.map((scan) => (
                  <tr key={scan.id} className="hover:bg-slate-900/40">
                    <td className="px-4 py-3 font-mono text-slate-300">#{scan.id}</td>
                    <td className="px-4 py-3 font-mono text-emerald-300">
                      {scan.input_sequence.split('').join(' ')}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">{scan.event_count}</td>
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                          scan.is_threat
                            ? 'bg-rose-500/15 text-rose-300'
                            : 'bg-emerald-500/15 text-emerald-300'
                        }`}
                      >
                        {scan.is_threat ? `${scan.threat_count} Match(es)` : 'Safe'}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      {scan.detected_patterns.length > 0
                        ? scan.detected_patterns
                            .map(
                              (m) =>
                                `${m.attack_name} (${m.pattern} @ ${m.start_pos}-${m.end_pos})`
                            )
                            .join(', ')
                        : 'None'}
                    </td>
                    <td className="px-4 py-3 font-mono text-cyan-300">
                      {scan.processing_time_ms.toFixed(4)} ms
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400">{scan.created_at}</td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => inspectScan(scan.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300"
                      >
                        <Eye className="h-3.5 w-3.5" />
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Detail Modal */}
      {selectedScan && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="cyber-panel rounded-2xl max-w-2xl w-full p-5 space-y-4 max-h-[85vh] overflow-y-auto">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-bold text-white">
                Scan #{selectedScan.id} — DFA Execution Trace
              </h3>
              <button
                type="button"
                onClick={() => setSelectedScan(null)}
                className="p-1.5 rounded-lg bg-slate-800 text-slate-300 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="text-xs text-slate-400">
              Input:{' '}
              <span className="font-mono text-emerald-300">
                {selectedScan.input_sequence.split('').join(' ')}
              </span>{' '}
              · {selectedScan.processing_time_ms.toFixed(4)} ms
            </p>
            <div className="rounded-lg border border-slate-800 overflow-hidden">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-900 text-slate-400">
                  <tr>
                    <th className="px-3 py-2">#</th>
                    <th className="px-3 py-2">Symbol</th>
                    <th className="px-3 py-2">Transition</th>
                    <th className="px-3 py-2">Output(q)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800 font-mono">
                  {(selectedScan.transition_trace || []).map((st) => (
                    <tr key={st.step_index}>
                      <td className="px-3 py-2 text-slate-400">{st.step_index}</td>
                      <td className="px-3 py-2 text-cyan-300">{st.symbol}</td>
                      <td className="px-3 py-2 text-slate-200">
                        δ(q{st.from_state}, {st.symbol}) → q{st.to_state}
                      </td>
                      <td className="px-3 py-2 font-sans text-rose-300">
                        {st.emitted_matches.length > 0 ? st.emitted_matches.join(', ') : '∅'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
