import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  GitBranch,
  Search,
  Sparkles,
} from 'lucide-react';
import { AlphabetLegend, DEFAULT_ALPHABET } from '../components/AlphabetLegend';
import { SeverityBadge } from '../components/SeverityBadge';
import { ApiError, nidsApi } from '../services/api';
import type { NavPage, ScanResponse } from '../types/nids';

interface IntrusionDetectionPageProps {
  lastScan: ScanResponse | null;
  onScanComplete: (result: ScanResponse) => void;
  onNavigate: (page: NavPage) => void;
}

const PRESET_SEQUENCES = [
  { label: 'Overlapping Chain', seq: 'F F F S E D' },
  { label: 'Brute Force', seq: 'F F F' },
  { label: 'Port Scanning', seq: 'P P P' },
  { label: 'Benign Traffic', seq: 'S D S D' },
  { label: 'Invalid Symbol Test', seq: 'F Y P' },
];

export const IntrusionDetectionPage: React.FC<IntrusionDetectionPageProps> = ({
  lastScan,
  onScanComplete,
  onNavigate,
}) => {
  const [sequenceInput, setSequenceInput] = useState<string>(
    lastScan ? lastScan.input_sequence.split('').join(' ') : 'F F F S E D'
  );
  const [scanResult, setScanResult] = useState<ScanResponse | null>(lastScan);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runDetection = async (seqOverride?: string) => {
    const seq = seqOverride ?? sequenceInput;
    setLoading(true);
    setError(null);
    try {
      const res = await nidsApi.detectSequence({ sequence: seq, source: 'manual' });
      setScanResult(res);
      onScanComplete(res);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError('Unable to reach backend detection engine.');
      }
    } finally {
      setLoading(false);
    }
  };

  const appendSymbol = (sym: string) => {
    setError(null);
    setSequenceInput((prev) => (prev.trim() ? `${prev.trim()} ${sym}` : sym));
  };

  // Highlight tokens involved in at least one match
  const matchedIndices = new Set<number>();
  if (scanResult) {
    for (const m of scanResult.matches) {
      for (let pos = m.start_pos; pos <= m.end_pos; pos += 1) {
        matchedIndices.add(pos);
      }
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Intrusion Detection Scanner</h1>
        <p className="mt-1 text-sm text-slate-400">
          Enter a network event sequence from Σ = {'{F, S, P, E, D, X}'} to scan using the
          combined Aho-Corasick DFA and inspect overlapping matches and state transitions.
        </p>
      </div>

      {/* Alphabet Panel */}
      <div className="cyber-panel rounded-xl p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">
            Configured Event Alphabet Σ (Click to Append)
          </h2>
          <span className="text-xs font-mono text-slate-400">|Σ| = 6 symbols</span>
        </div>
        <AlphabetLegend alphabet={DEFAULT_ALPHABET} onSymbolClick={appendSymbol} compact />
      </div>

      {/* Scanner Input Box */}
      <div className="cyber-panel rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label htmlFor="sequence-input" className="text-sm font-semibold text-white">
            Network Event Sequence Input
          </label>
          <div className="flex flex-wrap gap-1.5">
            {PRESET_SEQUENCES.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => {
                  setSequenceInput(preset.seq);
                  setError(null);
                }}
                className="px-2.5 py-1 rounded-md text-[11px] font-medium bg-slate-800/90 hover:bg-slate-700 text-slate-300 border border-slate-700 transition"
              >
                {preset.label}: <span className="font-mono text-cyan-300">{preset.seq}</span>
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-col sm:flex-row gap-3">
          <input
            id="sequence-input"
            type="text"
            value={sequenceInput}
            onChange={(e) => {
              setSequenceInput(e.target.value);
              setError(null);
            }}
            placeholder="Enter symbols such as F F F S E D"
            className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-4 py-3 font-mono text-base tracking-wider text-emerald-300 focus:border-emerald-500 focus:outline-none"
          />
          <button
            type="button"
            disabled={loading}
            onClick={() => runDetection()}
            className="inline-flex items-center justify-center gap-2 px-6 py-3 rounded-lg text-sm font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 transition disabled:opacity-60 shrink-0"
          >
            <Search className="h-4 w-4" />
            {loading ? 'Scanning...' : 'Scan Sequence'}
          </button>
        </div>

        {error && (
          <div
            role="alert"
            className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200 flex items-center gap-2.5"
          >
            <AlertTriangle className="h-4 w-4 text-rose-400 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Results */}
      {scanResult && (
        <div className="space-y-6">
          {/* Status Banner + Token Timeline */}
          <div className="cyber-panel rounded-xl p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                {scanResult.is_threat ? (
                  <AlertTriangle className="h-6 w-6 text-rose-400" />
                ) : (
                  <CheckCircle2 className="h-6 w-6 text-emerald-400" />
                )}
                <div>
                  <h2 className="text-base font-bold text-white">
                    {scanResult.is_threat
                      ? `Intrusion Detected — ${scanResult.threat_count} Pattern Match(es)`
                      : 'No Configured Attack Signature Detected'}
                  </h2>
                  <p className="text-xs text-slate-400">
                    Scan #{scanResult.scan_id} · {scanResult.event_count} event(s) ·{' '}
                    {scanResult.processing_time_ms.toFixed(4)} ms · Final state q
                    {scanResult.final_state}
                  </p>
                </div>
              </div>

              <button
                type="button"
                onClick={() => onNavigate('visualizer')}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/40 transition"
              >
                <GitBranch className="h-4 w-4" />
                Visualize DFA Execution Path
              </button>
            </div>

            {/* Position-indexed Token Strip */}
            <div>
              <p className="text-xs font-medium text-slate-400 mb-2">
                Event Position Map (1-based indexing — highlighted positions belong to detected
                attack patterns)
              </p>
              <div className="flex flex-wrap gap-2">
                {scanResult.input_sequence.split('').map((sym, idx) => {
                  const pos = idx + 1;
                  const isMatched = matchedIndices.has(pos);
                  return (
                    <div
                      key={pos}
                      className={`flex flex-col items-center rounded-lg border px-3 py-1.5 min-w-[44px] ${
                        isMatched
                          ? 'border-rose-500/60 bg-rose-500/15 text-rose-200'
                          : 'border-slate-700 bg-slate-900/80 text-slate-300'
                      }`}
                    >
                      <span className="font-mono text-sm font-bold">{sym}</span>
                      <span className="text-[10px] font-mono text-slate-400">pos {pos}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Detected Matches Breakdown */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="cyber-panel rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">
                  Detected Attack Patterns & Overlapping Positions
                </h3>
                <Sparkles className="h-4 w-4 text-emerald-400" />
              </div>

              {scanResult.matches.length > 0 ? (
                <div className="space-y-2.5">
                  {scanResult.matches.map((match, idx) => (
                    <div
                      key={`${match.attack_name}-${match.start_pos}-${idx}`}
                      className="rounded-lg border border-slate-800 bg-slate-900/75 p-3.5 flex items-start justify-between gap-3"
                    >
                      <div className="space-y-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-sm font-semibold text-white">
                            {idx + 1}. {match.attack_name}
                          </span>
                          <span className="font-mono text-xs px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                            {match.pattern}
                          </span>
                          {match.via_failure_propagation && (
                            <span className="text-[10px] px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                              Failure Output Propagation
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-slate-400">
                          Matched slice{' '}
                          <span className="font-mono text-slate-200">
                            "{match.matched_sequence}"
                          </span>{' '}
                          at positions{' '}
                          <strong className="text-cyan-300">
                            {match.start_pos}–{match.end_pos}
                          </strong>{' '}
                          (recognized at accepting state{' '}
                          <span className="font-mono text-emerald-300">
                            q{match.matched_at_state}
                          </span>
                          )
                        </p>
                      </div>
                      <SeverityBadge severity={match.severity} />
                    </div>
                  ))}
                </div>
              ) : (
                <div className="py-10 text-center text-xs text-slate-400 border border-dashed border-slate-800 rounded-lg">
                  Zero matches found. The DFA traversed safely without emitting any signature.
                </div>
              )}
            </div>

            {/* Step-by-Step DFA State Transition Table */}
            <div className="cyber-panel rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">
                  Why Classified: DFA State Transition Trace
                </h3>
                <Cpu className="h-4 w-4 text-cyan-400" />
              </div>
              <div className="max-h-80 overflow-y-auto rounded-lg border border-slate-800">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-900/90 text-slate-400 sticky top-0">
                    <tr>
                      <th className="px-3 py-2">Pos</th>
                      <th className="px-3 py-2">Event</th>
                      <th className="px-3 py-2">Transition</th>
                      <th className="px-3 py-2">Edge Type</th>
                      <th className="px-3 py-2">Output(q)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {scanResult.transition_trace.map((step) => (
                      <tr key={step.step_index} className="hover:bg-slate-900/50">
                        <td className="px-3 py-2 font-mono text-slate-400">{step.step_index}</td>
                        <td className="px-3 py-2">
                          <span className="font-mono font-bold text-cyan-300">{step.symbol}</span>{' '}
                          <span className="text-slate-400">({step.event_name})</span>
                        </td>
                        <td className="px-3 py-2 font-mono text-slate-200">
                          δ(q{step.from_state}, {step.symbol}) → q{step.to_state}
                        </td>
                        <td className="px-3 py-2">
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${
                              step.is_trie_edge
                                ? 'bg-emerald-500/15 text-emerald-300'
                                : 'bg-amber-500/15 text-amber-300'
                            }`}
                          >
                            {step.is_trie_edge ? 'Trie' : 'DFA Fallback'}
                          </span>
                        </td>
                        <td className="px-3 py-2">
                          {step.emitted_matches.length > 0 ? (
                            <span className="text-rose-300 font-medium">
                              {step.emitted_matches.join(', ')}
                            </span>
                          ) : (
                            <span className="text-slate-500">∅</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
