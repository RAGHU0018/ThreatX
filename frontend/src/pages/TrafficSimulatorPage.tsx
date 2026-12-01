import React, { useState } from 'react';
import {
  AlertCircle,
  GitBranch,
  Play,
  Radio,
  ShieldAlert,
  Shuffle,
  StepForward,
} from 'lucide-react';
import { AlphabetLegend, DEFAULT_ALPHABET } from '../components/AlphabetLegend';
import { SeverityBadge } from '../components/SeverityBadge';
import { ApiError, nidsApi } from '../services/api';
import type { NavPage, ScanResponse, SimulationResponse } from '../types/nids';

interface TrafficSimulatorPageProps {
  onScanComplete: (result: ScanResponse) => void;
  onNavigate: (page: NavPage) => void;
}

const SCENARIO_LIST = [
  { id: 'normal_login', label: '1. Normal Login Activity', tag: 'Safe' },
  { id: 'brute_force', label: '2. Brute Force Attack', tag: 'FFF' },
  { id: 'port_scanning', label: '3. Port Scanning', tag: 'PPP' },
  { id: 'suspicious_login', label: '4. Suspicious Login', tag: 'FFS' },
  { id: 'privilege_escalation', label: '5. Privilege Escalation', tag: 'SE' },
  { id: 'data_exfiltration', label: '6. Data Exfiltration', tag: 'ED' },
  { id: 'overlapping_attacks', label: '7. Multiple Overlapping Attacks', tag: 'FFFSED' },
];

export const TrafficSimulatorPage: React.FC<TrafficSimulatorPageProps> = ({
  onScanComplete,
  onNavigate,
}) => {
  const [selectedMode, setSelectedMode] = useState<string>('overlapping_attacks');
  const [customSequence, setCustomSequence] = useState<string>('F F F S E D');
  const [simData, setSimData] = useState<SimulationResponse | null>(null);
  const [scanResult, setScanResult] = useState<ScanResponse | null>(null);
  const [stepCursor, setStepCursor] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const runSimulation = async (mode: string, autoScan: boolean) => {
    setLoading(true);
    setError(null);
    try {
      const res = await nidsApi.simulateTraffic({ mode, length: 14, auto_scan: autoScan });
      setSimData(res);
      setCustomSequence(res.spaced_sequence);
      setStepCursor(autoScan ? res.event_count : 0);
      if (res.scan_result) {
        setScanResult(res.scan_result);
        onScanComplete(res.scan_result);
      } else {
        setScanResult(null);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to generate simulated traffic.');
    } finally {
      setLoading(false);
    }
  };

  const scanCurrentSequence = async (seqToScan: string, label: string) => {
    setLoading(true);
    setError(null);
    try {
      const result = await nidsApi.detectSequence({
        sequence: seqToScan,
        source: 'simulated',
        scenario_name: label,
      });
      setScanResult(result);
      setStepCursor(result.event_count);
      onScanComplete(result);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Scan failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleStepNext = async () => {
    const tokens = customSequence.replace(/\s+/g, '');
    if (!tokens) {
      setError('Enter or generate a simulated sequence before stepping.');
      return;
    }
    const nextCursor = Math.min(tokens.length, stepCursor + 1);
    setStepCursor(nextCursor);
    const prefix = tokens.slice(0, nextCursor);
    await scanCurrentSequence(prefix, `Step ${nextCursor}/${tokens.length} (Simulated)`);
  };

  const appendSymbol = (sym: string) => {
    setError(null);
    setCustomSequence((prev) => (prev.trim() ? `${prev.trim()} ${sym}` : sym));
    setStepCursor(0);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-bold text-white">Network Traffic Simulator</h1>
            <span className="px-2.5 py-0.5 rounded-full text-xs font-bold uppercase tracking-wider bg-amber-500/15 text-amber-300 border border-amber-500/40">
              Simulated Traffic Only
            </span>
          </div>
          <p className="mt-1 text-sm text-slate-400">
            Generate controlled, educational network event sequences or build custom event streams
            to test the combined DFA individually or as a complete sequence.
          </p>
        </div>
      </div>

      {/* Educational Disclaimer */}
      <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 flex items-center gap-2.5">
        <Radio className="h-4 w-4 text-amber-400 shrink-0" />
        <span>
          <strong>SIMULATED EVENT GENERATOR:</strong> All network events below are synthetic
          symbols from Σ = {'{F, S, P, E, D, X}'} for educational demonstration. No live packet
          capture or external network scanning is performed.
        </span>
      </div>

      {/* Scenario Picker + Random Generators */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 cyber-panel rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-white">Predefined Attack Scenarios</h2>
          <div className="space-y-2">
            {SCENARIO_LIST.map((sc) => (
              <button
                key={sc.id}
                type="button"
                onClick={() => {
                  setSelectedMode(sc.id);
                  runSimulation(sc.id, true);
                }}
                className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-lg border text-left text-xs font-medium transition ${
                  selectedMode === sc.id
                    ? 'border-emerald-500/50 bg-emerald-500/10 text-emerald-200'
                    : 'border-slate-800 bg-slate-900/60 text-slate-300 hover:border-slate-700'
                }`}
              >
                <span>{sc.label}</span>
                <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-slate-800 text-cyan-300">
                  {sc.tag}
                </span>
              </button>
            ))}
          </div>

          <div className="pt-2 border-t border-slate-800 grid grid-cols-2 gap-2.5">
            <button
              type="button"
              disabled={loading}
              onClick={() => {
                setSelectedMode('random_normal');
                runSimulation('random_normal', true);
              }}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 transition"
            >
              <Shuffle className="h-3.5 w-3.5" />
              Random Normal
            </button>
            <button
              type="button"
              disabled={loading}
              onClick={() => {
                setSelectedMode('random_suspicious');
                runSimulation('random_suspicious', true);
              }}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 transition"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              Random Suspicious
            </button>
          </div>
        </div>

        {/* Custom Sequence Builder & Controls */}
        <div className="lg:col-span-7 cyber-panel rounded-xl p-5 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-white">
              Simulated Event Sequence Builder
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Click event symbols to append, or edit the sequence manually, then process all at
              once or step-by-step.
            </p>
          </div>

          <AlphabetLegend alphabet={DEFAULT_ALPHABET} onSymbolClick={appendSymbol} />

          <div className="space-y-2">
            <label className="block text-xs font-medium text-slate-300">
              Current Simulated Sequence
            </label>
            <input
              type="text"
              value={customSequence}
              onChange={(e) => {
                setCustomSequence(e.target.value);
                setStepCursor(0);
              }}
              placeholder="e.g. F F F S E D"
              className="w-full rounded-lg border border-slate-700 bg-slate-950/90 px-3.5 py-2.5 font-mono text-sm text-emerald-300 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300 flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              disabled={loading}
              onClick={() => scanCurrentSequence(customSequence, 'Simulated Custom Sequence')}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 transition disabled:opacity-60"
            >
              <Play className="h-3.5 w-3.5" />
              Process Complete Sequence
            </button>

            <button
              type="button"
              disabled={loading}
              onClick={handleStepNext}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 transition disabled:opacity-60"
            >
              <StepForward className="h-3.5 w-3.5" />
              Process Next Event ({stepCursor}/
              {customSequence.replace(/\s+/g, '').length || 0})
            </button>

            <button
              type="button"
              onClick={() => {
                setCustomSequence('');
                setScanResult(null);
                setSimData(null);
                setStepCursor(0);
                setError(null);
              }}
              className="px-3 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-300 transition"
            >
              Clear
            </button>

            {scanResult && (
              <button
                type="button"
                onClick={() => onNavigate('visualizer')}
                className="ml-auto inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-emerald-300 border border-emerald-500/30 transition"
              >
                <GitBranch className="h-3.5 w-3.5" />
                Animate in DFA Visualizer
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Chronological Event Log & Detection Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="cyber-panel rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-white">
              Chronological Simulated Event Log
            </h2>
            <span className="text-[11px] font-mono text-amber-300">SIMULATED STREAM</span>
          </div>
          {simData && simData.event_log.length > 0 ? (
            <div className="max-h-72 overflow-y-auto space-y-2 pr-1">
              {simData.event_log.map((ev) => (
                <div
                  key={ev.position}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2 text-xs"
                >
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono text-slate-500 w-6">#{ev.position}</span>
                    <span className="font-mono font-bold px-2 py-0.5 rounded bg-slate-800 text-cyan-300">
                      {ev.symbol}
                    </span>
                    <span className="text-slate-200">{ev.event_name}</span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">
                    {ev.timestamp.split('T')[1]}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div className="py-12 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-lg">
              Select a scenario or click Random Normal / Random Suspicious to generate a
              simulated event log.
            </div>
          )}
        </div>

        <div className="cyber-panel rounded-xl p-5">
          <h2 className="text-sm font-semibold text-white mb-3">
            Simulated Scan Outcome
          </h2>
          {scanResult ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/70 px-3.5 py-2.5">
                <span className="text-xs text-slate-300">
                  Processed <strong className="text-white">{scanResult.event_count}</strong>{' '}
                  event(s) in{' '}
                  <strong className="text-cyan-300">
                    {scanResult.processing_time_ms.toFixed(4)} ms
                  </strong>
                </span>
                <span
                  className={`px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
                    scanResult.is_threat
                      ? 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                      : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                  }`}
                >
                  {scanResult.is_threat
                    ? `${scanResult.threat_count} Threat(s) Detected`
                    : 'Safe Sequence'}
                </span>
              </div>

              {scanResult.matches.length > 0 ? (
                <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
                  {scanResult.matches.map((m, i) => (
                    <div
                      key={`${m.attack_name}-${m.start_pos}-${i}`}
                      className="flex items-center justify-between rounded-lg border border-rose-500/25 bg-rose-500/5 px-3 py-2 text-xs"
                    >
                      <div>
                        <span className="font-semibold text-white">{m.attack_name}</span>
                        <span className="ml-2 font-mono text-emerald-300">{m.pattern}</span>
                        <p className="text-slate-400 mt-0.5">
                          Positions {m.start_pos}–{m.end_pos} · Accepting state q
                          {m.matched_at_state}
                        </p>
                      </div>
                      <SeverityBadge severity={m.severity} />
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-emerald-300 py-6 text-center border border-emerald-500/20 bg-emerald-500/5 rounded-lg">
                  No configured attack signatures matched in this simulated sequence.
                </p>
              )}
            </div>
          ) : (
            <div className="py-12 text-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-lg">
              Run a simulation or step through events to see real-time DFA detections.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
