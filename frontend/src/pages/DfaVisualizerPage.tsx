import React, { useEffect, useMemo, useState } from 'react';
import {
  Background,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  GitBranch,
  Pause,
  Play,
  RotateCcw,
  StepBack,
  StepForward,
} from 'lucide-react';
import { ApiError, nidsApi } from '../services/api';
import type { AutomatonData, ScanResponse } from '../types/nids';

interface DfaVisualizerPageProps {
  automaton: AutomatonData | null;
  lastScan: ScanResponse | null;
  onScanComplete: (result: ScanResponse) => void;
  onRefreshAutomaton: () => Promise<void>;
}

export const DfaVisualizerPage: React.FC<DfaVisualizerPageProps> = ({
  automaton,
  lastScan,
  onScanComplete,
  onRefreshAutomaton,
}) => {
  const [showFailureLinks, setShowFailureLinks] = useState(true);
  const [showDfaFallbacks, setShowDfaFallbacks] = useState(false);
  const [viewMode, setViewMode] = useState<'scan' | 'complete'>('scan');

  const [seqInput, setSeqInput] = useState(
    lastScan ? lastScan.input_sequence.split('').join(' ') : 'F F F S E D'
  );
  const [activeScan, setActiveScan] = useState<ScanResponse | null>(lastScan);
  const [stepIdx, setStepIdx] = useState<number>(0); // 0 = initial q0, 1..N = step index
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [speedMs, setSpeedMs] = useState<number>(800);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    if (!automaton) {
      onRefreshAutomaton();
    }
  }, [automaton, onRefreshAutomaton]);

  useEffect(() => {
    if (lastScan) {
      setActiveScan(lastScan);
      setSeqInput(lastScan.input_sequence.split('').join(' '));
      setStepIdx(lastScan.transition_trace.length);
    }
  }, [lastScan]);

  useEffect(() => {
    if (!isPlaying || !activeScan) return;
    if (stepIdx >= activeScan.transition_trace.length) {
      setIsPlaying(false);
      return;
    }
    const timer = window.setTimeout(() => {
      setStepIdx((prev) => Math.min(activeScan.transition_trace.length, prev + 1));
    }, speedMs);
    return () => window.clearTimeout(timer);
  }, [isPlaying, stepIdx, activeScan, speedMs]);

  const handleAnimateScan = async () => {
    setRunning(true);
    setError(null);
    setIsPlaying(false);
    try {
      const res = await nidsApi.detectSequence({ sequence: seqInput, source: 'visualizer' });
      setActiveScan(res);
      onScanComplete(res);
      setViewMode('scan');
      setStepIdx(0);
      setIsPlaying(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Scan failed.');
    } finally {
      setRunning(false);
    }
  };

  // Determine current active state and visited states/edges up to stepIdx
  const { currentStateId, visitedStatesSet, traversedEdgeKeys, currentStep } = useMemo(() => {
    if (viewMode === 'complete' || !activeScan || activeScan.transition_trace.length === 0) {
      return {
        currentStateId: 0,
        visitedStatesSet: new Set<number>(),
        traversedEdgeKeys: new Set<string>(),
        currentStep: null,
      };
    }

    const clamped = Math.max(0, Math.min(stepIdx, activeScan.transition_trace.length));
    const visited = new Set<number>([0]);
    const edgeKeys = new Set<string>();
    for (let i = 0; i < clamped; i += 1) {
      const st = activeScan.transition_trace[i];
      visited.add(st.to_state);
      edgeKeys.add(`${st.from_state}->${st.to_state}:${st.symbol}`);
    }
    const curStep = clamped > 0 ? activeScan.transition_trace[clamped - 1] : null;
    const curState = curStep ? curStep.to_state : 0;

    return {
      currentStateId: curState,
      visitedStatesSet: visited,
      traversedEdgeKeys: edgeKeys,
      currentStep: curStep,
    };
  }, [viewMode, activeScan, stepIdx]);

  // Compute layered React Flow nodes & edges directly from backend automaton data
  const { nodes, edges } = useMemo(() => {
    if (!automaton) return { nodes: [] as Node[], edges: [] as Edge[] };

    const byDepth = new Map<number, typeof automaton.states>();
    for (const s of automaton.states) {
      const group = byDepth.get(s.depth) || [];
      group.push(s);
      byDepth.set(s.depth, group);
    }

    const flowNodes: Node[] = [];
    for (const [depth, group] of Array.from(byDepth.entries()).sort((a, b) => a[0] - b[0])) {
      const totalHeight = (group.length - 1) * 130;
      group.forEach((state, idx) => {
        const y = idx * 130 - totalHeight / 2 + 220;
        const x = depth * 230 + 60;

        const isCurrent = viewMode === 'scan' && activeScan && state.id === currentStateId;
        const isVisited = viewMode === 'scan' && visitedStatesSet.has(state.id);

        let border = '1px solid #334155';
        let background = '#0f172a';
        let boxShadow = 'none';

        if (state.is_initial) {
          border = '2px solid #06b6d4';
          background = '#082f49';
        }
        if (state.is_accepting) {
          border = '3px double #f43f5e';
          background = '#2a0f1c';
        }
        if (isVisited && !isCurrent) {
          border = state.is_accepting ? '3px double #fb7185' : '2px solid #10b981';
          boxShadow = '0 0 12px rgba(16, 185, 129, 0.28)';
        }
        if (isCurrent) {
          border = '3px solid #34d399';
          background = '#064e3b';
          boxShadow = '0 0 22px rgba(52, 211, 153, 0.7)';
        }

        const outputsLabel =
          state.output.length > 0
            ? state.output.map((o) => o.pattern).join(', ')
            : '';

        flowNodes.push({
          id: String(state.id),
          position: { x, y },
          data: {
            label: (
              <div className="text-center px-1">
                <div className="flex items-center justify-center gap-1">
                  <span className="font-mono font-bold text-sm text-white">
                    {state.label}
                  </span>
                  {state.is_initial && (
                    <span className="text-[9px] px-1 rounded bg-cyan-500/25 text-cyan-200">
                      q₀
                    </span>
                  )}
                  {state.is_accepting && (
                    <span className="text-[9px] px-1 rounded bg-rose-500/25 text-rose-200">
                      F
                    </span>
                  )}
                </div>
                <div className="font-mono text-[10px] text-slate-300 mt-0.5">
                  {state.prefix ? `"${state.prefix}"` : 'ε (root)'}
                </div>
                {outputsLabel && (
                  <div className="mt-1 text-[9px] font-mono font-semibold text-rose-300 bg-rose-500/15 rounded px-1 py-0.5">
                    Out: {outputsLabel}
                  </div>
                )}
              </div>
            ),
          },
          style: {
            border,
            background,
            boxShadow,
            borderRadius: '14px',
            width: 145,
            padding: '8px',
            color: '#f8fafc',
          },
        });
      });
    }

    const flowEdges: Edge[] = [];

    // 1. Trie edges
    for (const e of automaton.trie_edges) {
      const sym = e.symbol || '';
      const isTraversed = traversedEdgeKeys.has(`${e.source}->${e.target}:${sym}`);
      const isCurrentEdge =
        currentStep &&
        currentStep.from_state === e.source &&
        currentStep.to_state === e.target &&
        currentStep.symbol === sym;

      flowEdges.push({
        id: `trie-${e.source}-${e.target}-${sym}`,
        source: String(e.source),
        target: String(e.target),
        label: sym,
        animated: Boolean(isCurrentEdge),
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isCurrentEdge ? '#34d399' : isTraversed ? '#10b981' : '#38bdf8',
        },
        style: {
          stroke: isCurrentEdge ? '#34d399' : isTraversed ? '#10b981' : '#38bdf8',
          strokeWidth: isCurrentEdge ? 3.2 : isTraversed ? 2.4 : 1.6,
        },
        labelStyle: {
          fill: '#e2e8f0',
          fontWeight: 700,
          fontFamily: 'monospace',
          fontSize: 12,
        },
        labelBgStyle: {
          fill: '#0f172a',
          fillOpacity: 0.9,
        },
      });
    }

    // 2. Failure links (optional toggle)
    if (showFailureLinks) {
      for (const e of automaton.failure_edges) {
        if (e.source === 0) continue;
        flowEdges.push({
          id: `fail-${e.source}-${e.target}`,
          source: String(e.source),
          target: String(e.target),
          label: 'fail',
          markerEnd: { type: MarkerType.ArrowClosed, color: '#f59e0b' },
          style: {
            stroke: '#f59e0b',
            strokeWidth: 1.2,
            strokeDasharray: '5 5',
            opacity: 0.65,
          },
          labelStyle: {
            fill: '#fbbf24',
            fontSize: 10,
            fontFamily: 'monospace',
          },
          labelBgStyle: { fill: '#0b1220', fillOpacity: 0.85 },
        });
      }
    }

    // 3. Complete DFA fallback transitions (optional or active step fallback)
    const fallbackGroups = new Map<string, string[]>();
    for (const e of automaton.dfa_edges) {
      if (e.kind !== 'fallback') continue;
      // Avoid self-loops on q0 cluttering unless explicitly requested
      if (!showDfaFallbacks && !(currentStep && currentStep.from_state === e.source && currentStep.to_state === e.target && currentStep.symbol === e.symbol)) {
        continue;
      }
      if (!showDfaFallbacks && e.source === 0 && e.target === 0) continue;
      const key = `${e.source}->${e.target}`;
      const list = fallbackGroups.get(key) || [];
      if (e.symbol) list.push(e.symbol);
      fallbackGroups.set(key, list);
    }

    for (const [key, syms] of fallbackGroups.entries()) {
      const [srcStr, tgtStr] = key.split('->');
      const src = Number(srcStr);
      const tgt = Number(tgtStr);
      const isCurrentFallback =
        currentStep &&
        !currentStep.is_trie_edge &&
        currentStep.from_state === src &&
        currentStep.to_state === tgt;

      flowEdges.push({
        id: `dfa-fallback-${src}-${tgt}`,
        source: srcStr,
        target: tgtStr,
        label: syms.join(','),
        animated: Boolean(isCurrentFallback),
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isCurrentFallback ? '#34d399' : '#64748b',
        },
        style: {
          stroke: isCurrentFallback ? '#34d399' : '#64748b',
          strokeWidth: isCurrentFallback ? 2.8 : 1,
          strokeDasharray: '3 3',
          opacity: isCurrentFallback ? 1 : 0.45,
        },
        labelStyle: {
          fill: isCurrentFallback ? '#6ee7b7' : '#94a3b8',
          fontSize: 10,
          fontFamily: 'monospace',
        },
        labelBgStyle: { fill: '#0f172a', fillOpacity: 0.85 },
      });
    }

    return { nodes: flowNodes, edges: flowEdges };
  }, [
    automaton,
    viewMode,
    activeScan,
    currentStateId,
    visitedStatesSet,
    traversedEdgeKeys,
    currentStep,
    showFailureLinks,
    showDfaFallbacks,
  ]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">
            Combined DFA State Transition Visualizer
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Live interactive graph generated directly from backend automaton{' '}
            <span className="font-mono text-cyan-300">
              {automaton?.formal_model.tuple || 'M = (Q, Σ, δ, q0, F)'}
            </span>
            .
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setViewMode('scan')}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition ${
              viewMode === 'scan'
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                : 'bg-slate-900 text-slate-400 border-slate-700'
            }`}
          >
            Scan Path Animation
          </button>
          <button
            type="button"
            onClick={() => {
              setIsPlaying(false);
              setViewMode('complete');
            }}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition ${
              viewMode === 'complete'
                ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40'
                : 'bg-slate-900 text-slate-400 border-slate-700'
            }`}
          >
            Complete Combined Automaton
          </button>
        </div>
      </div>

      {/* Scan & Animation Controls */}
      <div className="cyber-panel rounded-xl p-4 space-y-4">
        <div className="flex flex-col lg:flex-row gap-3 lg:items-center">
          <div className="flex-1 flex gap-2">
            <input
              type="text"
              value={seqInput}
              onChange={(e) => setSeqInput(e.target.value)}
              placeholder="Sequence to animate (e.g. F F F S E D)"
              className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 font-mono text-sm text-emerald-300 focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="button"
              disabled={running}
              onClick={handleAnimateScan}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 transition disabled:opacity-60"
            >
              <GitBranch className="h-3.5 w-3.5" />
              {running ? 'Scanning...' : 'Scan & Animate'}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer px-2.5 py-1.5 rounded-lg border border-slate-800 bg-slate-900/70">
              <input
                type="checkbox"
                checked={showFailureLinks}
                onChange={(e) => setShowFailureLinks(e.target.checked)}
                className="accent-amber-400"
              />
              Failure Links
            </label>
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer px-2.5 py-1.5 rounded-lg border border-slate-800 bg-slate-900/70">
              <input
                type="checkbox"
                checked={showDfaFallbacks}
                onChange={(e) => setShowDfaFallbacks(e.target.checked)}
                className="accent-cyan-400"
              />
              All δ Fallbacks
            </label>
          </div>
        </div>

        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}

        {/* Playback Toolbar */}
        {activeScan && viewMode === 'scan' && (
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2 border-t border-slate-800">
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setStepIdx(0);
                }}
                className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200"
                title="Reset to q0"
              >
                <RotateCcw className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setStepIdx((p) => Math.max(0, p - 1));
                }}
                className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200"
                title="Previous Step"
              >
                <StepBack className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={() => {
                  if (stepIdx >= activeScan.transition_trace.length) setStepIdx(0);
                  setIsPlaying((p) => !p);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold"
              >
                {isPlaying ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                {isPlaying ? 'Pause' : 'Play'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setStepIdx((p) => Math.min(activeScan.transition_trace.length, p + 1));
                }}
                className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200"
                title="Next Step"
              >
                <StepForward className="h-4 w-4" />
              </button>
              <select
                value={speedMs}
                onChange={(e) => setSpeedMs(Number(e.target.value))}
                className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-slate-300"
              >
                <option value={1200}>Slow (1.2s)</option>
                <option value={800}>Normal (0.8s)</option>
                <option value={350}>Fast (0.35s)</option>
              </select>
            </div>

            <div className="text-xs text-slate-300 flex flex-wrap items-center gap-3">
              <span>
                Step{' '}
                <strong className="font-mono text-cyan-300">
                  {stepIdx}/{activeScan.transition_trace.length}
                </strong>
              </span>
              <span>
                Active State:{' '}
                <strong className="font-mono text-emerald-300">q{currentStateId}</strong>
              </span>
              {currentStep && (
                <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-200">
                  δ(q{currentStep.from_state}, {currentStep.symbol}) → q{currentStep.to_state}
                  {currentStep.emitted_matches.length > 0 && (
                    <span className="ml-2 text-rose-300 font-semibold">
                      ★ {currentStep.emitted_matches.join(', ')}
                    </span>
                  )}
                </span>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Legend */}
      <div className="flex flex-wrap items-center gap-4 text-xs text-slate-300 px-1">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-3 w-3 rounded border-2 border-cyan-400 bg-sky-950" />
          Initial State (q₀)
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-3 w-3 rounded border border-slate-600 bg-slate-900" />
          Normal State
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-3 w-3 rounded border-2 border-rose-500 bg-rose-950" />
          Accepting State (F)
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-3 w-3 rounded border-2 border-emerald-400 bg-emerald-900" />
          Current Active State
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-5 border-t-2 border-sky-400" />
          Trie Edge
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-5 border-t-2 border-dashed border-amber-400" />
          Failure Link
        </span>
      </div>

      {/* React Flow Canvas */}
      <div className="cyber-panel rounded-xl overflow-hidden h-[520px] w-full">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          minZoom={0.25}
          maxZoom={1.8}
          proOptions={{ hideAttribution: true }}
        >
          <Background color="#1e293b" gap={20} />
          <Controls className="!bg-slate-900 !border-slate-700 !text-slate-200" />
          <MiniMap
            nodeColor={(n) => {
              const id = Number(n.id);
              if (id === currentStateId && viewMode === 'scan') return '#34d399';
              const st = automaton?.states.find((s) => s.id === id);
              if (st?.is_accepting) return '#f43f5e';
              if (st?.is_initial) return '#06b6d4';
              return '#334155';
            }}
            maskColor="rgba(6, 11, 20, 0.8)"
            className="!bg-slate-950 !border-slate-800"
          />
        </ReactFlow>
      </div>

      {/* Complete Deterministic Transition Matrix δ: Q × Σ → Q */}
      {automaton && (
        <div className="cyber-panel rounded-xl p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-white">
                Deterministic Transition Function δ: Q × Σ → Q
              </h2>
              <p className="text-xs text-slate-400">
                {automaton.metrics.state_count} states ×{' '}
                {automaton.formal_model.alphabet.length} symbols ={' '}
                {automaton.metrics.transition_count} O(1) transitions (built in{' '}
                {automaton.metrics.construction_time_ms} ms)
              </p>
            </div>
          </div>

          <div className="overflow-x-auto rounded-lg border border-slate-800">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-900 text-slate-400 font-mono">
                <tr>
                  <th className="px-3 py-2">State</th>
                  <th className="px-3 py-2">Prefix</th>
                  <th className="px-3 py-2">fail(q)</th>
                  {automaton.formal_model.alphabet.map((sym) => (
                    <th key={sym} className="px-3 py-2 text-center text-cyan-300">
                      δ(q, {sym})
                    </th>
                  ))}
                  <th className="px-3 py-2">Output(q)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 font-mono">
                {automaton.states.map((st) => {
                  const row = automaton.transition_table[String(st.id)] || {};
                  return (
                    <tr
                      key={st.id}
                      className={`${
                        viewMode === 'scan' && st.id === currentStateId
                          ? 'bg-emerald-500/15'
                          : 'hover:bg-slate-900/50'
                      }`}
                    >
                      <td className="px-3 py-2 font-bold text-white">
                        {st.label}
                        {st.is_initial && <span className="ml-1 text-cyan-400">(q₀)</span>}
                        {st.is_accepting && <span className="ml-1 text-rose-400">*</span>}
                      </td>
                      <td className="px-3 py-2 text-slate-300">{st.prefix || 'ε'}</td>
                      <td className="px-3 py-2 text-amber-300">q{st.failure_state}</td>
                      {automaton.formal_model.alphabet.map((sym) => (
                        <td key={sym} className="px-3 py-2 text-center text-slate-200">
                          q{row[sym]}
                        </td>
                      ))}
                      <td className="px-3 py-2 font-sans text-rose-300">
                        {st.output.length > 0
                          ? st.output.map((o) => `${o.name} (${o.pattern})`).join(', ')
                          : '∅'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
