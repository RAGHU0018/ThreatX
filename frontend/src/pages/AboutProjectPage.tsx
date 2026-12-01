import React from 'react';
import { BookOpen, Cpu, Lock, Sigma } from 'lucide-react';
import { AlphabetLegend, DEFAULT_ALPHABET } from '../components/AlphabetLegend';
import type { AutomatonData } from '../types/nids';

interface AboutProjectPageProps {
  automaton: AutomatonData | null;
}

export const AboutProjectPage: React.FC<AboutProjectPageProps> = ({ automaton }) => {
  return (
    <div className="space-y-6">
      <div>
        <div className="flex items-center gap-2">
          <span className="px-2.5 py-0.5 rounded-full text-xs font-mono bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
            PS11 · Theory of Computation
          </span>
        </div>
        <h1 className="text-2xl font-extrabold tracking-tight text-white mt-2">
          Threat<span className="text-transparent bg-clip-text bg-gradient-to-r from-emerald-400 to-cyan-400">X</span>
        </h1>
        <p className="text-sm font-medium text-cyan-300 mt-0.5">
          Automata-Powered Network Intrusion Detection System
        </p>
        <p className="mt-1.5 text-sm text-slate-400">
          Atria Institute of Technology Hackathon — Mathematical foundation, Aho-Corasick combined
          DFA architecture, complexity guarantees, and educational scope.
        </p>
      </div>

      {/* Formal Tuple */}
      <div className="cyber-panel rounded-xl p-5 space-y-4">
        <div className="flex items-center gap-2 text-emerald-300">
          <Sigma className="h-5 w-5" />
          <h2 className="text-base font-semibold text-white">
            1. Formal Mathematical Model: M = (Q, Σ, δ, q₀, F)
          </h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs text-slate-300 leading-relaxed">
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-2">
            <p>
              <strong className="text-cyan-300 font-mono">Q</strong> = Finite set of states derived
              from all prefixes of active attack signatures. Currently{' '}
              <span className="font-mono text-white">
                |Q| = {automaton?.metrics.state_count ?? '—'}
              </span>
              .
            </p>
            <p>
              <strong className="text-cyan-300 font-mono">Σ</strong> = {'{F, S, P, E, D, X}'} —
              Finite input alphabet of discrete network security events (|Σ| = 6).
            </p>
            <p>
              <strong className="text-cyan-300 font-mono">q₀ = 0</strong> — Initial start state
              representing the empty prefix ε.
            </p>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-4 space-y-2">
            <p>
              <strong className="text-cyan-300 font-mono">δ: Q × Σ → Q</strong> — Total
              deterministic transition function resolved before scanning using trie edges and
              BFS-computed failure links.
            </p>
            <p>
              <strong className="text-cyan-300 font-mono">F ⊆ Q</strong> — Set of accepting states
              where <span className="font-mono text-rose-300">Output(q) ≠ ∅</span>. Currently{' '}
              <span className="font-mono text-white">
                |F| = {automaton?.formal_model.accepting_states.length ?? '—'}
              </span>
              .
            </p>
            <p>
              <strong className="text-cyan-300 font-mono">Output(q)</strong> = Set of all attack
              signatures recognized upon reaching state q, propagated along failure links so suffix
              and overlapping patterns are never missed.
            </p>
          </div>
        </div>
      </div>

      {/* Alphabet */}
      <div className="cyber-panel rounded-xl p-5 space-y-3">
        <h2 className="text-base font-semibold text-white">2. Network Event Alphabet (Σ)</h2>
        <AlphabetLegend alphabet={DEFAULT_ALPHABET} compact />
      </div>

      {/* Algorithm & Complexity */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="cyber-panel rounded-xl p-5 space-y-3">
          <div className="flex items-center gap-2 text-cyan-300">
            <BookOpen className="h-5 w-5" />
            <h2 className="text-base font-semibold text-white">
              3. Aho-Corasick 3-Phase Construction
            </h2>
          </div>
          <ol className="list-decimal list-inside space-y-2 text-xs text-slate-300 leading-relaxed">
            <li>
              <strong>Trie Construction (Goto):</strong> Insert every enabled signature into a
              prefix tree rooted at q₀, sharing common prefixes across patterns.
            </li>
            <li>
              <strong>Failure Links & Output Propagation (BFS):</strong> Using breadth-first search,
              link each state to the longest proper suffix state present in the trie, and compute{' '}
              <span className="font-mono text-emerald-300">
                Output(s) = direct(s) ∪ Output(fail(s))
              </span>
              .
            </li>
            <li>
              <strong>Complete DFA Resolution (δ):</strong> Precompute δ(q, a) for every pair (q,
              a) ∈ Q × Σ in BFS order so scanning executes in O(1) per symbol with zero runtime
              backtracking.
            </li>
          </ol>
        </div>

        <div className="cyber-panel rounded-xl p-5 space-y-3">
          <div className="flex items-center gap-2 text-emerald-300">
            <Cpu className="h-5 w-5" />
            <h2 className="text-base font-semibold text-white">4. Time & Space Complexity</h2>
          </div>
          <ul className="space-y-2 text-xs text-slate-300 leading-relaxed">
            <li>
              <strong>Construction Time:</strong>{' '}
              <span className="font-mono text-cyan-300">O(M · |Σ|)</span> where M is total pattern
              length across all active signatures and |Σ| = 6.
            </li>
            <li>
              <strong>Scanning Time:</strong>{' '}
              <span className="font-mono text-emerald-300">O(n + z)</span> where n is input
              sequence length and z is number of reported overlapping matches. Independent of the
              number of attack signatures!
            </li>
            <li>
              <strong>Space Complexity:</strong>{' '}
              <span className="font-mono text-slate-200">O(|Q| · |Σ|)</span> for the dense
              deterministic transition table δ.
            </li>
          </ul>
        </div>
      </div>

      {/* Security Scope & Limitations */}
      <div className="cyber-panel rounded-xl p-5 space-y-2 border-amber-500/30">
        <div className="flex items-center gap-2 text-amber-300">
          <Lock className="h-5 w-5" />
          <h2 className="text-base font-semibold text-white">
            5. Educational Scope & Limitations
          </h2>
        </div>
        <p className="text-xs text-slate-300 leading-relaxed">
          This platform is an educational prototype demonstrating Automata Theory applied to
          multi-pattern intrusion detection. It operates exclusively on local simulated or manual
          symbolic event sequences and does not capture live network packets or perform real
          attacks. Signature-based DFAs excel at exact deterministic pattern matching but cannot
          detect unknown zero-day anomalies without defined rules, and matched event sequences are
          indicators rather than proof of malicious intent.
        </p>
      </div>
    </div>
  );
};
