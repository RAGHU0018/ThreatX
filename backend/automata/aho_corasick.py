"""Combined Aho-Corasick Deterministic Finite Automaton (M = (Q, Σ, δ, q0, F))."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Sequence, Set, Tuple

from config import ALPHABET_SYMBOLS, EVENT_ALPHABET
from .transitions import build_deterministic_transitions, compute_failure_and_outputs
from .trie import (
    PatternTrie,
    SignaturePattern,
    build_trie,
    normalize_and_validate_sequence,
)


@dataclass(frozen=True)
class DetectionMatch:
    """Represents one detected attack signature occurrence in an event sequence."""

    signature_id: int | None
    attack_name: str
    pattern: str
    matched_sequence: str
    start_pos: int  # 1-based inclusive
    end_pos: int    # 1-based inclusive
    severity: str
    matched_at_state: int
    via_failure_propagation: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "signature_id": self.signature_id,
            "attack_name": self.attack_name,
            "pattern": self.pattern,
            "matched_sequence": self.matched_sequence,
            "start_pos": self.start_pos,
            "end_pos": self.end_pos,
            "severity": self.severity,
            "matched_at_state": self.matched_at_state,
            "via_failure_propagation": self.via_failure_propagation,
        }


@dataclass(frozen=True)
class TransitionStep:
    """Records a single deterministic transition δ(q_prev, symbol) -> q_next during scan."""

    step_index: int  # 1-based position in input
    symbol: str
    event_name: str
    from_state: int
    to_state: int
    is_trie_edge: bool
    failure_state_of_from: int
    emitted_matches: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_index": self.step_index,
            "symbol": self.symbol,
            "event_name": self.event_name,
            "from_state": self.from_state,
            "to_state": self.to_state,
            "is_trie_edge": self.is_trie_edge,
            "failure_state_of_from": self.failure_state_of_from,
            "emitted_matches": list(self.emitted_matches),
        }


@dataclass
class ScanResult:
    """Complete output of scanning an event sequence through the combined DFA."""

    input_sequence: str
    event_count: int
    is_threat: bool
    matches: List[DetectionMatch]
    transition_trace: List[TransitionStep]
    visited_states: List[int]
    final_state: int
    processing_time_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "input_sequence": self.input_sequence,
            "event_count": self.event_count,
            "is_threat": self.is_threat,
            "threat_count": len(self.matches),
            "matches": [m.to_dict() for m in self.matches],
            "transition_trace": [t.to_dict() for t in self.transition_trace],
            "visited_states": self.visited_states,
            "final_state": self.final_state,
            "processing_time_ms": round(self.processing_time_ms, 4),
        }


class AhoCorasickDFA:
    """Combined Deterministic Finite Automaton M = (Q, Σ, δ, q0, F) with Output(q).

    Constructed via:
      1. Pattern Trie construction for all active signatures.
      2. Failure link construction via BFS and Output propagation.
      3. Full DFA transition resolution δ: Q × Σ → Q.
    """

    def __init__(
        self,
        signatures: Iterable[SignaturePattern],
        alphabet: Sequence[str] = ALPHABET_SYMBOLS,
    ):
        t_start = time.perf_counter()

        self.alphabet: Tuple[str, ...] = tuple(alphabet)
        self.signatures: List[SignaturePattern] = [s for s in signatures if s.enabled]
        self.trie: PatternTrie = build_trie(self.signatures, alphabet=self.alphabet)
        self.bfs_order: List[int] = compute_failure_and_outputs(self.trie)
        self.delta: Dict[int, Dict[str, int]] = build_deterministic_transitions(
            self.trie, self.bfs_order
        )
        self.q0: int = 0
        self.accepting_states: Set[int] = {
            node.state_id for node in self.trie.nodes if node.is_accepting
        }

        t_end = time.perf_counter()
        self.construction_time_ms: float = (t_end - t_start) * 1000.0

    @property
    def state_count(self) -> int:
        return len(self.trie.nodes)

    @property
    def transition_count(self) -> int:
        """Total deterministic transitions |Q| × |Σ|."""
        return self.state_count * len(self.alphabet)

    @property
    def trie_edge_count(self) -> int:
        return sum(len(node.goto) for node in self.trie.nodes)

    def output(self, state_id: int) -> List[SignaturePattern]:
        """Return Output(q): all attack signatures recognized at state q."""
        return list(self.trie.nodes[state_id].output)

    def transition(self, state_id: int, symbol: str) -> int:
        """Evaluate δ(q, a) in O(1) time."""
        return self.delta[state_id][symbol]

    def scan(
        self,
        raw_sequence: str | Sequence[str],
        *,
        allow_empty: bool = False,
        record_trace: bool = True,
    ) -> ScanResult:
        """Scan an event sequence sequentially through the combined DFA.

        Never halts early on first detection; detects all simultaneous and
        overlapping matches in O(n + z) time with 1-based inclusive positions.
        """
        sequence = normalize_and_validate_sequence(
            raw_sequence, self.alphabet, allow_empty=allow_empty
        )

        t_start = time.perf_counter()
        current_state = self.q0
        matches: List[DetectionMatch] = []
        trace: List[TransitionStep] = []
        visited_states: List[int] = [self.q0]

        for idx_1based, symbol in enumerate(sequence, start=1):
            prev_state = current_state
            prev_node = self.trie.nodes[prev_state]
            is_trie_edge = symbol in prev_node.goto

            next_state = self.delta[prev_state][symbol]
            next_node = self.trie.nodes[next_state]

            direct_keys = {(s.name.lower(), s.pattern) for s in next_node.direct_outputs}
            emitted_names: List[str] = []

            for sig in next_node.output:
                pat_len = len(sig.pattern)
                start_pos = idx_1based - pat_len + 1
                end_pos = idx_1based
                matched_slice = sequence[start_pos - 1 : end_pos]
                via_fail = (sig.name.lower(), sig.pattern) not in direct_keys

                matches.append(
                    DetectionMatch(
                        signature_id=sig.id,
                        attack_name=sig.name,
                        pattern=sig.pattern,
                        matched_sequence=matched_slice,
                        start_pos=start_pos,
                        end_pos=end_pos,
                        severity=sig.severity,
                        matched_at_state=next_state,
                        via_failure_propagation=via_fail,
                    )
                )
                emitted_names.append(f"{sig.name} ({sig.pattern})")

            if record_trace:
                trace.append(
                    TransitionStep(
                        step_index=idx_1based,
                        symbol=symbol,
                        event_name=EVENT_ALPHABET.get(symbol, symbol),
                        from_state=prev_state,
                        to_state=next_state,
                        is_trie_edge=is_trie_edge,
                        failure_state_of_from=prev_node.failure,
                        emitted_matches=tuple(emitted_names),
                    )
                )
                visited_states.append(next_state)

            current_state = next_state

        t_end = time.perf_counter()
        elapsed_ms = (t_end - t_start) * 1000.0

        return ScanResult(
            input_sequence=sequence,
            event_count=len(sequence),
            is_threat=len(matches) > 0,
            matches=matches,
            transition_trace=trace,
            visited_states=visited_states,
            final_state=current_state,
            processing_time_ms=elapsed_ms,
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the complete mathematical DFA M = (Q, Σ, δ, q0, F) for API & UI."""
        states = []
        trie_edges = []
        failure_edges = []
        dfa_edges = []

        for node in self.trie.nodes:
            states.append(
                {
                    "id": node.state_id,
                    "label": f"q{node.state_id}",
                    "depth": node.depth,
                    "prefix": node.prefix,
                    "parent_id": node.parent_id,
                    "via_symbol": node.via_symbol,
                    "failure_state": node.failure,
                    "is_initial": node.state_id == self.q0,
                    "is_accepting": node.is_accepting,
                    "direct_outputs": [
                        {
                            "id": s.id,
                            "name": s.name,
                            "pattern": s.pattern,
                            "severity": s.severity,
                        }
                        for s in node.direct_outputs
                    ],
                    "output": [
                        {
                            "id": s.id,
                            "name": s.name,
                            "pattern": s.pattern,
                            "severity": s.severity,
                        }
                        for s in node.output
                    ],
                }
            )

            for symbol, target in node.goto.items():
                trie_edges.append(
                    {
                        "source": node.state_id,
                        "target": target,
                        "symbol": symbol,
                        "kind": "trie",
                    }
                )

            if node.state_id != 0:
                failure_edges.append(
                    {
                        "source": node.state_id,
                        "target": node.failure,
                        "kind": "failure",
                    }
                )

            for symbol in self.alphabet:
                target = self.delta[node.state_id][symbol]
                edge_kind = "trie" if symbol in node.goto else "fallback"
                dfa_edges.append(
                    {
                        "source": node.state_id,
                        "target": target,
                        "symbol": symbol,
                        "kind": edge_kind,
                    }
                )

        return {
            "formal_model": {
                "tuple": "M = (Q, Σ, δ, q0, F)",
                "q_count": self.state_count,
                "alphabet": list(self.alphabet),
                "alphabet_definitions": dict(EVENT_ALPHABET),
                "q0": self.q0,
                "accepting_states": sorted(self.accepting_states),
            },
            "metrics": {
                "state_count": self.state_count,
                "transition_count": self.transition_count,
                "trie_edge_count": self.trie_edge_count,
                "active_signature_count": len(self.signatures),
                "construction_time_ms": round(self.construction_time_ms, 4),
            },
            "states": states,
            "trie_edges": trie_edges,
            "failure_edges": failure_edges,
            "dfa_edges": dfa_edges,
            "transition_table": {
                str(state_id): dict(row) for state_id, row in self.delta.items()
            },
        }
