"""Modular IntrusionDetector service decoupled from Flask and SQLite."""

from __future__ import annotations

import threading
from typing import Any, Dict, Iterable, List, Sequence, Tuple

from config import ALPHABET_SYMBOLS
from .aho_corasick import AhoCorasickDFA, ScanResult
from .trie import SignaturePattern


class IntrusionDetector:
    """Thread-safe facade holding the active combined Aho-Corasick DFA."""

    def __init__(
        self,
        signatures: Iterable[SignaturePattern] | None = None,
        alphabet: Sequence[str] = ALPHABET_SYMBOLS,
    ):
        self._lock = threading.RLock()
        self.alphabet: Tuple[str, ...] = tuple(alphabet)
        self._signatures: List[SignaturePattern] = list(signatures or [])
        self._dfa: AhoCorasickDFA = AhoCorasickDFA(
            self._signatures, alphabet=self.alphabet
        )

    def rebuild(self, signatures: Iterable[SignaturePattern]) -> Dict[str, Any]:
        """Rebuild the combined DFA from a new set of signatures."""
        with self._lock:
            self._signatures = list(signatures)
            self._dfa = AhoCorasickDFA(self._signatures, alphabet=self.alphabet)
            return self.get_metrics()

    def scan(
        self,
        sequence: str | Sequence[str],
        *,
        allow_empty: bool = False,
        record_trace: bool = True,
    ) -> ScanResult:
        """Scan an event sequence against the current combined DFA."""
        with self._lock:
            dfa = self._dfa
        return dfa.scan(sequence, allow_empty=allow_empty, record_trace=record_trace)

    def get_automaton_dict(self) -> Dict[str, Any]:
        """Return serialized mathematical representation of the active DFA."""
        with self._lock:
            return self._dfa.to_dict()

    def get_metrics(self) -> Dict[str, Any]:
        """Return construction and structural metrics for the active DFA."""
        with self._lock:
            return {
                "state_count": self._dfa.state_count,
                "transition_count": self._dfa.transition_count,
                "trie_edge_count": self._dfa.trie_edge_count,
                "active_signature_count": len(self._dfa.signatures),
                "accepting_state_count": len(self._dfa.accepting_states),
                "construction_time_ms": round(self._dfa.construction_time_ms, 4),
            }
