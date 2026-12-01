"""Unit tests for Aho-Corasick trie, failure links, output propagation, and DFA transitions."""

import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from automata import (
    AhoCorasickDFA,
    EmptyInputError,
    InvalidSymbolError,
    SignaturePattern,
    normalize_and_validate_sequence,
)
from config import ALPHABET_SYMBOLS, DEFAULT_SIGNATURES


def default_signature_objects():
    return [
        SignaturePattern(
            id=idx,
            name=s["name"],
            pattern=s["pattern"],
            description=s["description"],
            severity=s["severity"],
            enabled=s["enabled"],
        )
        for idx, s in enumerate(DEFAULT_SIGNATURES, start=1)
    ]


def test_dfa_completeness_over_alphabet():
    """Every state in Q must define a deterministic transition for every symbol in Σ."""
    dfa = AhoCorasickDFA(default_signature_objects())
    assert dfa.q0 == 0
    assert dfa.state_count > 1
    assert set(dfa.delta.keys()) == set(range(dfa.state_count))

    for state_id, row in dfa.delta.items():
        assert set(row.keys()) == set(ALPHABET_SYMBOLS)
        for target in row.values():
            assert 0 <= target < dfa.state_count


def test_failure_transitions_and_output_propagation():
    """Verify failure links and suffix output propagation (e.g., FF -> F, SE -> E, and suffix match)."""
    sigs = [
        SignaturePattern(id=1, name="LongAttack", pattern="FFSE", severity="High"),
        SignaturePattern(id=2, name="ShortSuffix", pattern="SE", severity="Medium"),
        SignaturePattern(id=3, name="SingleTail", pattern="E", severity="Low"),
    ]
    dfa = AhoCorasickDFA(sigs)
    result = dfa.scan("F F S E")

    # At position 4, state for FFSE should emit LongAttack (1-4), ShortSuffix (3-4), and SingleTail (4-4)
    assert result.is_threat is True
    assert len(result.matches) == 3

    by_name = {m.attack_name: m for m in result.matches}
    assert (by_name["LongAttack"].start_pos, by_name["LongAttack"].end_pos) == (1, 4)
    assert (by_name["ShortSuffix"].start_pos, by_name["ShortSuffix"].end_pos) == (3, 4)
    assert (by_name["SingleTail"].start_pos, by_name["SingleTail"].end_pos) == (4, 4)
    assert by_name["ShortSuffix"].via_failure_propagation is True
    assert by_name["SingleTail"].via_failure_propagation is True
    assert by_name["LongAttack"].via_failure_propagation is False


def test_duplicate_and_disabled_signatures():
    """Duplicate signatures should not duplicate matches, and disabled ones must be excluded."""
    sigs = [
        SignaturePattern(id=1, name="Brute Force Attack", pattern="FFF", enabled=True),
        SignaturePattern(id=2, name="Brute Force Attack", pattern="FFF", enabled=True),
        SignaturePattern(id=3, name="Port Scanning", pattern="PPP", enabled=False),
    ]
    dfa = AhoCorasickDFA(sigs)
    res_f = dfa.scan("FFF")
    assert len(res_f.matches) == 1
    assert res_f.matches[0].attack_name == "Brute Force Attack"

    res_p = dfa.scan("PPP")
    assert res_p.is_threat is False
    assert res_p.matches == []


def test_empty_signature_list_automaton():
    """When no signatures are active, the automaton has 1 state q0 and detects nothing."""
    dfa = AhoCorasickDFA([])
    assert dfa.state_count == 1
    assert dfa.accepting_states == set()
    res = dfa.scan("FFFSED")
    assert res.is_threat is False
    assert res.matches == []
    assert all(s == 0 for s in res.visited_states)


def test_input_validation_errors():
    """Invalid symbols and empty inputs raise explicit validation errors."""
    with pytest.raises(InvalidSymbolError) as exc_info:
        normalize_and_validate_sequence("F Y P")
    assert exc_info.value.symbol == "Y"
    assert exc_info.value.position == 2

    with pytest.raises(EmptyInputError):
        normalize_and_validate_sequence("   ")
