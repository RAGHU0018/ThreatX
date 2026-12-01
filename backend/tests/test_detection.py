"""Mandatory hackathon test cases (Tests 1-8) and extended detection scenarios."""

import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from automata import (
    EmptyInputError,
    IntrusionDetector,
    InvalidSymbolError,
    SignaturePattern,
)
from config import DEFAULT_SIGNATURES


def build_default_detector() -> IntrusionDetector:
    sigs = [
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
    return IntrusionDetector(sigs)


def test_case_1_brute_force():
    """TEST 1: Input F F F -> Brute Force Attack detected at 1-3."""
    detector = build_default_detector()
    res = detector.scan("F F F")
    assert res.is_threat is True
    assert len(res.matches) == 1
    m = res.matches[0]
    assert m.attack_name == "Brute Force Attack"
    assert m.pattern == "FFF"
    assert (m.start_pos, m.end_pos) == (1, 3)


def test_case_2_port_scanning():
    """TEST 2: Input P P P -> Port Scanning detected at 1-3."""
    detector = build_default_detector()
    res = detector.scan("P P P")
    assert res.is_threat is True
    assert len(res.matches) == 1
    assert res.matches[0].attack_name == "Port Scanning"
    assert (res.matches[0].start_pos, res.matches[0].end_pos) == (1, 3)


def test_case_3_suspicious_login():
    """TEST 3: Input F F S -> Suspicious Login detected at 1-3."""
    detector = build_default_detector()
    res = detector.scan("F F S")
    assert res.is_threat is True
    assert len(res.matches) == 1
    assert res.matches[0].attack_name == "Suspicious Login"
    assert (res.matches[0].start_pos, res.matches[0].end_pos) == (1, 3)


def test_case_4_data_exfiltration():
    """TEST 4: Input E D -> Data Exfiltration detected at 1-2."""
    detector = build_default_detector()
    res = detector.scan("E D")
    assert res.is_threat is True
    assert len(res.matches) == 1
    assert res.matches[0].attack_name == "Data Exfiltration"
    assert (res.matches[0].start_pos, res.matches[0].end_pos) == (1, 2)


def test_case_5_overlapping_patterns_fff_sed():
    """TEST 5: Input F F F S E D -> Brute Force (1-3), Suspicious Login (2-4), Privilege Abuse (4-5), Data Exfiltration (5-6)."""
    detector = build_default_detector()
    res = detector.scan("F F F S E D")
    assert res.is_threat is True
    assert len(res.matches) == 4

    observed = [(m.attack_name, m.pattern, m.start_pos, m.end_pos) for m in res.matches]
    assert observed == [
        ("Brute Force Attack", "FFF", 1, 3),
        ("Suspicious Login", "FFS", 2, 4),
        ("Privilege Abuse", "SE", 4, 5),
        ("Data Exfiltration", "ED", 5, 6),
    ]


def test_case_6_benign_sequence():
    """TEST 6: Input S D S D -> No configured signature detected."""
    detector = build_default_detector()
    res = detector.scan("S D S D")
    assert res.is_threat is False
    assert res.matches == []


def test_case_7_invalid_symbol():
    """TEST 7: Input F Y P -> Invalid symbol error."""
    detector = build_default_detector()
    with pytest.raises(InvalidSymbolError) as exc_info:
        detector.scan("F Y P")
    assert "Y" in str(exc_info.value)


def test_case_8_empty_sequence():
    """TEST 8: Empty sequence -> Meaningful validation error (and explicit allow_empty behavior)."""
    detector = build_default_detector()
    with pytest.raises(EmptyInputError):
        detector.scan("")

    empty_allowed = detector.scan("", allow_empty=True)
    assert empty_allowed.event_count == 0
    assert empty_allowed.is_threat is False
    assert empty_allowed.matches == []


def test_custom_signature_and_automaton_rebuild():
    """Custom signatures trigger automaton rebuild and detect new patterns."""
    detector = build_default_detector()
    initial_states = detector.get_metrics()["state_count"]

    sigs = [
        SignaturePattern(
            id=idx,
            name=s["name"],
            pattern=s["pattern"],
            severity=s["severity"],
            enabled=True,
        )
        for idx, s in enumerate(DEFAULT_SIGNATURES, start=1)
    ]
    sigs.append(
        SignaturePattern(
            id=99,
            name="Lateral Reconnaissance",
            pattern="PXD",
            severity="High",
            enabled=True,
        )
    )
    metrics = detector.rebuild(sigs)
    assert metrics["state_count"] > initial_states
    assert metrics["active_signature_count"] == 7

    res = detector.scan("S P X D S")
    assert [(m.attack_name, m.start_pos, m.end_pos) for m in res.matches] == [
        ("Lateral Reconnaissance", 2, 4)
    ]


def test_multiple_matches_same_end_position_and_overlapping_ffff():
    """Overlapping FFFF matches Brute Force twice (1-3 and 2-4)."""
    detector = build_default_detector()
    res = detector.scan("FFFF")
    assert [(m.attack_name, m.start_pos, m.end_pos) for m in res.matches] == [
        ("Brute Force Attack", 1, 3),
        ("Brute Force Attack", 2, 4),
    ]


def test_large_event_sequence_performance():
    """Scan a 10,000-event sequence cleanly in linear O(n + z) time."""
    detector = build_default_detector()
    seq = "SD" * 2500 + "FFFSED" + "SD" * 2497
    assert len(seq) == 10000
    res = detector.scan(seq, record_trace=False)
    assert res.event_count == 10000
    assert len(res.matches) == 4
    assert res.processing_time_ms < 500.0
