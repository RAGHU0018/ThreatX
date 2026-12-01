"""Automata Theory based Network Intrusion Detection Engine."""

from .aho_corasick import AhoCorasickDFA, DetectionMatch, ScanResult, TransitionStep
from .detector import IntrusionDetector
from .trie import (
    EmptyInputError,
    InvalidPatternError,
    InvalidSymbolError,
    SignaturePattern,
    normalize_and_validate_sequence,
)

__all__ = [
    "AhoCorasickDFA",
    "DetectionMatch",
    "EmptyInputError",
    "IntrusionDetector",
    "InvalidPatternError",
    "InvalidSymbolError",
    "ScanResult",
    "SignaturePattern",
    "TransitionStep",
    "normalize_and_validate_sequence",
]
