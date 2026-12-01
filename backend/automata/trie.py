"""Trie construction and input validation for the Aho-Corasick combined automaton."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from config import ALPHABET_SYMBOLS, EVENT_ALPHABET


class InvalidSymbolError(ValueError):
    """Raised when an event sequence or signature contains a symbol outside Σ."""

    def __init__(self, symbol: str, position: int, alphabet: Iterable[str]):
        self.symbol = symbol
        self.position = position
        self.alphabet = tuple(sorted(alphabet))
        allowed = ", ".join(self.alphabet)
        super().__init__(
            f"Invalid event symbol '{symbol}' at position {position}. "
            f"Allowed alphabet Σ = {{{allowed}}}."
        )


class EmptyInputError(ValueError):
    """Raised when an empty event sequence or pattern is provided."""

    def __init__(self, message: str = "Event sequence cannot be empty."):
        super().__init__(message)


class InvalidPatternError(ValueError):
    """Raised when a signature pattern is invalid."""


@dataclass(frozen=True)
class SignaturePattern:
    """Represents a single attack signature rule in the automaton."""

    id: Optional[int]
    name: str
    pattern: str
    description: str = ""
    severity: str = "Medium"
    enabled: bool = True


@dataclass
class TrieNode:
    """Represents a state node in the combined trie / Aho-Corasick automaton."""

    state_id: int
    depth: int
    prefix: str
    parent_id: Optional[int] = None
    via_symbol: Optional[str] = None
    goto: Dict[str, int] = field(default_factory=dict)
    failure: int = 0
    direct_outputs: List[SignaturePattern] = field(default_factory=list)
    output: List[SignaturePattern] = field(default_factory=list)

    @property
    def is_accepting(self) -> bool:
        """A state is accepting (in F) if Output(q) is non-empty."""
        return len(self.output) > 0


def normalize_and_validate_sequence(
    raw_input: str | Sequence[str],
    alphabet: Set[str] | Tuple[str, ...] = ALPHABET_SYMBOLS,
    *,
    allow_empty: bool = False,
) -> str:
    """Normalize whitespace-separated or contiguous event symbols and validate against Σ.

    Returns the compact normalized symbol string (e.g. 'FFFSED').
    Raises EmptyInputError or InvalidSymbolError on invalid input.
    """
    allowed_set = set(alphabet)

    if isinstance(raw_input, str):
        tokens = "".join(raw_input.split())
    elif isinstance(raw_input, Iterable):
        parts: List[str] = []
        for item in raw_input:
            if not isinstance(item, str):
                raise InvalidSymbolError(str(item), len(parts) + 1, allowed_set)
            cleaned = "".join(item.split())
            if len(cleaned) != 1:
                if len(cleaned) == 0:
                    continue
                for ch in cleaned:
                    parts.append(ch)
            else:
                parts.append(cleaned)
        tokens = "".join(parts)
    else:
        raise InvalidSymbolError(str(raw_input), 1, allowed_set)

    if not tokens:
        if allow_empty:
            return ""
        allowed = ", ".join(sorted(allowed_set))
        raise EmptyInputError(
            f"Empty event sequence. Provide at least one symbol from Σ = {{{allowed}}}."
        )

    for idx, symbol in enumerate(tokens, start=1):
        if symbol not in allowed_set:
            raise InvalidSymbolError(symbol, idx, allowed_set)

    return tokens


def validate_signature_pattern(
    pattern: str,
    alphabet: Set[str] | Tuple[str, ...] = ALPHABET_SYMBOLS,
) -> str:
    """Validate and normalize an attack signature pattern against Σ."""
    if not isinstance(pattern, str):
        raise InvalidPatternError("Signature pattern must be a string.")
    try:
        normalized = normalize_and_validate_sequence(pattern, alphabet, allow_empty=False)
    except EmptyInputError as exc:
        raise InvalidPatternError("Signature pattern cannot be empty.") from exc
    except InvalidSymbolError as exc:
        raise InvalidPatternError(str(exc)) from exc
    return normalized


class PatternTrie:
    """Trie structure holding all active attack signatures before failure/DFA completion."""

    def __init__(self, alphabet: Sequence[str] = ALPHABET_SYMBOLS):
        self.alphabet: Tuple[str, ...] = tuple(alphabet)
        self.nodes: List[TrieNode] = [
            TrieNode(state_id=0, depth=0, prefix="", parent_id=None, via_symbol=None)
        ]
        self._seen_signatures: Set[Tuple[str, str]] = set()

    @property
    def state_count(self) -> int:
        return len(self.nodes)

    def insert(self, signature: SignaturePattern) -> int:
        """Insert a validated signature into the trie and return its terminal state ID."""
        if not signature.enabled:
            return 0

        normalized_pattern = validate_signature_pattern(signature.pattern, self.alphabet)
        normalized_sig = SignaturePattern(
            id=signature.id,
            name=signature.name.strip(),
            pattern=normalized_pattern,
            description=signature.description,
            severity=signature.severity,
            enabled=signature.enabled,
        )

        current_id = 0
        for ch in normalized_pattern:
            current_node = self.nodes[current_id]
            if ch not in current_node.goto:
                new_id = len(self.nodes)
                new_node = TrieNode(
                    state_id=new_id,
                    depth=current_node.depth + 1,
                    prefix=current_node.prefix + ch,
                    parent_id=current_id,
                    via_symbol=ch,
                )
                self.nodes.append(new_node)
                current_node.goto[ch] = new_id
            current_id = current_node.goto[ch]

        dedup_key = (normalized_sig.name.lower(), normalized_sig.pattern)
        if dedup_key not in self._seen_signatures:
            self._seen_signatures.add(dedup_key)
            self.nodes[current_id].direct_outputs.append(normalized_sig)

        return current_id


def build_trie(
    signatures: Iterable[SignaturePattern],
    alphabet: Sequence[str] = ALPHABET_SYMBOLS,
) -> PatternTrie:
    """Build a combined PatternTrie from an iterable of SignaturePattern objects."""
    trie = PatternTrie(alphabet=alphabet)
    for sig in signatures:
        if sig.enabled:
            trie.insert(sig)
    return trie


def describe_alphabet() -> Dict[str, str]:
    """Return a copy of the configured network event alphabet mapping."""
    return dict(EVENT_ALPHABET)
