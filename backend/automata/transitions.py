"""Failure-link computation, output propagation, and complete DFA transition table."""

from __future__ import annotations

from collections import deque
from typing import Dict, List, Tuple

from .trie import PatternTrie, SignaturePattern


def compute_failure_and_outputs(trie: PatternTrie) -> List[int]:
    """Compute Aho-Corasick failure links via BFS and propagate Output(q).

    Phase 2 of Aho-Corasick:
    - Depth-1 nodes fail to root q0 (state 0).
    - Deeper nodes walk parent's failure chain until a valid goto(f, a) exists.
    - Output(s) = direct_outputs(s) ∪ Output(fail(s)), preserving uniqueness.
    Returns the BFS order of state IDs for downstream DFA completion.
    """
    nodes = trie.nodes
    bfs_order: List[int] = [0]
    queue: deque[int] = deque()

    # Initialize root outputs (empty unless empty pattern existed, which we disallow)
    nodes[0].failure = 0
    nodes[0].output = list(nodes[0].direct_outputs)

    # Depth 1 states: failure link points to q0 = 0
    for symbol in trie.alphabet:
        if symbol in nodes[0].goto:
            child_id = nodes[0].goto[symbol]
            nodes[child_id].failure = 0
            nodes[child_id].output = _merge_outputs(
                nodes[child_id].direct_outputs, nodes[0].output
            )
            queue.append(child_id)
            bfs_order.append(child_id)

    # BFS for depth >= 2
    while queue:
        current_id = queue.popleft()
        current_node = nodes[current_id]

        for symbol, child_id in current_node.goto.items():
            queue.append(child_id)
            bfs_order.append(child_id)

            fail_state = current_node.failure
            while fail_state != 0 and symbol not in nodes[fail_state].goto:
                fail_state = nodes[fail_state].failure

            if symbol in nodes[fail_state].goto:
                nodes[child_id].failure = nodes[fail_state].goto[symbol]
            else:
                nodes[child_id].failure = 0

            fail_target = nodes[child_id].failure
            nodes[child_id].output = _merge_outputs(
                nodes[child_id].direct_outputs,
                nodes[fail_target].output,
            )

    return bfs_order


def build_deterministic_transitions(
    trie: PatternTrie,
    bfs_order: List[int],
) -> Dict[int, Dict[str, int]]:
    """Construct the complete deterministic transition function δ: Q × Σ → Q.

    Because states are visited in BFS order (increasing depth), whenever a state q
    lacks a direct trie edge on symbol a, its failure state fail(q) has strictly
    smaller depth and therefore already has δ(fail(q), a) computed.
    This eliminates runtime failure-link loops during scanning, giving strict O(1)
    state transitions per input symbol.
    """
    nodes = trie.nodes
    delta: Dict[int, Dict[str, int]] = {node.state_id: {} for node in nodes}

    # Base case: root q0
    for symbol in trie.alphabet:
        delta[0][symbol] = nodes[0].goto.get(symbol, 0)

    # Inductive step in BFS order for all q != 0
    for state_id in bfs_order:
        if state_id == 0:
            continue
        node = nodes[state_id]
        fail_id = node.failure
        for symbol in trie.alphabet:
            if symbol in node.goto:
                delta[state_id][symbol] = node.goto[symbol]
            else:
                delta[state_id][symbol] = delta[fail_id][symbol]

    return delta


def _merge_outputs(
    direct: List[SignaturePattern],
    inherited: List[SignaturePattern],
) -> List[SignaturePattern]:
    """Merge direct and failure-inherited outputs while preserving order and uniqueness."""
    merged: List[SignaturePattern] = []
    seen: set[Tuple[str, str]] = set()
    for sig in [*direct, *inherited]:
        key = (sig.name.lower(), sig.pattern)
        if key not in seen:
            seen.add(key)
            merged.append(sig)
    return merged
