# ThreatX — Aho-Corasick Combined DFA Algorithm

**Automata-Powered Network Intrusion Detection System** *(PS11)*

## 1. Why a Combined Automaton?

Running $k$ separate pattern matchers or independent regex searches over an event stream of length $n$ takes $O(k \cdot n)$ time in the naive case and obscures how prefix sharing and suffix transitions interact. By compiling all $k$ active attack signatures into a single **Aho-Corasick Deterministic Finite Automaton**, ThreatX scans any event stream in **one single pass** in $O(n + z)$ time (where $z$ is the total number of matched occurrences), regardless of how many signatures are registered.

## 2. Three-Phase Construction Pipeline

### Phase 1: Trie Construction (`backend/automata/trie.py`)
1. Initialize root state $q_0 = 0$ representing prefix $\varepsilon$.
2. For each enabled signature $P_i = c_1 c_2 \dots c_m$ over $\Sigma = \{F, S, P, E, D, X\}$:
   - Validate every symbol $c_j \in \Sigma$.
   - Walk from $q_0$, reusing existing `goto(q, c_j)` edges when prefixes overlap (e.g., `FFF` and `FFS` share prefix `FF`).
   - Allocate new states when a branch does not yet exist.
   - Attach the signature metadata to `direct_outputs` of the terminal state.

### Phase 2: Failure Links & Output Propagation (`backend/automata/transitions.py`)
1. Set `failure[q0] = 0`.
2. For every depth-1 child $s = \text{goto}(q_0, a)$:
   - Set `failure[s] = 0` and enqueue $s$ into a BFS queue.
3. While the BFS queue is non-empty, pop state $r$ and examine each transition $(a, s)$ in `r.goto`:
   - Walk `f = failure[r]` until `f == 0` or `a in f.goto`.
   - Set `failure[s] = goto(f, a)` if present, else `0`.
   - **Output Propagation:** Merge `Output(s) = direct_outputs(s) ∪ Output(failure[s])`.
     - This ensures that if state $s$ recognizes a pattern $u$ whose proper suffix $v$ is itself another attack pattern, reaching $s$ automatically reports **both** $u$ and $v$.

### Phase 3: Complete Deterministic Transition Table (`backend/automata/transitions.py`)
Rather than following failure links dynamically at scan time, ThreatX precomputes the total transition function $\delta: Q \times \Sigma \to Q$:
- For $q_0$: $\delta(q_0, a) = \text{goto}(q_0, a)$ if $a \in \text{goto}(q_0)$ else $q_0$.
- For every $q \neq q_0$ in **BFS order** (increasing depth):
  - For every $a \in \Sigma$:
    - If $a \in \text{goto}(q)$: $\delta(q, a) = \text{goto}(q, a)$
    - Else: $\delta(q, a) = \delta(\text{failure}(q), a)$ (already computed because $\text{depth}(\text{failure}(q)) < \text{depth}(q)$).

## 3. Sequential Scanning & Overlapping Detection (`backend/automata/aho_corasick.py`)

Given validated sequence $S = s_1 s_2 \dots s_n$:
1. Start at `state = q0`.
2. For `pos = 1 .. n`:
   - Transition in $O(1)$: `state = delta[state][s_pos]`.
   - Never stop on a match! Inspect every signature `sig` in `Output(state)`:
     - `end_pos = pos`
     - `start_pos = pos - len(sig.pattern) + 1`
     - Record match `(sig.name, sig.pattern, start_pos, end_pos, state)`.
   - Record step in `transition_trace` for explainability and DFA visualization.

## 4. Complexity Analysis

- **Automaton Construction Time:** $O(M \cdot |\Sigma|)$, where $M = \sum |P_i|$ is the total length of active signatures and $|\Sigma| = 6$. Trie insertion and failure link BFS take $O(M)$, and populating the dense $\delta$ matrix over $|Q| \le M + 1$ states and $|\Sigma|$ symbols takes $O(|Q| \cdot |\Sigma|) = O(M \cdot |\Sigma|)$.
- **Scanning Time:** $O(n + z)$, where $n$ is the number of input events and $z$ is the number of detected signature occurrences. Each input symbol requires exactly one dictionary lookup $\delta(q, a)$.
- **Space Complexity:** $O(|Q| \cdot |\Sigma|)$ for the precomputed deterministic transition matrix $\delta$.
