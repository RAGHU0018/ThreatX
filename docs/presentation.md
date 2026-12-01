# ThreatX — Hackathon Presentation Outline & 5-Minute Demo Script (PS11)

**Automata-Powered Network Intrusion Detection System**

## Part A: Presentation Slide Outline

1. **Title Slide**: ThreatX — Automata-Powered Network Intrusion Detection System (PS11, Theory of Computation Hackathon, Atria Institute of Technology).
2. **Problem Statement & Motivation**: Modern network logs generate continuous event streams where multi-step and overlapping attacks (e.g., brute force transitioning into suspicious login, privilege abuse, and data exfiltration) must be detected simultaneously without scanning the input repeatedly per signature.
3. **Why Automata Theory?**: Naive multi-pattern scanning runs in $O(k \cdot n)$ and can miss overlapping patterns if engines reset after a match. Compiling all signatures into a single Aho-Corasick combined DFA guarantees $O(n + z)$ single-pass detection.
4. **Mathematical Model**: $M = (Q, \Sigma, \delta, q_0, F)$ with $\Sigma = \{F, S, P, E, D, X\}$ and output mapping $\text{Output}(q)$.
5. **Algorithm Walkthrough**: Trie prefix sharing $\rightarrow$ BFS failure links + output propagation $\rightarrow$ complete $\delta: Q \times \Sigma \to Q$ table.
6. **System Architecture**: Modular Python Automata Engine + Flask REST API + SQLite + React/TypeScript + React Flow live DFA visualizer.
7. **Live Demonstration**: Overlapping detection on `F F F S E D`, animated DFA traversal, custom signature rebuild, alert triage, and CSV export.
8. **Test Validation & Performance**: Automated Pytest + Vitest results and measured construction/scan timings.
9. **Limitations & Future Scope**: Educational prototype scope; potential extensions include weighted/timed automata, regex-to-NFA-to-DFA compilation, and streaming log ingestion.

---

## Part B: 5-Minute Live Demo Script

### Minute 0:00 – 0:45 | Introduction & Problem Context
- **Speaker**: "Good morning judges. Our project for **PS11** is **ThreatX**, an Automata-Powered Network Intrusion Detection System. Instead of running separate string searches for each attack rule, we compile all active signatures into one combined Deterministic Finite Automaton using the Aho-Corasick algorithm."
- Show **Overview** page: point out live SQLite-backed KPIs, active signature count, and DFA state count.

### Minute 0:45 – 1:45 | Mathematical Model & Alphabet
- Navigate to **About Project**.
- Explain $M = (Q, \Sigma, \delta, q_0, F)$ and the 6-symbol alphabet $\Sigma = \{F, S, P, E, D, X\}$ (Failed Login, Successful Login, Port Scanning, Privilege Escalation, Data Transfer, Unauthorized Access).
- Highlight that all traffic in the demo is explicitly **simulated** or manually entered for educational verification.

### Minute 1:45 – 3:00 | Overlapping Attack Detection (`F F F S E D`)
- Navigate to **Intrusion Detection**.
- Select preset **`F F F S E D`** and click **Scan Sequence**.
- Walk through the 4 simultaneous overlapping matches:
  1. **Brute Force Attack (`FFF`)** at positions `1–3`
  2. **Suspicious Login (`FFS`)** at positions `2–4` (via failure-derived transition from `FFF` to `FF` then `S`)
  3. **Privilege Abuse (`SE`)** at positions `4–5`
  4. **Data Exfiltration (`ED`)** at positions `5–6`
- Show the **DFA State Transition Trace** table explaining every $\delta(q_i, a) \to q_j$ step.
- Briefly test **`F Y P`** to show strict alphabet validation rejecting `'Y'` at position 2.

### Minute 3:00 – 4:00 | Live DFA Visualizer & Animation
- Click **Visualize DFA Execution Path** (or navigate to **DFA Visualizer**).
- Click **Play** to animate the automaton moving from $q_0$ through states, highlighting visited nodes, accepting states $F$, failure links, and `Output(q)`.
- Switch briefly to **Complete Combined Automaton** and scroll to the full $\delta: Q \times \Sigma \to Q$ transition matrix.

### Minute 4:00 – 4:40 | Custom Signature Rebuild & Alert Triage
- Navigate to **Attack Signatures**, add a custom rule (e.g., `Lateral Probe` with pattern `PXD`), and show the DFA state count and build time updating live.
- Navigate to **Security Alerts** (filter by `Critical` and mark an alert as **Reviewed**) and **Scan History** (show SQLite persistence and **Export CSV Report**).

### Minute 4:40 – 5:00 | Summary & Q&A Readiness
- "In summary, ThreatX demonstrates how Theory of Computation directly powers deterministic, explainable $O(n + z)$ multi-pattern intrusion detection. Thank you, we are ready for your questions."
