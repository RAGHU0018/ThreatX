# ThreatX — Mathematical Model

**Automata-Powered Network Intrusion Detection System** *(Combined Intrusion Detection DFA)*

## 1. Formal Definition

The intrusion detection engine is formally modeled as a Deterministic Finite Automaton with an output mapping:

$$M = (Q, \Sigma, \delta, q_0, F)$$

with output function:

$$\text{Output}: Q \rightarrow \mathcal{P}(\text{Signatures})$$

Where:
- **$Q = \{q_0, q_1, \dots, q_{13}\}$**: Finite set of states ($|Q| = 14$ for the default 6 signatures).
- **$\Sigma = \{F, S, P, E, D, X\}$**: Finite input alphabet ($|\Sigma| = 6$).
- **$\delta: Q \times \Sigma \to Q$**: Total deterministic transition function defining a valid next state for every $(q, a) \in Q \times \Sigma$ ($|Q| \times |\Sigma| = 84$ transitions).
- **$q_0 = 0$**: Initial start state representing the empty prefix $\varepsilon$.
- **$F = \{q_3, q_6, q_7, q_9, q_{11}, q_{13}\} \subseteq Q$**: Set of accepting states where $\text{Output}(q) \neq \emptyset$.

Accepting states may recognize **multiple signatures simultaneously** when a shorter pattern is a suffix of a longer pattern via failure-link output propagation:

$$\text{Output}(s) = \text{DirectOutputs}(s) \cup \text{Output}(\text{fail}(s))$$

---

## 2. Network Event Alphabet ($\Sigma$)

| Symbol | Network Event Meaning |
| :---: | --- |
| `F` | Failed Login |
| `S` | Successful Login |
| `P` | Port Scanning |
| `E` | Privilege Escalation |
| `D` | Data Transfer |
| `X` | Unauthorized Access |

Any symbol outside $\Sigma$ is rejected with `InvalidSymbolError` (HTTP `400`).

---

## 3. Initial Demonstration Attack Signatures

| Attack Name | Pattern | Educational Severity | Description |
| --- | :---: | :---: | --- |
| Brute Force Attack | `FFF` | High | Three consecutive failed login attempts |
| Port Scanning | `PPP` | Medium | Repeated port scanning events |
| Suspicious Login | `FFS` | Medium | Two failed logins followed by a successful login |
| Privilege Abuse | `SE` | High | Successful login followed by privilege escalation |
| Data Exfiltration | `ED` | Critical | Privilege escalation followed by data transfer |
| Unauthorized Access | `XS` | Critical | Unauthorized access followed by successful login |

---

## 4. Implemented State Space & Failure Links (Default 6 Signatures)

| State | Prefix | Depth | `fail(q)` | Accepting? | `Output(q)` |
| :---: | :---: | :---: | :---: | :---: | --- |
| `q0` | `ε` | 0 | `q0` | No | `∅` |
| `q1` | `F` | 1 | `q0` | No | `∅` |
| `q2` | `FF` | 2 | `q1` | No | `∅` |
| `q3` | `FFF` | 3 | `q2` | **Yes** | `Brute Force Attack (FFF)` |
| `q4` | `P` | 1 | `q0` | No | `∅` |
| `q5` | `PP` | 2 | `q4` | No | `∅` |
| `q6` | `PPP` | 3 | `q5` | **Yes** | `Port Scanning (PPP)` |
| `q7` | `FFS` | 3 | `q8` | **Yes** | `Suspicious Login (FFS)` |
| `q8` | `S` | 1 | `q0` | No | `∅` |
| `q9` | `SE` | 2 | `q10` | **Yes** | `Privilege Abuse (SE)` |
| `q10` | `E` | 1 | `q0` | No | `∅` |
| `q11` | `ED` | 2 | `q0` | **Yes** | `Data Exfiltration (ED)` |
| `q12` | `X` | 1 | `q0` | No | `∅` |
| `q13` | `XS` | 2 | `q8` | **Yes** | `Unauthorized Access (XS)` |

---

## 5. Complete Deterministic Transition Table ($\delta: Q \times \Sigma \to Q$)

| State | `δ(q, F)` | `δ(q, S)` | `δ(q, P)` | `δ(q, E)` | `δ(q, D)` | `δ(q, X)` |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `q0` | `q1` | `q8` | `q4` | `q10` | `q0` | `q12` |
| `q1` | `q2` | `q8` | `q4` | `q10` | `q0` | `q12` |
| `q2` | `q3` | `q7` | `q4` | `q10` | `q0` | `q12` |
| `q3` | `q3` | `q7` | `q4` | `q10` | `q0` | `q12` |
| `q4` | `q1` | `q8` | `q5` | `q10` | `q0` | `q12` |
| `q5` | `q1` | `q8` | `q6` | `q10` | `q0` | `q12` |
| `q6` | `q1` | `q8` | `q6` | `q10` | `q0` | `q12` |
| `q7` | `q1` | `q8` | `q4` | `q9` | `q0` | `q12` |
| `q8` | `q1` | `q8` | `q4` | `q9` | `q0` | `q12` |
| `q9` | `q1` | `q8` | `q4` | `q10` | `q11` | `q12` |
| `q10` | `q1` | `q8` | `q4` | `q10` | `q11` | `q12` |
| `q11` | `q1` | `q8` | `q4` | `q10` | `q0` | `q12` |
| `q12` | `q1` | `q13` | `q4` | `q10` | `q0` | `q12` |
| `q13` | `q1` | `q8` | `q4` | `q9` | `q0` | `q12` |

---

## 6. State Transition Diagram (Trie Goto & Key Failure Links)

```mermaid
stateDiagram-v2
    [*] --> q0
    q0 --> q1 : F
    q1 --> q2 : F
    q2 --> q3 : F
    q2 --> q7 : S
    q0 --> q4 : P
    q4 --> q5 : P
    q5 --> q6 : P
    q0 --> q8 : S
    q8 --> q9 : E
    q0 --> q10 : E
    q10 --> q11 : D
    q0 --> q12 : X
    q12 --> q13 : S

    %% Key cross-branch failure/DFA transitions enabling overlapping detection
    q3 --> q7 : "S (via fail q2)"
    q7 --> q9 : "E (via fail q8)"
    q9 --> q11 : "D (via fail q10)"
    q13 --> q9 : "E (via fail q8)"
```

### Overlapping Walkthrough on `F F F S E D`

1. `pos 1 (F)`: $\delta(q_0, F) = q_1$
2. `pos 2 (F)`: $\delta(q_1, F) = q_2$
3. `pos 3 (F)`: $\delta(q_2, F) = q_3 \in F \Rightarrow$ **Brute Force Attack (`FFF`)** at `1–3`
4. `pos 4 (S)`: $\delta(q_3, S) = \delta(\text{fail}(q_3), S) = \delta(q_2, S) = q_7 \in F \Rightarrow$ **Suspicious Login (`FFS`)** at `2–4`
5. `pos 5 (E)`: $\delta(q_7, E) = \delta(\text{fail}(q_7), E) = \delta(q_8, E) = q_9 \in F \Rightarrow$ **Privilege Abuse (`SE`)** at `4–5`
6. `pos 6 (D)`: $\delta(q_9, D) = \delta(\text{fail}(q_9), D) = \delta(q_{10}, D) = q_{11} \in F \Rightarrow$ **Data Exfiltration (`ED`)** at `5–6`
