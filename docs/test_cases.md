# ThreatX — Test Cases & Observed Results

**Automata-Powered Network Intrusion Detection System** *(PS11)*

## 1. Mandatory Hackathon Test Cases (Pytest)

| Test ID | Input Sequence | Expected Behavior | Observed Result |
| :---: | --- | --- | --- |
| **TEST 1** | `F F F` | Brute Force Attack detected (`1–3`) | **PASSED** (`Brute Force Attack`, `FFF`, pos `1–3`) |
| **TEST 2** | `P P P` | Port Scanning detected (`1–3`) | **PASSED** (`Port Scanning`, `PPP`, pos `1–3`) |
| **TEST 3** | `F F S` | Suspicious Login detected (`1–3`) | **PASSED** (`Suspicious Login`, `FFS`, pos `1–3`) |
| **TEST 4** | `E D` | Data Exfiltration detected (`1–2`) | **PASSED** (`Data Exfiltration`, `ED`, pos `1–2`) |
| **TEST 5** | `F F F S E D` | Overlapping detection: Brute Force (`1–3`), Suspicious Login (`2–4`), Privilege Abuse (`4–5`), Data Exfiltration (`5–6`) | **PASSED** (all 4 matches detected in exact positions) |
| **TEST 6** | `S D S D` | No configured signature detected | **PASSED** (`is_threat = False`, 0 matches) |
| **TEST 7** | `F Y P` | Invalid symbol error | **PASSED** (`InvalidSymbolError` / HTTP `400`, symbol `'Y'` at pos 2) |
| **TEST 8** | `""` / `"   "` | Meaningful validation error (plus documented `allow_empty=True` mode) | **PASSED** (`EmptyInputError` / HTTP `400` `EMPTY_INPUT`) |

## 2. Extended Automata & API Test Coverage

| Test File | Scope Covered | Result |
| --- | --- | --- |
| `backend/tests/test_automata.py` | Complete DFA transition table over $\Sigma$, failure links & output propagation (`FFSE`, `SE`, `E` ending at same position), duplicate & disabled signatures, empty signature set, invalid symbol validation | **5 / 5 PASSED** |
| `backend/tests/test_detection.py` | Mandatory Tests 1–8, custom signature creation & DFA rebuild, overlapping `FFFF` (`1–3` and `2–4`), 10,000-event sequence scan | **11 / 11 PASSED** |
| `backend/tests/test_api.py` | `/api/health`, `/api/automaton`, `/api/detect`, `/api/signatures` CRUD + 409 conflict + rebuild, `/api/simulate`, `/api/alerts` filter & review, `/api/dashboard` & `/api/dashboard/reset`, `/api/scans`, `/api/reports/export` CSV | **4 / 4 PASSED** |
| `frontend/src/__tests__/App.test.tsx` | Overview KPI rendering, Intrusion Detection valid & invalid symbol flows, full 8-page navigation verification | **3 / 3 PASSED** |

## 3. Observed Performance Measurements

Measured directly on the implemented `IntrusionDetector` with the 6 default signatures:

- **DFA State Count ($|Q|$):** `14` states (`q0`..`q13`)
- **Total Deterministic Transitions ($|Q| \times |\Sigma|$):** `84`
- **Trie Edges:** `13`
- **Accepting States ($|F|$):** `6`
- **Automaton Construction Time:** `0.1753 ms`
- **6-Event Overlapping Scan (`F F F S E D`):** `0.0549 ms` (4 matches)
- **10,000-Event Sequence Scan (trace disabled):** `6.8413 ms` (4 matches)

## 4. Test Execution Commands & Outputs

- Backend (`python -m pytest backend/tests -v`): **20 passed in 0.99s**
- Frontend (`npm --prefix frontend test`): **3 passed (1 test file)**
- Frontend TypeScript & Vite Build (`npm --prefix frontend run build`): **Succeeded (`tsc -b && vite build`)**
