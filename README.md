# ThreatX

**Automata-Powered Network Intrusion Detection System** *(PS11 · Atria Institute of Technology – Theory of Computation Hackathon)*

ThreatX is a full-stack educational cybersecurity platform that applies **Automata Theory** and the **Aho-Corasick combined Deterministic Finite Automaton (DFA)** to detect simultaneous and overlapping network intrusion patterns over a configurable event alphabet $\Sigma = \{F, S, P, E, D, X\}$.

> **Educational Notice:** All traffic simulation and detection rules in this project are illustrative educational demonstrations operating locally on synthetic/manual event sequences. ThreatX does not capture live network traffic, scan external networks, or replace production intrusion prevention systems.

---

## Key Features

- **Mathematically Complete Combined DFA Engine (`backend/automata/`)**:
  - Multi-pattern prefix Trie construction.
  - Breadth-First Search (BFS) failure-link computation and `Output(q)` propagation.
  - Precomputed total transition matrix $\delta: Q \times \Sigma \to Q$ for $O(1)$ per-symbol scanning.
  - Detects multiple simultaneous and overlapping attack signatures in a single $O(n + z)$ pass with exact 1-based start/end positions.
- **Interactive React + TypeScript Frontend (`frontend/`)**:
  - **Overview Dashboard**: Live SQLite-backed KPIs, Recharts attack distribution & event activity charts, recent alerts/scans, and demo reset.
  - **Traffic Simulator**: Predefined attack scenarios, random normal/suspicious stream generators (explicitly labeled `SIMULATED`), step-by-step and full-sequence execution.
  - **Intrusion Detection**: Interactive sequence scanner with alphabet validation, matched position highlighting, and step-by-step DFA transition explainability.
  - **DFA Visualizer**: Interactive `@xyflow/react` graph built directly from `/api/automaton`, animating state transitions during scans and displaying failure links and the full $\delta$ table.
  - **Attack Signatures**: Add, edit, enable/disable, and delete custom signatures with automatic backend DFA rebuilding.
  - **Security Alerts & Scan History**: Filterable alerts with review workflow, detailed scan inspection modal, and CSV report export.

---

## Project Structure

```text
THREATX/
├── backend/
│   ├── app.py
│   ├── config.py
│   ├── requirements.txt
│   ├── automata/
│   │   ├── aho_corasick.py
│   │   ├── detector.py
│   │   ├── transitions.py
│   │   └── trie.py
│   ├── database/
│   │   ├── db.py
│   │   └── models.py
│   ├── routes/
│   │   ├── alerts.py
│   │   ├── dashboard.py
│   │   ├── detection.py
│   │   └── signatures.py
│   └── tests/
│       ├── test_api.py
│       ├── test_automata.py
│       └── test_detection.py
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── layouts/
│   │   ├── pages/
│   │   ├── services/
│   │   ├── types/
│   │   └── __tests__/
│   └── package.json
└── docs/
    ├── algorithm.md
    ├── architecture.md
    ├── mathematical_model.md
    ├── presentation.md
    └── test_cases.md
```

---

## Setup & Running Locally

### 1. Backend (Python 3.10+ / Flask / SQLite)

```bash
cd backend
pip install -r requirements.txt
python app.py
```

The Flask API starts on `http://127.0.0.1:5000` and initializes `backend/nids.db` automatically.

### 2. Frontend (React / TypeScript / Vite)

```bash
cd frontend
npm install
npm run dev
```

The Vite dev server starts on `http://127.0.0.1:5173` and proxies `/api/*` requests to `http://127.0.0.1:5000`.

---

## Running Tests

### Backend Tests (Pytest)

```bash
python -m pytest backend/tests -v
```

### Frontend Tests & Build (Vitest + TypeScript)

```bash
npm --prefix frontend test
npm --prefix frontend run build
```

---

## Documentation

- [System Architecture & API Reference](docs/architecture.md)
- [Mathematical Model & Live State Diagram](docs/mathematical_model.md)
- [Aho-Corasick Algorithm & Complexity](docs/algorithm.md)
- [Test Cases & Observed Results](docs/test_cases.md)
- [Hackathon Presentation & 5-Minute Demo Script](docs/presentation.md)
