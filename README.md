# ThreatX

**Automata-Powered Network Intrusion Detection System** *(PS11 · Atria Institute of Technology – Theory of Computation Hackathon)*

ThreatX is a full-stack educational cybersecurity platform that applies **Automata Theory** and the **Aho-Corasick combined Deterministic Finite Automaton (DFA)** to detect simultaneous and overlapping network intrusion patterns over a configurable event alphabet `Σ = {F, S, P, E, D, X}`.

**Live application:** [https://threat-x-nzwh.vercel.app/](https://threat-x-nzwh.vercel.app/)

> **Educational Notice:** All traffic simulation and detection rules in this project are illustrative educational demonstrations operating on synthetic/manual event sequences. ThreatX does not capture live network traffic, scan external networks, or replace production intrusion prevention systems.

---

## Live Deployment

ThreatX is deployed on **Vercel** as two separate projects:

| Component | Deployment |
|---|---|
| React frontend | [https://threat-x-nzwh.vercel.app/](https://threat-x-nzwh.vercel.app/) |
| Flask backend API | [https://threat-x-tan.vercel.app/](https://threat-x-tan.vercel.app/) |
| Backend health check | [https://threat-x-tan.vercel.app/api/health](https://threat-x-tan.vercel.app/api/health) |

### Deployment configuration

The frontend and backend are deployed separately from this repository:

| Vercel project | Root directory | Framework |
|---|---|---|
| Frontend | `frontend` | Vite |
| Backend | `backend` | Other / Python Flask |

Set the following environment variable in the **frontend Vercel project**:

| Variable | Value |
|---|---|
| `VITE_API_BASE` | `https://threat-x-tan.vercel.app/api` |

After changing environment variables, redeploy the frontend so the Vite production build receives the updated value.

**Deployment storage note:** The backend currently uses SQLite. On Vercel, a database file placed in temporary storage (such as `/tmp`) is not durable or shared reliably between serverless instances. The deployed application is suitable for demonstration, but scan history, alerts, and other database-backed data may reset or differ between instances. Use a persistent external database before relying on the deployment for durable data.

---

## Key Features

- **Mathematically Complete Combined DFA Engine (`backend/automata/`)**:
  - Multi-pattern prefix Trie construction.
  - Breadth-First Search (BFS) failure-link computation and `Output(q)` propagation.
  - Precomputed total transition matrix `δ: Q × Σ → Q` for O(1) per-symbol scanning.
  - Detects multiple simultaneous and overlapping attack signatures in a single O(n + z) pass, where *n* is the input sequence length and *z* is the number of matches, with exact 1-based start/end positions.
- **Interactive React + TypeScript Frontend (`frontend/`)**:
  - **Overview Dashboard**: SQLite-backed KPIs, Recharts attack distribution & event activity charts, recent alerts/scans, and demo reset.
  - **Traffic Simulator**: Predefined attack scenarios, random normal/suspicious stream generators (explicitly labeled `SIMULATED`), step-by-step and full-sequence execution.
  - **Intrusion Detection**: Interactive sequence scanner with alphabet validation, matched position highlighting, and step-by-step DFA transition explainability.
  - **DFA Visualizer**: Interactive `@xyflow/react` graph built directly from `/api/automaton`, animating state transitions during scans and displaying failure links and the full transition table.
  - **Attack Signatures**: Add, edit, enable/disable, and delete custom signatures with automatic backend DFA rebuilding.
  - **Security Alerts & Scan History**: Filterable alerts with review workflow, detailed scan inspection modal, and CSV report export.

## Event Alphabet & Default Attack Signatures

Each event is represented by a symbol:

| Symbol | Event |
|---|---|
| `F` | Failed Login |
| `S` | Successful Login |
| `P` | Port Scanning |
| `E` | Privilege Escalation |
| `D` | Data Transfer |
| `X` | Unauthorized Access |

The configured default signatures include:

| Pattern | Detection label |
|---|---|
| `FFF` | Brute Force |
| `FFS` | Suspicious Login |
| `SE` | Privilege Abuse |
| `ED` | Data Exfiltration |

For the demonstration sequence **`F F F S E D`**, the engine should identify these overlapping matches:

| Detection | Pattern | 1-based positions |
|---|---|---|
| Brute Force | `FFF` | 1–3 |
| Suspicious Login | `FFS` | 2–4 |
| Privilege Abuse | `SE` | 4–5 |
| Data Exfiltration | `ED` | 5–6 |

These are illustrative event-pattern matches, not proof that a real-world attack has occurred.

---

## Technology Stack

| Area | Technologies |
|---|---|
| Backend | Python, Flask |
| Automata algorithm | Aho-Corasick, Trie, DFA |
| Frontend | React, TypeScript, Vite |
| UI / visualization | Tailwind CSS, Recharts, `@xyflow/react` |
| Database | SQLite |
| Backend testing | Pytest |
| Frontend testing | Vitest |
| Deployment | Vercel, GitHub |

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

### Prerequisites

- Python 3.10+
- Node.js and npm

### 1. Backend (Python / Flask / SQLite)

From the repository root:

```bash
cd backend
pip install -r requirements.txt
python app.py
```

The Flask API starts on `http://127.0.0.1:5000` and initializes the SQLite database automatically.

### 2. Frontend (React / TypeScript / Vite)

Open a second terminal from the repository root:

```bash
cd frontend
npm install
npm run dev
```

The Vite development server starts on `http://127.0.0.1:5173` and proxies `/api/*` requests to `http://127.0.0.1:5000`.

For a local production frontend that calls a separately hosted API, configure `VITE_API_BASE` to the API base URL before building.

---

## Running Tests

### Backend Tests (Pytest)

From the repository root:

```bash
python -m pytest backend/tests -v
```

### Frontend Tests & Production Build (Vitest + Vite)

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

---

## Repository

[GitHub – RAGHU0018/ThreatX](https://github.com/RAGHU0018/ThreatX)
