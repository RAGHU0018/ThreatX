# ThreatX — System Architecture

**Automata-Powered Network Intrusion Detection System** *(PS11)*

## 1. High-Level Overview

ThreatX is a modular, locally executed **Automata-Powered Network Intrusion Detection System** built for **PS11 (Atria Institute of Technology – Theory of Computation Hackathon)**. It pairs a mathematically strict **Aho-Corasick Combined Deterministic Finite Automaton (DFA)** in Python with a Flask REST API, SQLite persistence, and a React + TypeScript cybersecurity operations UI.

## 2. System Architecture Diagram

```mermaid
flowchart TB
    subgraph FE["Frontend (React + TypeScript + Vite + Tailwind)"]
        UI1["Overview Dashboard (Recharts)"]
        UI2["Traffic Simulator (Simulated Only)"]
        UI3["Intrusion Detection Scanner"]
        UI4["DFA Visualizer (React Flow)"]
        UI5["Signature Manager / Alerts / History"]
    end

    subgraph API["Backend API (Flask + Flask-CORS)"]
        R1["/api/detect & /api/simulate"]
        R2["/api/automaton"]
        R3["/api/signatures (CRUD + Rebuild)"]
        R4["/api/dashboard, /api/alerts, /api/scans, /api/reports/export"]
    end

    subgraph ENGINE["Modular Automata Engine (Pure Python)"]
        E1["PatternTrie (trie.py)"]
        E2["Failure Links & Output Propagation (transitions.py)"]
        E3["Complete DFA δ: Q × Σ → Q (aho_corasick.py)"]
        E4["IntrusionDetector Facade (detector.py)"]
    end

    subgraph DB["Persistence (SQLite)"]
        D1["signatures table"]
        D2["scans table"]
        D3["alerts table"]
    end

    FE -->|"REST JSON / CSV"| API
    R1 --> E4
    R2 --> E4
    R3 --> E4
    E1 --> E2 --> E3 --> E4
    API <-->|"sqlite3"| DB
```

## 3. Modular Layer Responsibilities

1. **Automata Engine (`backend/automata/`)**: Completely independent of Flask and SQLite. Responsible for validating symbols against $\Sigma = \{F, S, P, E, D, X\}$, constructing the combined prefix trie, computing BFS failure links, propagating `Output(q)`, resolving the total transition table $\delta: Q \times \Sigma \to Q$, and scanning input sequences with exact 1-based match positions and execution traces.
2. **Database Layer (`backend/database/`)**: Manages SQLite schema initialization, default educational signature seeding, scan & alert persistence, dashboard aggregation queries, and demo data reset.
3. **REST API (`backend/routes/`)**: Exposes clean HTTP endpoints with strict validation (HTTP 400 for invalid symbols/empty inputs, HTTP 409 for duplicate signatures, HTTP 404 for missing records) and automatic DFA rebuilding whenever signatures are created, edited, toggled, or deleted.
4. **Frontend (`frontend/src/`)**: Provides 8 functional views including live interactive React Flow DFA rendering driven directly by `/api/automaton` and step-by-step transition trace playback.

## 4. API Endpoints Summary

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Service health check, alphabet, and active automaton metrics |
| `GET` | `/api/dashboard` | Dynamic KPI metrics, attack distribution, event activity, recent scans/alerts |
| `POST` | `/api/dashboard/reset` | Reset scan/alert demo data and restore default signatures |
| `GET` | `/api/automaton` | Serialize formal DFA $M = (Q, \Sigma, \delta, q_0, F)$ for visualization |
| `POST` | `/api/detect` | Scan an event sequence, persist scan & alerts, return matches and state trace |
| `POST` | `/api/simulate` | Generate SIMULATED traffic scenarios or random streams (optionally auto-scan) |
| `GET` | `/api/signatures` | List all configured attack signatures |
| `POST` | `/api/signatures` | Create signature, validate against $\Sigma$, and rebuild DFA |
| `PUT` | `/api/signatures/{id}` | Edit or toggle signature and rebuild DFA |
| `DELETE` | `/api/signatures/{id}` | Remove signature and rebuild DFA |
| `GET` | `/api/scans` | List persisted scan history |
| `GET` | `/api/scans/{id}` | Retrieve scan details including step-by-step DFA trace |
| `GET` | `/api/alerts` | List security alerts with severity, attack type, date, and status filters |
| `PUT` | `/api/alerts/{id}/review` | Mark alert as Reviewed or Unreviewed |
| `GET` | `/api/reports/export` | Download scan history report as CSV |
