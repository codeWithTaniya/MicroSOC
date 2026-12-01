# MicroSOC

**Agentic AI-Powered Security Operations Center (Educational Simulation)**

> **Project Status:** **MVP + Phase 2 SOC Dashboard Complete (`82/82` tests passing).**
> All detection, investigation, MCP tool calls, and response actions operate strictly on **synthetic data** inside a safe local simulation. **No real networks, accounts, or files are modified.**

---

## Project Objective & Problem Statement

Modern organizations generate huge volumes of network and security logs every day. Security Operations Center (SOC) analysts often struggle with alert fatigue—manually sifting through thousands of routine events to find real threats like brute-force login attempts, unauthorized file modifications, or abnormal network transfers.

**MicroSOC** is a beginner-friendly, modular security monitoring and investigation simulation. It combines deterministic rule-based detection, unsupervised machine learning anomaly detection, a multi-agent LangGraph investigation workflow with mandatory human approval, Model Context Protocol (MCP) tools, and an interactive Streamlit SOC dashboard.

---

## Implemented Key Features

- **Synthetic Security Event Generation (`src/generator/`):** Generates validated `SecurityEvent` objects (`login`, `network`, and `file` events) with RFC 1918 private IPs, UTC ISO-8601 timestamps, and controlled consecutive failed-login bursts, saved in UTF-8 JSON Lines (`.jsonl`) format.
- **JSONL Ingestion & Feature Extraction (`src/ingestion/`, `src/processing/`):** Reads and validates JSONL logs line by line (`JSONLReader`), extracts 24 structured features per event (`FeatureExtractor`), and coordinates processing (`ProcessingPipeline`) without mutating raw events.
- **Rule-Based Threat Detection (`src/detection/rule_engine.py`):** Evaluates events against four configurable rules:
  - `RULE-001`: Consecutive failed login attempts from the same `source_ip` and `username`
  - `RULE-002`: Critical-severity events
  - `RULE-003`: High-volume network transfers or suspicious destination ports
  - `RULE-004`: Sensitive file writes/modifications or destructive file deletions
- **ML Anomaly Detection (`src/detection/ml_detector.py`):** Trains and loads a `scikit-learn` `IsolationForest` model (persisted with `joblib`) on non-constant numerical features to emit `ML-001` alerts with signed isolation scores (`decision_function()`, not probabilities).
- **LangGraph Multi-Agent Investigation (`src/agents/`):** Uses a `StateGraph` with `MemorySaver` checkpointing coordinated by a **Supervisor Agent** across:
  1. **Alert Triage Agent** — deterministically prioritizes combined Rule + ML alerts.
  2. **Investigation Agent** — correlates the selected alert against raw events by `event_id`, `source_ip`, and `username` without fabricating evidence.
  3. **Threat Analysis Agent** — produces a structured risk assessment, reasoning, and allowlisted simulated response recommendation.
  4. **Human Approval Gate** — pauses execution via LangGraph `interrupt()` when containment approval is required.
  5. **Simulated Response Logger** — records approved simulated actions or analyst rejections and compiles a final investigation report.
- **MCP Server & Client Integration (`src/mcp_tools/`):** Uses the official MCP Python SDK (`mcp==2.3.0` `MCPServer` over `stdio`) and `MicroSOCMCPClient` to expose four controlled tools: `get_alerts`, `get_event_details`, `get_investigation_report`, and `record_simulated_response` (which requires `approved=True` and an explicit action allowlist).
- **Streamlit SOC Dashboard (`dashboard/`, `.streamlit/config.toml`):** Dark cybersecurity interface with six sidebar sections powered by Altair (`6.3.0`, bundled with Streamlit) and live JSONL/LangGraph data:
  1. **SOC Overview** — KPI cards, Altair severity & Rule-vs-ML charts, and High-Priority Alert Spotlight with one-click investigation handoff.
  2. **Threat Monitoring & Alert Management** — Search (`alert_id`, `source_ip`, `username`), severity/type filters, Altair activity timeline over real UTC timestamps, top targeted IPs/usernames, and synchronized queue handoff.
  3. **Incident Investigation** — Incident header cards & severity badges, risk/confidence/priority cards, chronological Altair evidence timeline, correlated events table, and inline approval gate.
  4. **AI Agent Activity** — Real LangGraph 6-stage workflow trace (`completed`, `pending`, `interrupted`, `failed`), session investigation history, and honest MCP mode/tool telemetry visibility.
  5. **Human Approval & Simulated Response** — Pending-approval review card, supporting evidence preview, **Approve action** / **Reject action** controls, and duplicate-submission protection.
  6. **Response History** — Searchable/filterable persisted JSONL audit log of approved simulated responses, cleanly separated from active-session-only rejections.

---

## System Architecture & Workflow

```text
SyntheticLogGenerator ──▶ JSONLWriter ──▶ data/raw/security_events.jsonl
                                                    │
                    ┌───────────────────────────────┴───────────────────────────────┐
                    ▼                                                               ▼
          ProcessingPipeline                                                 RuleBasedDetector
  (JSONLReader ──▶ FeatureExtractor)                                       (RULE-001 to RULE-004)
                    │                                                               │
                    ▼                                                               │
    data/processed/processed_events.jsonl ──▶ MLThreatDetector (IsolationForest)    │
                                                    │                               │
                                                    └──────────────┬────────────────┘
                                                                   ▼
                                                     data/processed/alerts.jsonl
                                                                   │
                                                                   ▼
                                                Streamlit Dashboard (dashboard/app.py)
                                                                   │
                                                                   ▼
                                    LangGraph Workflow (Triage ─▶ Investigate ─▶ Analyze)
                                         │                              ▲
                   use_mcp=True (stdio)  │                              │ Direct / Dashboard mode (use_mcp=False):
                   MCPServer + Client    ▼                              │ reads preloaded alerts & events
                 Controlled Tool Layer (src/mcp_tools/tools.py) ────────┘
                                         │
                                         ▼
                               Human Approval Gate (interrupt / resume)
                                     ├── Approve ──▶ record_simulated_response (tools.py / MCP)
                                     │               ──▶ data/processed/simulated_responses.jsonl
                                     └── Reject  ──▶ Marked rejected_by_analyst
                                                     (Current dashboard session only; never persisted
                                                      as an approved response)
```

For a detailed module-by-module breakdown, see [docs/architecture.md](docs/architecture.md).

---

## Technology Stack

Verified against [requirements.txt](requirements.txt) and `.venv`:

- **Language:** Python 3.13 (`3.13.17` verified in `.venv`)
- **Machine Learning:** `scikit-learn==1.9.1` (pinned; installs `numpy` and `joblib`)
- **Agent Orchestration:** `langgraph==1.2.24` (pinned; `StateGraph`, `MemorySaver`, `interrupt`, `Command`)
- **Tool Protocol:** `mcp==2.3.0` (pinned; official MCP Python SDK, `MCPServer` and `stdio` client)
- **Dashboard & Charts:** `streamlit` (unpinned in `requirements.txt`; `1.67.0` verified in `.venv`) and `altair` (`6.3.0`, bundled with Streamlit; `pandas` also bundled)
- **Standard Library:** `unittest`, `json`, `dataclasses`, `pathlib`, `logging`, `datetime`, `uuid`, `random`

---

## Project Directory Structure

```text
MicroSOC/
├── .gitignore
├── AGENTS.md
├── README.md
├── requirements.txt
├── .streamlit/
│   └── config.toml                  # Dark cybersecurity theme configuration
├── config/
│   └── settings.py                  # Central Path definitions and project constants
├── dashboard/
│   ├── app.py                       # Streamlit 6-section SOC UI shell & routing
│   ├── charts.py                    # Dark-themed Altair chart builders
│   ├── helpers.py                   # Pure data loaders, analytics, sync, and LangGraph helpers
│   ├── ui.py                        # Reusable KPI cards, severity/status badges, safety banner
│   └── views/
│       ├── __init__.py
│       ├── agent_activity.py        # AI Agent Activity & LangGraph stage trace view
│       ├── approval.py              # Human Approval & Simulated Response view + shared panel
│       ├── history.py               # Response History view (persisted + session-only)
│       ├── investigation.py         # Incident Investigation view + evidence timeline
│       ├── monitoring.py            # Threat Monitoring & Alert Management view
│       ├── overview.py              # SOC Overview view & High-Priority Alert Spotlight
│       └── scaffolds.py             # Phase 2.1 scaffold helpers
├── data/
│   ├── models/
│   │   └── isolation_forest.joblib  # Saved Isolation Forest model bundle
│   ├── processed/
│   │   ├── alerts.jsonl             # Combined Rule + ML alerts
│   │   ├── processed_events.jsonl   # Extracted 24-feature JSONL records
│   │   └── simulated_responses.jsonl # Created on first approved simulated response
│   └── raw/
│       └── security_events.jsonl    # Raw synthetic SecurityEvent JSONL logs
├── docs/
│   ├── architecture.md              # Detailed system architecture and data contracts
│   └── demo_guide.md                # Step-by-step demo walkthrough
├── logs/
│   └── microsoc.log                 # Runtime application logs (gitignored)
├── src/
│   ├── __init__.py
│   ├── main.py                      # End-to-end CLI pipeline (generate, process, detect)
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── graph.py                 # LangGraph StateGraph builder, checkpointing, data loaders
│   │   ├── state.py                 # InvestigationState TypedDict and alert identifier helper
│   │   └── nodes/
│   │       ├── analyst.py           # Threat Analysis Agent
│   │       ├── approval.py          # Human Approval Gate (interrupt)
│   │       ├── investigator.py      # Investigation Agent (event correlation)
│   │       ├── response.py          # Simulated Response Logger & Final Report
│   │       ├── supervisor.py        # Workflow coordinator
│   │       └── triage.py            # Alert Triage Agent
│   ├── database/
│   │   └── __init__.py              # Reserved for future SQLite persistence
│   ├── detection/
│   │   ├── __init__.py
│   │   ├── ml_detector.py           # Isolation Forest anomaly detector (ML-001)
│   │   └── rule_engine.py           # Deterministic rule engine (RULE-001 to RULE-004)
│   ├── generator/
│   │   ├── __init__.py
│   │   ├── generator.py             # SyntheticLogGenerator
│   │   ├── schema.py                # SecurityEvent dataclass & validation
│   │   └── writer.py                # JSONLWriter
│   ├── ingestion/
│   │   ├── __init__.py
│   │   └── reader.py                # JSONLReader
│   ├── mcp_tools/
│   │   ├── __init__.py
│   │   ├── client.py                # MicroSOCMCPClient (stdio)
│   │   ├── server.py                # MCPServer exposing 4 safe tools
│   │   └── tools.py                 # Controlled tool implementations & allowlist
│   ├── processing/
│   │   ├── __init__.py
│   │   ├── feature_extractor.py     # 24-feature extractor
│   │   └── pipeline.py              # ProcessingPipeline
│   ├── response/
│   │   └── __init__.py              # Reserved for future response modules
│   └── utils/
│       ├── __init__.py
│       └── logger.py                # Terminal + file logger
└── tests/                           # 13 unittest modules (82 tests total)
```

---

## Setup & Commands (Windows PowerShell)

All commands below assume your PowerShell working directory is the `MicroSOC` repository root (for example, `cd path\to\MicroSOC`).

### 1. Create a Virtual Environment & Install Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Train & Save the Isolation Forest Model
`src/main.py` loads an already-saved model from `data/models/isolation_forest.joblib`. On a fresh environment without that file yet, generate an initial synthetic batch and train/save the model first:

```powershell
.\.venv\Scripts\python.exe -c "from src.generator.generator import SyntheticLogGenerator; from src.processing.feature_extractor import FeatureExtractor; from src.detection.ml_detector import MLThreatDetector; events = SyntheticLogGenerator(seed=42).generate_events(count=100); features = FeatureExtractor().extract_features(events); path = MLThreatDetector(contamination=0.1, random_state=42).train(features).save(); print('Saved model to:', path)"
```

*(If `data/raw/security_events.jsonl` already exists, you can also train from it by importing `from src.ingestion.reader import JSONLReader` and replacing `SyntheticLogGenerator(seed=42).generate_events(count=100)` with `JSONLReader('data/raw/security_events.jsonl').read()`.)*

### 3. Generate Logs, Extract Features, and Run Rule + ML Detection
```powershell
.\.venv\Scripts\python.exe -m src.main
```
This writes `data/raw/security_events.jsonl`, `data/processed/processed_events.jsonl`, and `data/processed/alerts.jsonl`.

### 4. Launch the Streamlit SOC Dashboard
```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard\app.py
```

### 5. Optional: Run the Local MCP Server (`stdio` transport)
```powershell
.\.venv\Scripts\python.exe -m src.mcp_tools.server
```
*(Waits on stdin/stdout for an MCP client connection; stop with `Ctrl+C`.)*

### 6. Run the Complete Test Suite
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

---

## Sample Demonstration Scenario

1. Launch the dashboard (`.\.venv\Scripts\python.exe -m streamlit run dashboard\app.py`).
2. Start on **SOC Overview** to inspect total/critical/high/ML KPI cards, Altair severity and Rule-vs-ML charts, and the **High-Priority Alert Spotlight**.
3. Switch to **Threat Monitoring & Alert Management** to explore the UTC activity timeline, top targeted IPs/usernames, and search/filter the queue, then click **Open in Investigation** on an available `RULE-001` alert (with default `SyntheticLogGenerator` data, typically `192.168.1.250` targeting `admin`).
4. In **Incident Investigation**, review the incident header and click **Investigate Selected Alert** to inspect risk level, confidence, recommended action, reasoning, and the chronological Altair evidence timeline.
5. Check **AI Agent Activity** to view the live LangGraph stage progression (`Supervisor`, `Triage`, `Investigate`, and `Analyze` marked `COMPLETED`; `Human Approval Gate` marked `INTERRUPTED`).
6. Open **Human Approval & Simulated Response**, review the pending-approval card, and click **Approve action** (persisted to `data/processed/simulated_responses.jsonl`), or investigate a second alert and click **Reject action** (recorded only in active `st.session_state` under **Response History**, never persisted as approved).

For the full walkthrough, see [docs/demo_guide.md](docs/demo_guide.md).

---

## Test Results

Verified across all 13 test modules in `tests/` using `.\.venv\Scripts\python.exe -B -m unittest discover -s tests -q`:

- **Total tests:** `82`
- **Passed:** `82`
- **Failed / Errors:** `0`

Coverage spans schema validation, synthetic generation, JSONL reading/writing, feature extraction, processing pipeline, rule engine, Isolation Forest ML detector, LangGraph foundation/agent logic/human approval, MCP tools/client integration, dashboard helpers/analytics/agent traces, and end-to-end integration tests.

---

## Limitations & Future Improvements

- **Synthetic, unlabeled data:** Current synthetic logs cover `login`, `network`, and `file` events (`SQLi` and `XSS` log types are not yet implemented). Because the dataset is unlabeled and Isolation Forest is unsupervised, ML outputs indicate statistical isolation rather than measured real-world detection accuracy.
- **Deterministic agent logic:** The LangGraph Triage, Investigation, and Threat Analysis agents use deterministic Python correlation and scoring rules; a live LLM API integration is not yet connected.
- **Storage, checkpointing & session state:** Alerts, features, and approved simulated responses are stored in local JSONL files, LangGraph uses in-memory `MemorySaver` checkpoints (paused approvals reset on server restart), and rejected dashboard decisions + AI Agent session activity history live only in `st.session_state` (cleared on full page refresh or server restart). Persistent **SQLite** storage (`src/database/`) is planned as a future milestone.
- **Sequence deep learning:** TensorFlow/Keras LSTM sequence detection is planned for future work and not yet implemented.

---

## Safety & Simulation Notice

MicroSOC is strictly an **educational simulation**. It processes only synthetic log files, validates tool actions against an explicit allowlist, requires human confirmation before recording containment actions, and **never** blocks real IPs, disables real accounts, or modifies host/network configuration.
