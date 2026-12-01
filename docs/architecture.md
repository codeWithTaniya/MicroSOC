# MicroSOC Architecture

This document explains how MicroSOC components fit together, what data formats flow between them, and where safety boundaries are enforced.

---

## 1. High-Level Data & Control Flow

```mermaid
flowchart TD
    GEN["SyntheticLogGenerator<br/>(src/generator/generator.py)"] -->|"SecurityEvent list"| WRITER["JSONLWriter<br/>(src/generator/writer.py)"]
    WRITER --> RAW[("data/raw/security_events.jsonl")]

    RAW -->|"JSONLReader"| PIPE["ProcessingPipeline<br/>(src/processing/pipeline.py)"]
    PIPE -->|"FeatureExtractor (24 fields)"| PROC[("data/processed/processed_events.jsonl")]

    RAW -->|"SecurityEvent objects"| RULES["RuleBasedDetector<br/>(RULE-001 to RULE-004)"]
    PROC -->|"18 numeric features"| ML["MLThreatDetector<br/>(IsolationForest: ML-001)"]
    MODEL[("data/models/isolation_forest.joblib")] --> ML

    RULES --> ALERTS[("data/processed/alerts.jsonl")]
    ML --> ALERTS

    ALERTS --> DASH["Streamlit Dashboard<br/>(dashboard/app.py + helpers.py)"]
    RAW --> DASH

    DASH -->|"Investigate (use_mcp=False, preloaded alert & events)"| SUP["LangGraph Supervisor<br/>(MemorySaver Checkpointer)"]
    SUP --> TRI["Alert Triage Agent"]
    TRI --> INV["Investigation Agent<br/>(Correlates raw events)"]
    INV --> ANA["Threat Analysis Agent<br/>(Risk + Allowlisted Action)"]
    ANA --> GATE{"Human Approval Gate<br/>(LangGraph interrupt)"}
    GATE -->|"Approve"| RESP["Simulated Response Logger"]
    GATE -->|"Reject"| REJ["Marked rejected_by_analyst<br/>(Never persisted as approved;<br/>UI stores in st.session_state only)"]

    subgraph MCP["MCP Client / Server Path (use_mcp=True or direct report fetch)"]
        CLIENT["MicroSOCMCPClient<br/>(src/mcp_tools/client.py, stdio)"] -->|"get_alerts / get_event_details /<br/>get_investigation_report / record_simulated_response"| SERVER["MCPServer<br/>(src/mcp_tools/server.py)"]
        SERVER --> TOOLS["Controlled Tool Layer<br/>(src/mcp_tools/tools.py)"]
    end

    TRI -.->|"use_mcp=True (if alerts empty)"| CLIENT
    INV -.->|"use_mcp=True (if events empty)"| CLIENT
    RESP -.->|"use_mcp=True & approved=True"| CLIENT
    TOOLS <-->|"Reads alerts / events"| ALERTS
    TOOLS <-->|"Reads raw events"| RAW

    RESP -->|"Dashboard direct tool call<br/>(approved=True)"| TOOLS
    TOOLS -->|"Writes only when approved=True<br/>and action in allowlist"| SIM[("data/processed/simulated_responses.jsonl")]
    SIM --> DASH
```

---

## 2. Module Responsibilities & Data Contracts

### Configuration & Logging
- [config/settings.py](../config/settings.py): Centralizes `PROJECT_ROOT`, `DATA_DIR`, `RAW_DATA_DIR`, `PROCESSED_DATA_DIR`, `MODELS_DIR`, `LOGS_DIR`, and `DATABASE_PATH`.
- [src/utils/logger.py](../src/utils/logger.py): Provides `get_logger(name)` writing formatted logs to both the terminal and `logs/microsoc.log`.

### Synthetic Log Generation (`src/generator/`)
- [schema.py](../src/generator/schema.py): Defines `SecurityEvent` (`event_id`, `timestamp`, `event_type`, `source_ip`, `username`, `severity`, `details`) and enforces:
  - `event_type` in `("login", "network", "file")`
  - `severity` in `("low", "medium", "high", "critical")`
  - Timezone-aware ISO-8601 `timestamp`
  - Nullable `source_ip` and `username` (`None` or non-empty string)
- [generator.py](../src/generator/generator.py): `SyntheticLogGenerator` emits RFC 1918 private IPs, UTC timestamps, event-specific `details`, and a consecutive failed-login burst (`192.168.1.250`, user `admin`) for brute-force testing.
- [writer.py](../src/generator/writer.py): `JSONLWriter` serializes `SecurityEvent.to_dict()` one JSON object per line.

### Ingestion & Feature Extraction (`src/ingestion/`, `src/processing/`)
- [reader.py](../src/ingestion/reader.py): `JSONLReader` parses JSONL line by line, validating every line against `SecurityEvent` and reporting exact line numbers on malformed JSON or invalid fields.
- [feature_extractor.py](../src/processing/feature_extractor.py): `FeatureExtractor` converts each `SecurityEvent` into 24 deterministic fields (6 metadata/text fields + 18 numeric/binary features) without modifying the input objects.
- [pipeline.py](../src/processing/pipeline.py): `ProcessingPipeline` connects `JSONLReader` $\rightarrow$ `FeatureExtractor` $\rightarrow$ `data/processed/processed_events.jsonl`.

### Dual-Layer Threat Detection (`src/detection/`, `src/main.py`)
1. **Rule-Based Detection ([rule_engine.py](../src/detection/rule_engine.py)):**
   - Operates on `SecurityEvent` objects (and internally runs `FeatureExtractor`).
   - Rules: `RULE-001` (consecutive failed logins), `RULE-002` (critical severity), `RULE-003` (high data volume `> 50000` bytes or suspicious ports `23, 445, 3389`), `RULE-004` (sensitive file tampering or file deletion).
   - Emits deduplicated `Alert` objects.
2. **ML Anomaly Detection ([ml_detector.py](../src/detection/ml_detector.py)):**
   - Operates on extracted feature dictionaries (`ML_FEATURE_COLUMNS`, excluding the 6 text/metadata fields).
   - Skips invalid/missing/`NaN`/`inf` records safely, drops zero-variance columns before training, fits `IsolationForest(random_state=42)`, and persists via `joblib`.
   - Emits `MLAlert` (`ML-001`) when `predict()` returns `-1`, attaching `decision_function()` as `anomaly_score` (negative `< 0` means anomaly; **not** a probability).
3. **Combined Entry Point ([src/main.py](../src/main.py)):**
   - `run_processing_and_detection()` runs `ProcessingPipeline`, `RuleBasedDetector`, and `MLThreatDetector` (loaded from `data/models/isolation_forest.joblib`), saving combined alerts to `data/processed/alerts.jsonl`.

### LangGraph Multi-Agent Investigation (`src/agents/`)
- [state.py](../src/agents/state.py): Defines `InvestigationState` and `extract_alert_identifiers()` (which normalizes `RULE-*` list fields and `ML-001` `event_id`/`context` fields).
- [graph.py](../src/agents/graph.py): Compiles `build_investigation_graph()` with `MemorySaver` checkpointing and exposes `start_investigation()`, `resume_investigation()`, `run_investigation_workflow()`, and `fetch_investigation_report_via_mcp()`.
- [supervisor.py](../src/agents/nodes/supervisor.py): Routes deterministically through `triage` $\rightarrow$ `investigate` $\rightarrow$ `analyze` $\rightarrow$ `approval` $\rightarrow$ `response` $\rightarrow$ `END`.
- [triage.py](../src/agents/nodes/triage.py): Scores and prioritizes alerts deterministically (calling `MicroSOCMCPClient().get_alerts()` when `use_mcp=True` and `alerts` is empty).
- [investigator.py](../src/agents/nodes/investigator.py): Correlates the selected alert against raw events by `event_id`, `source_ip`, and `username` (calling `MicroSOCMCPClient().get_event_details()` when `use_mcp=True` and `events` is empty), recording only observed evidence and patterns.
- [analyst.py](../src/agents/nodes/analyst.py): Produces `threat_assessment` with `risk_level`, `confidence`, `reasoning`, and an allowlisted `recommended_simulated_action`.
- [approval.py](../src/agents/nodes/approval.py): Calls LangGraph `interrupt()` when `requires_human_approval` is `True`, pausing execution in `MemorySaver` until resumed via `Command(resume=...)`.
- [response.py](../src/agents/nodes/response.py): Sets `simulated_response` to `simulated_executed` (only when `approval_required and approved`, calling `MicroSOCMCPClient().record_simulated_response(..., approved=True)` when `use_mcp=True`), `rejected_by_analyst` (`simulated=False`, never calling `record_simulated_response`), or `no_action_needed`, and compiles `final_report`.

### MCP Server & Client (`src/mcp_tools/`)
- [tools.py](../src/mcp_tools/tools.py): Implements `get_alerts`, `get_event_details`, `get_investigation_report`, and `record_simulated_response`.
- [server.py](../src/mcp_tools/server.py): Registers all four tools on `mcp.server.mcpserver.MCPServer("MicroSOC")` using `stdio` transport.
- [client.py](../src/mcp_tools/client.py): `MicroSOCMCPClient` connects over `stdio` via `StdioServerParameters` and `ClientSession`, returning structured `status="mcp_error"` dicts if the server is unavailable.

### Streamlit Dashboard (`dashboard/`)
- [helpers.py](../dashboard/helpers.py): Pure Python helpers for loading alerts, computing overview counts, normalizing table rows, running `investigate_selected_alert()` (`use_mcp=False` on preloaded dashboard data), resuming decisions via `submit_investigation_decision()` (persisting via `tools.record_simulated_response` only when `approved is True` and `status == "simulated_executed"`), and reading `simulated_responses.jsonl`.
- [app.py](../dashboard/app.py): Streamlit UI presenting **SOC Overview**, **Alert Investigation**, and **Human Approval & Responses**.

---

## 3. Safety Boundaries

- **Simulation only:** No OS firewall commands, account modifications, or file-system deletions are ever executed.
- **Explicit allowlist:** `record_simulated_response` only accepts `simulate_block_ip`, `simulate_rate_limit_ip`, `simulate_lock_or_review_account`, `flag_for_analyst_review`, and `monitor_only`.
- **Mandatory human approval:** `record_simulated_response` rejects any call where `approved is not True`. Rejected analyst decisions produce `status="rejected_by_analyst"` (`simulated=False`), are never persisted to `data/processed/simulated_responses.jsonl`, and are displayed in the Streamlit UI from active session state (`st.session_state["session_decisions"]`) only.
