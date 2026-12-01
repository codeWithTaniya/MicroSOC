# MicroSOC Demo Guide

Use this step-by-step guide to run a live demonstration of MicroSOC in Windows PowerShell.  
Every security action in this demo is **simulated**—nothing touches real networks, accounts, or system files.  
See also [README.md](../README.md) and [docs/architecture.md](architecture.md).

---

## 1. Prerequisites (One-Time Setup)

Open PowerShell in the `MicroSOC` repository root (for example, `cd path\to\MicroSOC`):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

If `data\models\isolation_forest.joblib` does not exist yet, train and save the Isolation Forest model first (`MLThreatDetector.train(features).save()` writes to `data\models\isolation_forest.joblib` by default):

```powershell
.\.venv\Scripts\python.exe -c "from src.generator.generator import SyntheticLogGenerator; from src.processing.feature_extractor import FeatureExtractor; from src.detection.ml_detector import MLThreatDetector; events = SyntheticLogGenerator(seed=42).generate_events(count=100); features = FeatureExtractor().extract_features(events); path = MLThreatDetector(contamination=0.1, random_state=42).train(features).save(); print('Saved model to:', path)"
```

---

## 2. Generate Synthetic Logs & Run Detection

Run the main pipeline to generate 100 synthetic events, extract features, and produce combined Rule + ML alerts:

```powershell
.\.venv\Scripts\python.exe -m src.main
```

Expected outputs created/updated in `data/`:
- `data\raw\security_events.jsonl` (`100` synthetic events)
- `data\processed\processed_events.jsonl` (`100` extracted feature rows)
- `data\processed\alerts.jsonl` (combined `RULE-*` and `ML-001` alerts)

---

## 3. Launch the Streamlit SOC Dashboard

Start the dashboard from the `MicroSOC` repository root:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard\app.py
```

Open the local URL printed by Streamlit (typically `http://localhost:8501`).

---

## 4. Live Demo Walkthrough

### Step A — SOC Overview
1. Start on the **SOC Overview** view.
2. Point out the real KPI metrics read from `data/processed/alerts.jsonl`:
   - **Total Alerts**, **High / Medium / Low / Critical Severity**
   - **Rule-Based Alerts** vs. **ML-Based Alerts (ML-001)**
   - Severity Breakdown and Detection Source Breakdown bar charts.

### Step B — Alert Investigation (Selecting an Available `RULE-001` Alert)
1. In the sidebar, switch to **Alert Investigation**.
2. Narrow the table using **Filter by Detection Type** (keep `Rule-Based` selected) and **Filter by Severity** (for example `high`, or leave all severities selected).
3. Inspect the `rule_id`, `source_ip`, and `username` columns in the table to find a **`RULE-001`** (`Consecutive Failed Logins` / brute-force) alert:
   - With default `SyntheticLogGenerator` output (`python -m src.main`), this alert typically shows `source_ip = 192.168.1.250` and `username = admin`.
   - If that example IP or username is not present (for example, if you loaded a custom dataset or regenerated events with different parameters), click any available **`RULE-001`** row in the table—or select any available `RULE-001` entry in the **Selected Alert** dropdown. (If no `RULE-001` alert exists in your dataset, select any available `high` or `medium` rule alert such as `RULE-003` or `RULE-004`.)
4. Click **Investigate Selected Alert**.
5. Show the LangGraph agent outputs:
   - **Risk Level**, **Confidence**, and **Recommended Action** (typically `simulate_block_ip` for multi-event brute-force `RULE-001` alerts, or another allowlisted action depending on the correlated findings)
   - **Investigation Summary** & **Reasoning**
   - **Observed Findings & Patterns** (e.g., multiple failed login attempts)
   - **Correlated Events / Evidence** table pulled from `data/raw/security_events.jsonl`

### Step C — Demonstrate Human Approval
1. Scroll to the **Human Approval Gate (Simulated Response Only)** section (which displays `PENDING APPROVAL`).
2. Enter an analyst name (e.g., `soc_analyst`) and an optional note (e.g., `Confirmed brute-force attempts in correlated login logs`).
3. Click **Approve action**.
4. Show the **APPROVED (Simulated Only)** confirmation banner and note that the approval buttons disappear immediately to prevent duplicate submissions.
5. Switch to **Human Approval & Responses** in the sidebar to show the newly persisted entry inside **Simulated Response History** (stored in `data/processed/simulated_responses.jsonl`).

### Step D — Demonstrate Human Rejection
1. Return to **Alert Investigation** and choose a second alert (for example, another `RULE-003` or `RULE-004` alert) using the table or **Selected Alert** dropdown.
2. Click **Investigate Selected Alert**.
3. Click **Reject action** in the Human Approval Gate.
4. Show the **REJECTED BY ANALYST** status banner (`rejected_by_analyst`, `simulated = False`).
5. Switch to **Human Approval & Responses** to confirm:
   - The rejected decision appears only under **Rejected Decisions (Current Session — Not Recorded as Approved)**, which is kept in active Streamlit session state (`st.session_state`) and clears if the session refreshes or restarts.
   - The rejected action is **never** written to `data/processed/simulated_responses.jsonl` and is never recorded as an approved simulated response.

---

## 5. Optional: Verify MCP Server & Automated Tests

### Inspect the MCP Stdio Server
To start the local MCP server (used by MCP clients over standard input/output):

```powershell
.\.venv\Scripts\python.exe -m src.mcp_tools.server
```
Press `Ctrl+C` to stop it when finished.

### Run the Full Automated Test Suite
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
Expected result: **`75` tests pass, `0` failures.**
