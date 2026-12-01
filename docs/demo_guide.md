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
2. Point out the dark KPI cards read from `data/processed/alerts.jsonl` and `data/processed/simulated_responses.jsonl`:
   - **Total Alerts**, **Critical Alerts**, **High Alerts**, **ML-Detected Alerts**
   - **Rule-Based Alerts**, **Medium / Low Alerts**, **Simulated Responses**
   - Altair **Severity Distribution** bar chart and **Rule-Based vs. ML Detection** donut chart.
3. Scroll to **High-Priority Alert Spotlight** to show top alerts ranked by severity and recency.

### Step B — Threat Monitoring & Alert Management (Selecting an Available `RULE-001` Alert)
1. In the sidebar, switch to **Threat Monitoring & Alert Management**.
2. Point out the **Security Activity Timeline** (Altair line chart built from actual UTC timestamps in `security_events.jsonl` and `alerts.jsonl`), plus **Top Targeted Source IPs** and **Top Targeted Usernames**.
3. Use **Search Alerts** (by Alert ID, Source IP, or Username) and the **Filter by Severity** / **Filter by Detection Type** controls to locate a **`RULE-001`** (`Brute Force Failed Logins`) alert:
   - With default `SyntheticLogGenerator` output (`python -m src.main`), this alert typically shows `source_ip = 192.168.1.250` and `username = admin`.
   - If that example IP or username is not present (for example, if you loaded a custom dataset or regenerated events), click any available **`RULE-001`** row in the queue table—or select it in the synchronized **Selected Queue Alert** dropdown. (If no `RULE-001` alert exists in your dataset, select any available `high` or `medium` rule alert such as `RULE-003` or `RULE-004`.)
4. Click **Open in Investigation** to hand off directly to **Incident Investigation** with that alert pre-selected.

### Step C — Incident Investigation & AI Agent Activity
1. Review the **Incident Header** (Alert ID, Severity badge, Detection Type, Source IP, Username) and click **Investigate Selected Alert**.
2. Show the LangGraph investigation results:
   - **Risk Level**, **Confidence**, **Priority Tier**, and **Recommended Action** (typically `simulate_block_ip` for multi-event brute-force `RULE-001` findings, or another allowlisted action depending on correlated evidence)
   - **Recommended Simulated Action & Reasoning** card and **Observed Findings & Patterns**
   - **Chronological Evidence Timeline** (Altair timestamped plot) and **Correlated Evidence** table pulled from `data/raw/security_events.jsonl`
3. Switch to **AI Agent Activity** in the sidebar to inspect the live LangGraph stage progression:
   - `Supervisor`, `Alert Triage`, `Investigation`, and `Threat Analysis` show **`COMPLETED`**
   - `Human Approval Gate` shows **`INTERRUPTED`** (`Paused at LangGraph interrupt()`)
   - `Simulated Response Logger` shows **`PENDING`**
   - Note **MCP Integration Mode** accurately reports `Direct Mode` (`use_mcp=False`) without fabricating stdio tool telemetry, and **Session Investigation Activity History** tracks the active thread.

### Step D — Human Approval & Simulated Response (Approve Path)
1. Switch to **Human Approval & Simulated Response** in the sidebar (or use the inline approval panel below the investigation results).
2. Review the **Pending Approval Review Card** (recommended action, target IP/user, AI reasoning, supporting evidence preview, and the **MANDATORY SAFETY GATE** banner).
3. Enter an **Analyst Name** (e.g., `soc_analyst`) and **Review Comments (Optional)** (e.g., `Confirmed brute-force attempts in correlated login logs`).
4. Click **Approve action**.
5. Show the **APPROVED (SIMULATED)** confirmation badge and updated KPI cards, and note that **AI Agent Activity** now shows `5/5 nodes` completed (`decision = approved`).
6. Switch to **Response History** in the sidebar to show the newly persisted entry inside **Approved Simulated Responses (Persisted JSONL)** (stored in `data/processed/simulated_responses.jsonl`).

### Step E — Demonstrate Human Rejection & Response History Filtering (Reject Path)
1. Return to **Incident Investigation** and select a second alert (for example, another `RULE-003` or `RULE-004` alert) using the synchronized table or **Selected Alert** dropdown.
2. Click **Investigate Selected Alert**.
3. Click **Reject action** in the Human Approval Gate.
4. Show the **REJECTED BY ANALYST** status badge (`rejected_by_analyst`, `simulated = False`).
5. Switch to **Response History** (and test **Search Response History** / **Filter by Action Type**):
   - Confirm the rejected decision appears **only** under **Rejected Decisions (Active Session Only)**, which is kept in active Streamlit session memory (`st.session_state`) and may disappear on a full browser refresh or server restart.
   - Confirm the rejected decision was **never** written to `data/processed/simulated_responses.jsonl` and is never presented as an approved simulated response.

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
Expected result: **`82` tests pass, `0` failures.**
