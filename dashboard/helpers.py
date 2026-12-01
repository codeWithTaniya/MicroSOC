"""Pure data-loading, table formatting, and investigation helpers for MicroSOC."""

from collections import Counter
from collections.abc import Mapping, Sequence
import json
from pathlib import Path
from typing import Any
import uuid

from config.settings import PROCESSED_DATA_DIR, RAW_DATA_DIR
from src.agents.graph import (
    build_investigation_graph,
    load_alerts_jsonl,
    resume_investigation,
)
from src.agents.state import create_initial_state, extract_alert_identifiers
from src.ingestion.reader import JSONLReader
from src.mcp_tools.tools import (
    DEFAULT_SIMULATED_RESPONSES_PATH,
    record_simulated_response,
)

DEFAULT_ALERTS_PATH = PROCESSED_DATA_DIR / "alerts.jsonl"
DEFAULT_EVENTS_PATH = RAW_DATA_DIR / "security_events.jsonl"


def load_dashboard_alerts(
    alerts_path: str | Path = DEFAULT_ALERTS_PATH,
) -> tuple[list[dict[str, Any]], str | None]:
    """Load alerts from JSONL safely, returning (alerts, status_message)."""
    target_path = Path(alerts_path)
    if not target_path.exists():
        return [], f"Alerts file not found: {target_path}"

    try:
        alerts = load_alerts_jsonl(target_path)
    except (OSError, ValueError) as exc:
        return [], f"Unable to read alerts from {target_path}: {exc}"

    if not alerts:
        return [], f"No alerts found in {target_path}."

    return alerts, None


def compute_alert_overview(alerts: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """Compute real overview counts from loaded alert dictionaries."""
    severity_counts = Counter(
        str(alert.get("severity", "")).strip().lower() for alert in alerts
    )

    rule_based = 0
    ml_based = 0
    for alert in alerts:
        rule_id = str(alert.get("rule_id", "")).strip().upper()
        if rule_id.startswith("RULE-"):
            rule_based += 1
        elif rule_id == "ML-001":
            ml_based += 1

    return {
        "total_alerts": len(alerts),
        "critical": severity_counts.get("critical", 0),
        "high": severity_counts.get("high", 0),
        "medium": severity_counts.get("medium", 0),
        "low": severity_counts.get("low", 0),
        "rule_based": rule_based,
        "ml_based": ml_based,
    }


def detect_alert_source(rule_id: str) -> str:
    """Classify an alert rule_id as Rule-Based, ML Anomaly, or Other."""
    normalized = rule_id.strip().upper()
    if normalized.startswith("RULE-"):
        return "Rule-Based"
    if normalized == "ML-001":
        return "ML Anomaly"
    return "Other"


def build_alert_table_rows(
    alerts: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Normalize Rule and ML alerts into display rows for a selectable table."""
    rows: list[dict[str, Any]] = []
    for idx, alert in enumerate(alerts):
        alert_dict = dict(alert)
        rule_id = str(alert_dict.get("rule_id") or "unknown")
        identifiers = extract_alert_identifiers(alert_dict)
        event_ids = identifiers["event_ids"]

        alert_id = alert_dict.get("alert_id")
        if not alert_id:
            alert_id = f"{rule_id}-{event_ids[0]}" if event_ids else f"{rule_id}-{idx + 1}"

        rows.append(
            {
                "index": idx,
                "alert_id": str(alert_id),
                "rule_id": rule_id,
                "detection_type": detect_alert_source(rule_id),
                "severity": str(alert_dict.get("severity") or "unknown"),
                "timestamp": str(alert_dict.get("timestamp") or ""),
                "source_ip": ", ".join(identifiers["source_ips"]) or "—",
                "username": ", ".join(identifiers["usernames"]) or "—",
                "description": str(alert_dict.get("description") or ""),
            }
        )
    return rows


def investigate_selected_alert(
    alert: Mapping[str, Any] | None,
    events_path: str | Path = DEFAULT_EVENTS_PATH,
    thread_id: str | None = None,
) -> dict[str, Any]:
    """Run the existing LangGraph investigation workflow for one selected alert."""
    if not isinstance(alert, Mapping) or not alert:
        return {
            "status": "error",
            "error": "No alert selected for investigation.",
            "thread_id": None,
            "evidence": [],
            "investigation_findings": {},
            "investigation_summary": "",
            "threat_assessment": {},
        }

    target_events_path = Path(events_path)
    if not target_events_path.exists():
        return {
            "status": "error",
            "error": f"Security events file not found: {target_events_path}",
            "thread_id": None,
            "evidence": [],
            "investigation_findings": {},
            "investigation_summary": "",
            "threat_assessment": {},
        }

    try:
        raw_events = JSONLReader(target_events_path).read()
    except (OSError, ValueError) as exc:
        return {
            "status": "error",
            "error": f"Unable to read security events from {target_events_path}: {exc}",
            "thread_id": None,
            "evidence": [],
            "investigation_findings": {},
            "investigation_summary": "",
            "threat_assessment": {},
        }

    active_thread_id = thread_id or f"dashboard-inv-{uuid.uuid4().hex[:10]}"
    initial_state = create_initial_state(
        alerts=[dict(alert)],
        events=[event.to_dict() for event in raw_events],
        use_mcp=False,
    )

    try:
        graph = build_investigation_graph()
        result = graph.invoke(
            initial_state,
            config={"configurable": {"thread_id": active_thread_id}},
        )
    except Exception as exc:
        return {
            "status": "error",
            "error": f"Investigation workflow failed: {exc}",
            "thread_id": active_thread_id,
            "evidence": [],
            "investigation_findings": {},
            "investigation_summary": "",
            "threat_assessment": {},
        }

    status = "awaiting_approval" if "__interrupt__" in result else "completed"
    return {
        "status": status,
        "error": None,
        "graph": graph,
        "thread_id": active_thread_id,
        "selected_alert": result.get("selected_alert"),
        "triage_summary": result.get("triage_summary", ""),
        "investigation_summary": result.get("investigation_summary", ""),
        "evidence": result.get("evidence", []),
        "investigation_findings": result.get("investigation_findings", {}),
        "threat_assessment": result.get("threat_assessment", {}),
        "approval_decision": result.get("approval_decision", {}),
        "simulated_response": result.get("simulated_response", {}),
        "final_report": result.get("final_report", {}),
    }


def submit_investigation_decision(
    investigation_result: Mapping[str, Any] | None,
    approved: bool,
    reviewer: str = "soc_analyst",
    comment: str = "",
    responses_path: str | Path = DEFAULT_SIMULATED_RESPONSES_PATH,
) -> dict[str, Any]:
    """Resume a paused LangGraph investigation with analyst approval or rejection."""
    if not isinstance(investigation_result, Mapping):
        return {
            "status": "error",
            "error": "No investigation session found.",
        }

    current_status = investigation_result.get("status")
    if current_status != "awaiting_approval":
        return {
            **dict(investigation_result),
            "status": current_status or "error",
            "error": "This investigation is not awaiting approval (duplicate submission blocked).",
        }

    graph = investigation_result.get("graph")
    thread_id = investigation_result.get("thread_id")
    if graph is None or not thread_id:
        return {
            **dict(investigation_result),
            "status": "error",
            "error": "Missing LangGraph checkpoint or thread_id for resuming approval.",
        }

    clean_reviewer = reviewer.strip() if isinstance(reviewer, str) and reviewer.strip() else "soc_analyst"
    clean_comment = comment.strip() if isinstance(comment, str) else ""

    try:
        resumed = resume_investigation(
            graph=graph,
            thread_id=str(thread_id),
            approved=bool(approved),
            reviewer=clean_reviewer,
            comment=clean_comment,
        )
    except Exception as exc:
        return {
            **dict(investigation_result),
            "status": "error",
            "error": f"Failed to resume LangGraph approval workflow: {exc}",
        }

    approval_decision = dict(resumed.get("approval_decision", {}))
    simulated_response = dict(resumed.get("simulated_response", {}))
    final_report = dict(resumed.get("final_report", {}))
    threat_assessment = dict(resumed.get("threat_assessment", {}))

    # Persist only analyst-approved simulated actions using the controlled tool layer
    if approval_decision.get("approved") is True and simulated_response.get("status") == "simulated_executed":
        target = threat_assessment.get("target") or {}
        record_res = record_simulated_response(
            action=str(simulated_response.get("action", "")),
            target_ip=target.get("source_ip") if isinstance(target, dict) else None,
            target_user=target.get("username") if isinstance(target, dict) else None,
            approved=True,
            reviewer=clean_reviewer,
            notes=clean_comment,
            output_path=responses_path,
        )
        simulated_response["persisted"] = bool(record_res.get("recorded", False))
        simulated_response["persistence_status"] = record_res.get("status")
        if record_res.get("output_path"):
            simulated_response["output_path"] = record_res["output_path"]
        if not record_res.get("recorded", False):
            return {
                **dict(investigation_result),
                "status": "error",
                "error": record_res.get("reason") or "Failed to record approved simulated response.",
                "approval_decision": approval_decision,
                "simulated_response": simulated_response,
                "final_report": final_report,
            }

    return {
        **dict(investigation_result),
        "status": "completed",
        "error": None,
        "selected_alert": resumed.get("selected_alert"),
        "triage_summary": resumed.get("triage_summary", ""),
        "investigation_summary": resumed.get("investigation_summary", ""),
        "evidence": resumed.get("evidence", []),
        "investigation_findings": resumed.get("investigation_findings", {}),
        "threat_assessment": threat_assessment,
        "approval_decision": approval_decision,
        "simulated_response": simulated_response,
        "final_report": final_report,
    }


def load_simulated_response_history(
    responses_path: str | Path = DEFAULT_SIMULATED_RESPONSES_PATH,
) -> tuple[list[dict[str, Any]], str | None]:
    """Load persisted simulated response entries safely, newest first."""
    target_path = Path(responses_path)
    if not target_path.exists():
        return [], "No simulated responses recorded yet."

    entries: list[dict[str, Any]] = []
    try:
        with target_path.open("r", encoding="utf-8") as handle:
            for line_number, raw_line in enumerate(handle, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                record = json.loads(stripped)
                if not isinstance(record, dict):
                    raise ValueError(
                        f"Line {line_number}: Expected JSON object, got {type(record).__name__}."
                    )
                entries.append(record)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return [], f"Unable to read simulated responses from {target_path}: {exc}"

    if not entries:
        return [], "No simulated responses recorded yet."

    entries.reverse()
    return entries, None
