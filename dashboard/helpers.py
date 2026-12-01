"""Pure data-loading, table formatting, and investigation helpers for MicroSOC."""

from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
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


def load_dashboard_events(
    events_path: str | Path = DEFAULT_EVENTS_PATH,
) -> tuple[list[dict[str, Any]], str | None]:
    """Load raw security events from JSONL safely, returning (events, status_message)."""
    target_path = Path(events_path)
    if not target_path.exists():
        return [], f"Security events file not found: {target_path}"

    try:
        raw_events = JSONLReader(target_path).read()
    except (OSError, ValueError) as exc:
        return [], f"Unable to read security events from {target_path}: {exc}"

    if not raw_events:
        return [], f"No security events found in {target_path}."

    return [event.to_dict() for event in raw_events], None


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


def sync_alert_selection(
    filtered_rows: Sequence[Mapping[str, Any]],
    table_selected_rows: Sequence[int] | None,
    prev_table_rows: Sequence[int] | None,
    current_dropdown_index: int | None,
) -> tuple[int | None, list[int]]:
    """Keep dataframe row clicks and dropdown selection synchronized.

    Returns ``(selected_alert_index, normalized_table_rows)`` so a dataframe row
    click updates the dropdown, while a subsequent dropdown change is preserved
    until the dataframe selection itself changes.
    """
    available_indices = [int(row["index"]) for row in filtered_rows]
    if not available_indices:
        return None, []

    current_table = [int(pos) for pos in (table_selected_rows or [])]
    previous_table = [int(pos) for pos in (prev_table_rows or [])]

    if current_table != previous_table and current_table:
        chosen_pos = current_table[0]
        if 0 <= chosen_pos < len(available_indices):
            return available_indices[chosen_pos], current_table

    if current_dropdown_index in available_indices:
        return int(current_dropdown_index), current_table

    if current_table:
        chosen_pos = current_table[0]
        if 0 <= chosen_pos < len(available_indices):
            return available_indices[chosen_pos], current_table

    return available_indices[0], current_table


def filter_alert_rows(
    rows: Sequence[Mapping[str, Any]],
    severities: Sequence[str] | None = None,
    detection_types: Sequence[str] | None = None,
    search_query: str = "",
) -> list[dict[str, Any]]:
    """Filter normalized alert rows by severity, detection type, and search text.

    Searches case-insensitively across ``alert_id``, ``source_ip``, and ``username``.
    """
    if not rows:
        return []

    allowed_severities: set[str] | None = (
        {str(item).strip().lower() for item in severities}
        if severities is not None
        else None
    )
    allowed_types: set[str] | None = (
        {str(item).strip().lower() for item in detection_types}
        if detection_types is not None
        else None
    )
    needle = str(search_query or "").strip().lower()

    filtered: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue

        row_severity = str(row.get("severity") or "").strip().lower()
        if allowed_severities is not None and row_severity not in allowed_severities:
            continue

        row_type = str(row.get("detection_type") or "").strip().lower()
        if allowed_types is not None and row_type not in allowed_types:
            continue

        if needle:
            haystack = " ".join(
                (
                    str(row.get("alert_id") or ""),
                    str(row.get("source_ip") or ""),
                    str(row.get("username") or ""),
                )
            ).lower()
            if needle not in haystack:
                continue

        filtered.append(dict(row))

    return filtered


_SEVERITY_ORDER: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}


def _parse_iso_timestamp(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime, or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = f"{normalized[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _clean_entity(value: Any) -> str | None:
    """Return a trimmed entity string, filtering out empty or placeholder markers."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or cleaned == "—":
        return None
    return cleaned


def compute_monitoring_analytics(
    alerts: Sequence[Mapping[str, Any]],
    events: Sequence[Mapping[str, Any]] | None = None,
    top_n: int = 5,
) -> dict[str, Any]:
    """Compute real monitoring analytics from alerts and optional raw events."""
    limit = max(1, int(top_n))
    valid_alerts = [dict(a) for a in (alerts or []) if isinstance(a, Mapping)]
    valid_events = [dict(e) for e in (events or []) if isinstance(e, Mapping)]

    alert_ip_counts: Counter[str] = Counter()
    alert_user_counts: Counter[str] = Counter()
    rule_counts: Counter[str] = Counter()
    alert_timestamps: list[datetime] = []

    for alert in valid_alerts:
        rule_id = str(alert.get("rule_id") or "unknown").strip()
        rule_counts[rule_id] += 1

        identifiers = extract_alert_identifiers(alert)
        for ip in {c for raw_ip in identifiers["source_ips"] if (c := _clean_entity(raw_ip))}:
            alert_ip_counts[ip] += 1
        for user in {c for raw_user in identifiers["usernames"] if (c := _clean_entity(raw_user))}:
            alert_user_counts[user] += 1

        parsed_ts = _parse_iso_timestamp(alert.get("timestamp"))
        if parsed_ts is not None:
            alert_timestamps.append(parsed_ts)

    event_ip_counts: Counter[str] = Counter()
    event_user_counts: Counter[str] = Counter()
    event_timestamps: list[datetime] = []

    for event in valid_events:
        ip = _clean_entity(event.get("source_ip"))
        if ip:
            event_ip_counts[ip] += 1
        user = _clean_entity(event.get("username"))
        if user:
            event_user_counts[user] += 1
        parsed_ts = _parse_iso_timestamp(event.get("timestamp"))
        if parsed_ts is not None:
            event_timestamps.append(parsed_ts)

    all_ips = set(alert_ip_counts) | set(event_ip_counts)
    top_source_ips = sorted(
        (
            {
                "source_ip": ip,
                "alert_count": alert_ip_counts.get(ip, 0),
                "event_count": event_ip_counts.get(ip, 0),
            }
            for ip in all_ips
        ),
        key=lambda item: (-item["alert_count"], -item["event_count"], item["source_ip"]),
    )[:limit]

    all_users = set(alert_user_counts) | set(event_user_counts)
    top_usernames = sorted(
        (
            {
                "username": user,
                "alert_count": alert_user_counts.get(user, 0),
                "event_count": event_user_counts.get(user, 0),
            }
            for user in all_users
        ),
        key=lambda item: (-item["alert_count"], -item["event_count"], item["username"]),
    )[:limit]

    all_timestamps = alert_timestamps + event_timestamps
    timeline: list[dict[str, Any]] = []
    if all_timestamps:
        span_seconds = (max(all_timestamps) - min(all_timestamps)).total_seconds()
        bucket_fmt = "%Y-%m-%d %H:%M" if span_seconds <= 6 * 3600 else "%Y-%m-%d %H:00"

        alert_buckets = Counter(ts.strftime(bucket_fmt) for ts in alert_timestamps)
        event_buckets = Counter(ts.strftime(bucket_fmt) for ts in event_timestamps)
        for bucket in sorted(set(alert_buckets) | set(event_buckets)):
            timeline.append(
                {
                    "time_bucket": bucket,
                    "alerts": alert_buckets.get(bucket, 0),
                    "events": event_buckets.get(bucket, 0),
                }
            )

    rows = build_alert_table_rows(valid_alerts)
    high_priority_alerts = sorted(
        rows,
        key=lambda r: (
            _SEVERITY_ORDER.get(str(r.get("severity") or "").strip().lower(), 0),
            1 if str(r.get("rule_id") or "") == "RULE-001" else 0,
            str(r.get("timestamp") or ""),
        ),
        reverse=True,
    )[:limit]

    rule_breakdown = [
        {"rule_id": rule_id, "count": count}
        for rule_id, count in sorted(
            rule_counts.items(), key=lambda item: (-item[1], item[0])
        )
    ]

    return {
        "total_alerts": len(valid_alerts),
        "total_events": len(valid_events),
        "top_source_ips": top_source_ips,
        "top_usernames": top_usernames,
        "timeline": timeline,
        "high_priority_alerts": high_priority_alerts,
        "rule_breakdown": rule_breakdown,
    }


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
            "triage_results": {},
            "completed_steps": [],
            "mcp_context": {},
            "use_mcp": False,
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
            "triage_results": {},
            "completed_steps": [],
            "mcp_context": {},
            "use_mcp": False,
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
            "triage_results": {},
            "completed_steps": [],
            "mcp_context": {},
            "use_mcp": False,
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
            "triage_results": {},
            "completed_steps": [],
            "mcp_context": {},
            "use_mcp": False,
        }

    status = "awaiting_approval" if "__interrupt__" in result else "completed"
    return {
        "status": status,
        "error": None,
        "graph": graph,
        "thread_id": active_thread_id,
        "selected_alert": result.get("selected_alert"),
        "triage_summary": result.get("triage_summary", ""),
        "triage_results": result.get("triage_results", {}),
        "investigation_summary": result.get("investigation_summary", ""),
        "evidence": result.get("evidence", []),
        "investigation_findings": result.get("investigation_findings", {}),
        "threat_assessment": result.get("threat_assessment", {}),
        "approval_decision": result.get("approval_decision", {}),
        "simulated_response": result.get("simulated_response", {}),
        "final_report": result.get("final_report", {}),
        "completed_steps": list(result.get("completed_steps", [])),
        "mcp_context": dict(result.get("mcp_context", {})),
        "use_mcp": bool(result.get("use_mcp", False)),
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
                "completed_steps": list(resumed.get("completed_steps", investigation_result.get("completed_steps", []))),
                "mcp_context": dict(resumed.get("mcp_context", investigation_result.get("mcp_context", {}))),
            }

    return {
        **dict(investigation_result),
        "status": "completed",
        "error": None,
        "selected_alert": resumed.get("selected_alert"),
        "triage_summary": resumed.get("triage_summary", ""),
        "triage_results": resumed.get("triage_results", investigation_result.get("triage_results", {})),
        "investigation_summary": resumed.get("investigation_summary", ""),
        "evidence": resumed.get("evidence", []),
        "investigation_findings": resumed.get("investigation_findings", {}),
        "threat_assessment": threat_assessment,
        "approval_decision": approval_decision,
        "simulated_response": simulated_response,
        "final_report": final_report,
        "completed_steps": list(resumed.get("completed_steps", investigation_result.get("completed_steps", []))),
        "mcp_context": dict(resumed.get("mcp_context", investigation_result.get("mcp_context", {}))),
        "use_mcp": bool(resumed.get("use_mcp", investigation_result.get("use_mcp", False))),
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


def filter_response_entries(
    entries: Sequence[Mapping[str, Any]],
    actions: Sequence[str] | None = None,
    search_query: str = "",
) -> list[dict[str, Any]]:
    """Filter persisted or session-rejected response entries by action and search text."""
    if not entries:
        return []

    allowed_actions: set[str] | None = (
        {str(item).strip().lower() for item in actions}
        if actions is not None
        else None
    )
    needle = str(search_query or "").strip().lower()

    filtered: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue

        action_val = str(entry.get("action") or "").strip()
        if allowed_actions is not None and action_val.lower() not in allowed_actions:
            continue

        if needle:
            target = entry.get("target") if isinstance(entry.get("target"), Mapping) else {}
            target_ip = str(entry.get("target_ip") or target.get("source_ip") or "")
            target_user = str(entry.get("target_user") or target.get("username") or "")
            haystack = " ".join(
                (
                    action_val,
                    target_ip,
                    target_user,
                    str(entry.get("reviewer") or ""),
                    str(entry.get("notes") or ""),
                )
            ).lower()
            if needle not in haystack:
                continue

        filtered.append(dict(entry))

    return filtered


def build_agent_activity_trace(
    investigation_result: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Build an accurate multi-agent execution trace from real graph state.

    Never fabricates execution for steps missing from ``completed_steps``.
    """
    stage_defs: tuple[tuple[str, str], ...] = (
        ("supervisor", "Supervisor Agent"),
        ("triage", "Alert Triage Agent"),
        ("investigate", "Investigation Agent"),
        ("analyze", "Threat Analysis Agent"),
        ("approval", "Human Approval Gate"),
        ("response", "Simulated Response Logger"),
    )

    if not isinstance(investigation_result, Mapping) or not investigation_result:
        steps = [
            {
                "order": idx,
                "stage_key": key,
                "agent": label,
                "status": "pending",
                "summary": "Waiting for an investigation run.",
            }
            for idx, (key, label) in enumerate(stage_defs, start=1)
        ]
        return {
            "has_activity": False,
            "workflow_status": "idle",
            "thread_id": None,
            "use_mcp": False,
            "mcp_tool_statuses": [],
            "steps": steps,
            "completed_count": 0,
            "total_stages": len(stage_defs),
            "error": None,
        }

    workflow_status = str(investigation_result.get("status") or "unknown").strip().lower()
    raw_completed = investigation_result.get("completed_steps") or []
    completed_steps = {str(step) for step in raw_completed} if isinstance(raw_completed, Sequence) and not isinstance(raw_completed, (str, bytes)) else set()
    error_msg = str(investigation_result.get("error") or "").strip() or None
    use_mcp = bool(investigation_result.get("use_mcp", False))

    triage_summary = str(investigation_result.get("triage_summary") or "").strip()
    inv_summary = str(investigation_result.get("investigation_summary") or "").strip()
    assessment = (
        investigation_result.get("threat_assessment")
        if isinstance(investigation_result.get("threat_assessment"), Mapping)
        else {}
    )
    approval_decision = (
        investigation_result.get("approval_decision")
        if isinstance(investigation_result.get("approval_decision"), Mapping)
        else {}
    )
    sim_response = (
        investigation_result.get("simulated_response")
        if isinstance(investigation_result.get("simulated_response"), Mapping)
        else {}
    )
    mcp_context = (
        investigation_result.get("mcp_context")
        if isinstance(investigation_result.get("mcp_context"), Mapping)
        else {}
    )

    # Determine each stage strictly from completed_steps and actual workflow status
    if workflow_status == "error" and not completed_steps:
        sup_status = "failed"
        sup_summary = f"Workflow failed before starting triage: {error_msg or 'unknown error'}"
    elif workflow_status == "completed" and "response" in completed_steps:
        sup_status = "completed"
        sup_summary = "Coordinated all investigation stages through completion."
    elif workflow_status == "awaiting_approval":
        sup_status = "completed" if "analyze" in completed_steps else "pending"
        sup_summary = "Routed triage, investigation, and analysis; paused at Human Approval Gate."
    elif workflow_status == "error":
        sup_status = "failed"
        sup_summary = f"Workflow stopped with error: {error_msg or 'unknown error'}"
    elif completed_steps:
        sup_status = "completed"
        sup_summary = f"Routed completed stage(s): {', '.join(s for s in ('triage', 'investigate', 'analyze', 'approval', 'response') if s in completed_steps)}."
    else:
        sup_status = "pending"
        sup_summary = "No workflow stages executed."

    def _stage_state(
        key: str,
        prereq: str | None,
        done_summary: str,
        empty_fallback: str,
    ) -> tuple[str, str]:
        if key in completed_steps:
            return "completed", done_summary or empty_fallback
        if key == "approval" and workflow_status == "awaiting_approval":
            proposed = str(assessment.get("recommended_simulated_action") or "monitor_only")
            return (
                "interrupted",
                f"Paused at LangGraph interrupt() awaiting approval for '{proposed}'.",
            )
        if workflow_status == "error" and (prereq is None or prereq in completed_steps):
            return "failed", error_msg or f"Stage '{key}' did not complete due to error."
        return "pending", "Not executed yet."

    triage_status, triage_text = _stage_state(
        "triage",
        None,
        triage_summary,
        "Alert prioritization completed.",
    )
    inv_status, inv_text = _stage_state(
        "investigate",
        "triage",
        inv_summary,
        "Event correlation completed.",
    )
    analysis_default = ""
    if assessment:
        analysis_default = str(assessment.get("summary") or "").strip() or (
            f"Assessed {assessment.get('risk_level', 'unknown')} risk "
            f"(confidence: {assessment.get('confidence', 'unknown')}, "
            f"action: {assessment.get('recommended_simulated_action', 'monitor_only')})."
        )
    ana_status, ana_text = _stage_state(
        "analyze",
        "investigate",
        analysis_default,
        "Threat risk assessment completed.",
    )

    approval_default = ""
    if approval_decision:
        decision_val = str(approval_decision.get("decision") or "unknown")
        reviewer_val = str(approval_decision.get("reviewer") or "system")
        approval_default = f"Decision '{decision_val}' recorded by {reviewer_val}."
    app_status, app_text = _stage_state(
        "approval",
        "analyze",
        approval_default,
        "Human approval gate evaluated.",
    )

    response_default = ""
    if sim_response:
        response_default = str(sim_response.get("message") or sim_response.get("status") or "").strip()
    resp_status, resp_text = _stage_state(
        "response",
        "approval",
        response_default,
        "Response stage evaluated.",
    )

    stage_results = {
        "supervisor": (sup_status, sup_summary),
        "triage": (triage_status, triage_text),
        "investigate": (inv_status, inv_text),
        "analyze": (ana_status, ana_text),
        "approval": (app_status, app_text),
        "response": (resp_status, resp_text),
    }

    steps = [
        {
            "order": idx,
            "stage_key": key,
            "agent": label,
            "status": stage_results[key][0],
            "summary": stage_results[key][1],
        }
        for idx, (key, label) in enumerate(stage_defs, start=1)
    ]

    mcp_tool_statuses: list[dict[str, Any]] = []
    for tool_name, info in mcp_context.items():
        if isinstance(info, Mapping):
            entry = {"tool": str(tool_name), "status": str(info.get("status") or "unknown")}
            for extra_key in ("fetched_count", "recorded", "error"):
                if extra_key in info and info[extra_key] is not None:
                    entry[extra_key] = info[extra_key]
            mcp_tool_statuses.append(entry)

    completed_count = sum(1 for step in steps if step["status"] == "completed")
    return {
        "has_activity": True,
        "workflow_status": workflow_status,
        "thread_id": investigation_result.get("thread_id"),
        "use_mcp": use_mcp,
        "mcp_tool_statuses": mcp_tool_statuses,
        "steps": steps,
        "completed_count": completed_count,
        "total_stages": len(stage_defs),
        "error": error_msg,
    }
