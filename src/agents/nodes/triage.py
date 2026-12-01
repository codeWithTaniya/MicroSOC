"""Alert Triage Agent node for prioritizing MicroSOC security alerts."""

from collections import Counter
from typing import Any

from src.agents.state import InvestigationState, extract_alert_identifiers
from src.mcp_tools.client import MicroSOCMCPClient
from src.utils.logger import get_logger

_LOGGER = get_logger("microsoc.agents.triage")

_SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 100,
    "high": 75,
    "medium": 50,
    "low": 25,
}


def _score_alert(alert: dict[str, Any]) -> tuple[float, int, str, str]:
    """Compute a deterministic priority sort key for a rule or ML alert."""
    severity = str(alert.get("severity", "low")).strip().lower()
    base_score = float(_SEVERITY_WEIGHTS.get(severity, 0))

    identifiers = extract_alert_identifiers(alert)
    event_count_bonus = min(len(identifiers["event_ids"]) * 3.0, 20.0)

    rule_id = str(alert.get("rule_id", ""))
    if rule_id == "RULE-001":
        type_bonus = 10.0
    elif rule_id.startswith("RULE-"):
        type_bonus = 5.0
    elif rule_id == "ML-001":
        raw_score = alert.get("anomaly_score")
        magnitude = abs(float(raw_score)) if isinstance(raw_score, (int, float)) else 0.0
        type_bonus = min(magnitude * 50.0, 10.0)
    else:
        type_bonus = 0.0

    priority_score = round(base_score + event_count_bonus + type_bonus, 2)
    timestamp = str(alert.get("timestamp", ""))
    return (priority_score, _SEVERITY_WEIGHTS.get(severity, 0), timestamp, rule_id)


def _priority_label(score: float) -> str:
    """Map numeric triage score to a human-readable priority tier."""
    if score >= 100:
        return "P1-Critical"
    if score >= 80:
        return "P2-High"
    if score >= 55:
        return "P3-Medium"
    return "P4-Low"


def triage_node(state: InvestigationState) -> dict[str, Any]:
    """Prioritize loaded alerts deterministically and select the top incident."""
    alerts = list(state.get("alerts", []))
    completed = [*state.get("completed_steps", []), "triage"]
    mcp_context = dict(state.get("mcp_context", {}))

    if state.get("use_mcp") and not alerts:
        mcp_result = MicroSOCMCPClient().get_alerts(limit=100)
        mcp_context["get_alerts"] = {"status": mcp_result.get("status")}
        if mcp_result.get("status") == "ok":
            alerts = list(mcp_result.get("alerts", []))
        elif mcp_result.get("error"):
            mcp_context["get_alerts"]["error"] = mcp_result["error"]
            _LOGGER.warning("MCP get_alerts fallback to empty list: %s", mcp_result["error"])

    if not alerts:
        summary = "Triaged 0 alert(s); no incidents require investigation."
        _LOGGER.info(summary)
        return {
            "alerts": alerts,
            "selected_alert": None,
            "triage_results": {
                "total_alerts": 0,
                "severity_counts": {},
                "rule_counts": {},
                "prioritized_incidents": [],
                "selected_priority_score": 0.0,
            },
            "triage_summary": summary,
            "mcp_context": mcp_context,
            "completed_steps": completed,
        }

    scored = sorted(
        ((_score_alert(alert), alert) for alert in alerts),
        key=lambda item: item[0],
        reverse=True,
    )

    selected_sort_key, selected_alert = scored[0]
    selected_score = selected_sort_key[0]

    prioritized_incidents = []
    for sort_key, alert in scored[:5]:
        identifiers = extract_alert_identifiers(alert)
        prioritized_incidents.append(
            {
                "rule_id": alert.get("rule_id"),
                "severity": alert.get("severity"),
                "priority_score": sort_key[0],
                "priority_tier": _priority_label(sort_key[0]),
                "event_ids": identifiers["event_ids"],
                "source_ips": identifiers["source_ips"],
                "usernames": identifiers["usernames"],
                "timestamp": alert.get("timestamp", ""),
                "description": alert.get("description", ""),
            }
        )

    severity_counts = dict(Counter(str(a.get("severity", "unknown")) for a in alerts))
    rule_counts = dict(Counter(str(a.get("rule_id", "unknown")) for a in alerts))

    summary = (
        f"Triaged {len(alerts)} alert(s); highest-priority incident is "
        f"{selected_alert.get('rule_id', 'unknown')} "
        f"(severity={selected_alert.get('severity', 'unknown')}, "
        f"priority_score={selected_score})."
    )
    _LOGGER.info(summary)

    return {
        "alerts": alerts,
        "selected_alert": selected_alert,
        "triage_results": {
            "total_alerts": len(alerts),
            "severity_counts": severity_counts,
            "rule_counts": rule_counts,
            "prioritized_incidents": prioritized_incidents,
            "selected_priority_score": selected_score,
            "selected_priority_tier": _priority_label(selected_score),
        },
        "triage_summary": summary,
        "mcp_context": mcp_context,
        "completed_steps": completed,
    }
