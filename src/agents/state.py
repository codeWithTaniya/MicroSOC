"""Shared state definition and helpers for the MicroSOC LangGraph workflow."""

from typing import Any, TypedDict


class InvestigationState(TypedDict, total=False):
    """State passed between LangGraph nodes during an incident investigation."""

    alerts: list[dict[str, Any]]
    events: list[dict[str, Any]]
    selected_alert: dict[str, Any] | None
    triage_results: dict[str, Any]
    triage_summary: str
    evidence: list[dict[str, Any]]
    investigation_findings: dict[str, Any]
    investigation_summary: str
    threat_assessment: dict[str, Any]
    approval_decision: dict[str, Any]
    simulated_response: dict[str, Any]
    final_report: dict[str, Any]
    use_mcp: bool
    mcp_context: dict[str, Any]
    next_step: str
    completed_steps: list[str]
    status: str


def extract_alert_identifiers(alert: dict[str, Any] | None) -> dict[str, list[str]]:
    """Extract normalized event_ids, source_ips, and usernames from a Rule or ML alert."""
    if not isinstance(alert, dict):
        return {"event_ids": [], "source_ips": [], "usernames": []}

    event_ids: list[str] = []
    if isinstance(alert.get("event_ids"), list):
        event_ids = [str(eid) for eid in alert["event_ids"] if eid]
    elif alert.get("event_id"):
        event_ids = [str(alert["event_id"])]

    context = alert.get("context") if isinstance(alert.get("context"), dict) else {}

    source_ips: list[str] = []
    if isinstance(alert.get("source_ips"), list):
        source_ips = [str(ip) for ip in alert["source_ips"] if ip]
    elif context.get("source_ip"):
        source_ips = [str(context["source_ip"])]

    usernames: list[str] = []
    if isinstance(alert.get("usernames"), list):
        usernames = [str(user) for user in alert["usernames"] if user]
    elif context.get("username"):
        usernames = [str(context["username"])]

    return {
        "event_ids": event_ids,
        "source_ips": source_ips,
        "usernames": usernames,
    }


def create_initial_state(
    alerts: list[dict[str, Any]],
    events: list[dict[str, Any]],
    use_mcp: bool = False,
) -> InvestigationState:
    """Create a clean initial InvestigationState from loaded alerts and events."""
    return InvestigationState(
        alerts=list(alerts),
        events=list(events),
        selected_alert=None,
        triage_results={},
        triage_summary="",
        evidence=[],
        investigation_findings={},
        investigation_summary="",
        threat_assessment={},
        approval_decision={},
        simulated_response={},
        final_report={},
        use_mcp=use_mcp,
        mcp_context={},
        next_step="triage",
        completed_steps=[],
        status="initialized",
    )
