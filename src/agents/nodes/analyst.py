"""Threat Analysis Agent node for producing structured risk assessments."""

from typing import Any

from src.agents.state import InvestigationState, extract_alert_identifiers
from src.utils.logger import get_logger

_LOGGER = get_logger("microsoc.agents.analyst")

_CATEGORY_BY_RULE: dict[str, str] = {
    "RULE-001": "Brute Force Login Attack",
    "RULE-002": "Critical Severity Security Event",
    "RULE-003": "Suspicious Network Activity",
    "RULE-004": "Suspicious File Modification or Deletion",
    "ML-001": "Anomalous Event Behavior (Isolation Forest)",
}

_SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _choose_recommended_action(
    risk_level: str,
    target_ip: str | None,
    target_user: str | None,
    rule_id: str,
) -> tuple[str, bool]:
    """Select an allowlisted simulated response recommendation."""
    if risk_level in ("critical", "high"):
        if target_ip:
            return "simulate_block_ip", True
        if target_user:
            return "simulate_lock_or_review_account", True
        return "flag_for_analyst_review", True

    if risk_level == "medium":
        if target_ip and rule_id in ("RULE-001", "RULE-003"):
            return "simulate_rate_limit_ip", True
        if target_user and rule_id == "RULE-004":
            return "simulate_lock_or_review_account", True
        return "flag_for_analyst_review", True

    return "monitor_only", False


def threat_analysis_node(state: InvestigationState) -> dict[str, Any]:
    """Analyze triage and investigation findings to assess threat risk."""
    selected_alert = state.get("selected_alert")
    triage_results = state.get("triage_results", {})
    evidence = state.get("evidence", [])
    findings = state.get("investigation_findings", {})
    completed = [*state.get("completed_steps", []), "analyze"]

    if not isinstance(selected_alert, dict):
        assessment = {
            "status": "no_alerts",
            "alert_rule_id": None,
            "threat_category": "None",
            "risk_level": "none",
            "confidence": "high",
            "reasoning": "No alerts were present after triage; no threat detected.",
            "evidence_event_ids": [],
            "observed_patterns": [],
            "recommended_simulated_action": "monitor_only",
            "requires_human_approval": False,
            "target": {"source_ip": None, "username": None},
            "summary": "No threat activity requiring action.",
        }
        _LOGGER.info("Threat analysis assessed risk_level=none (no alerts).")
        return {
            "threat_assessment": assessment,
            "completed_steps": completed,
        }

    rule_id = str(selected_alert.get("rule_id", "unknown"))
    alert_severity = str(selected_alert.get("severity", "medium")).lower()
    if alert_severity not in _SEVERITY_RANK:
        alert_severity = "medium"

    observed_patterns = list(findings.get("observed_patterns", []))
    matched_count = len(evidence)

    # Escalate to critical only when high-severity alert combines with multiple distinct patterns
    risk_level = alert_severity
    if alert_severity == "high" and len(observed_patterns) >= 2:
        risk_level = "critical"

    if matched_count >= 3:
        confidence = "high"
    elif matched_count >= 1:
        confidence = "medium"
    else:
        confidence = "low"

    identifiers = extract_alert_identifiers(selected_alert)
    target_ip = identifiers["source_ips"][0] if identifiers["source_ips"] else None
    target_user = identifiers["usernames"][0] if identifiers["usernames"] else None

    recommended_action, requires_approval = _choose_recommended_action(
        risk_level=risk_level,
        target_ip=target_ip,
        target_user=target_user,
        rule_id=rule_id,
    )

    priority_tier = triage_results.get("selected_priority_tier", "unranked")
    alert_desc = str(selected_alert.get("description", "No alert description provided."))
    pattern_text = (
        " ".join(observed_patterns)
        if observed_patterns
        else "No additional multi-event patterns were observed in correlated events."
    )
    reasoning = (
        f"Triage ranked this {rule_id} alert as {priority_tier} (alert severity: {alert_severity}). "
        f"Alert details: {alert_desc} "
        f"Investigation correlated {matched_count} event(s) from raw logs. {pattern_text}"
    )

    evidence_ids = [
        str(ev["event_id"]) for ev in evidence if isinstance(ev, dict) and ev.get("event_id")
    ]
    threat_category = _CATEGORY_BY_RULE.get(rule_id, "Security Incident")
    summary = (
        f"{threat_category} ({rule_id}) assessed at {risk_level} risk "
        f"with {confidence} confidence; recommended action: {recommended_action}."
    )

    assessment = {
        "status": "completed",
        "alert_rule_id": rule_id,
        "threat_category": threat_category,
        "risk_level": risk_level,
        "confidence": confidence,
        "reasoning": reasoning,
        "evidence_event_ids": evidence_ids,
        "observed_patterns": observed_patterns,
        "recommended_simulated_action": recommended_action,
        "requires_human_approval": requires_approval,
        "target": {"source_ip": target_ip, "username": target_user},
        "summary": summary,
    }
    _LOGGER.info(
        "Threat analysis assessed %s risk_level=%s confidence=%s action=%s",
        rule_id,
        risk_level,
        confidence,
        recommended_action,
    )

    return {
        "threat_assessment": assessment,
        "completed_steps": completed,
    }
