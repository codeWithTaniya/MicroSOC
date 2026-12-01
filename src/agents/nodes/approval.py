"""Human Approval Gate node using LangGraph interrupt() for MicroSOC."""

from typing import Any

from langgraph.types import interrupt

from src.agents.state import InvestigationState
from src.utils.logger import get_logger

_LOGGER = get_logger("microsoc.agents.approval")


def human_approval_node(state: InvestigationState) -> dict[str, Any]:
    """Pause for analyst approval when a simulated response requires confirmation."""
    selected_alert = state.get("selected_alert")
    threat_assessment = state.get("threat_assessment", {})
    completed = [*state.get("completed_steps", []), "approval"]

    requires_approval = bool(threat_assessment.get("requires_human_approval", False))
    proposed_action = str(
        threat_assessment.get("recommended_simulated_action", "monitor_only")
    )

    if not requires_approval:
        _LOGGER.info(
            "Human approval not required for proposed action '%s'.", proposed_action
        )
        return {
            "approval_decision": {
                "required": False,
                "approved": False,
                "decision": "not_required",
                "reviewer": "system",
                "comment": "No containment action required.",
            },
            "completed_steps": completed,
        }

    alert_info = (
        {
            "rule_id": selected_alert.get("rule_id"),
            "severity": selected_alert.get("severity"),
            "description": selected_alert.get("description"),
        }
        if isinstance(selected_alert, dict)
        else None
    )

    _LOGGER.info(
        "Pausing workflow at human approval gate for proposed action '%s'.",
        proposed_action,
    )

    # LangGraph pauses here and returns control to the caller until Command(resume=...)
    analyst_response = interrupt(
        {
            "prompt": "Human analyst approval required before recording simulated response.",
            "selected_alert": alert_info,
            "triage_summary": state.get("triage_summary", ""),
            "investigation_summary": state.get("investigation_summary", ""),
            "risk_level": threat_assessment.get("risk_level", "unknown"),
            "proposed_action": proposed_action,
            "target": threat_assessment.get("target", {}),
        }
    )

    if isinstance(analyst_response, dict):
        approved = bool(analyst_response.get("approved", False))
        reviewer = str(analyst_response.get("reviewer") or "human_analyst")
        comment = str(analyst_response.get("comment") or "")
    else:
        approved = bool(analyst_response)
        reviewer = "human_analyst"
        comment = ""

    decision_label = "approved" if approved else "rejected"
    _LOGGER.info(
        "Human analyst '%s' %s action '%s'.",
        reviewer,
        decision_label,
        proposed_action,
    )

    return {
        "approval_decision": {
            "required": True,
            "approved": approved,
            "decision": decision_label,
            "reviewer": reviewer,
            "comment": comment,
        },
        "completed_steps": completed,
    }
