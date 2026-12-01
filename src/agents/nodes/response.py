"""Simulated Response Logger and Final Investigation Report node."""

from datetime import datetime, timezone
from typing import Any

from src.agents.state import InvestigationState
from src.mcp_tools.client import MicroSOCMCPClient
from src.utils.logger import get_logger

_LOGGER = get_logger("microsoc.agents.response")


def simulated_response_node(state: InvestigationState) -> dict[str, Any]:
    """Record simulated action or analyst rejection and compile the final report."""
    selected_alert = state.get("selected_alert")
    evidence = state.get("evidence", [])
    findings = state.get("investigation_findings", {})
    threat_assessment = state.get("threat_assessment", {})
    approval_decision = state.get("approval_decision", {})
    completed = [*state.get("completed_steps", []), "response"]

    proposed_action = str(
        threat_assessment.get("recommended_simulated_action", "monitor_only")
    )
    target = threat_assessment.get("target", {})
    timestamp = datetime.now(timezone.utc).isoformat()

    approval_required = bool(approval_decision.get("required", False))
    approved = bool(approval_decision.get("approved", False))
    mcp_context = dict(state.get("mcp_context", {}))

    if approval_required and approved:
        simulated_response = {
            "status": "simulated_executed",
            "simulated": True,
            "action": proposed_action,
            "target": target,
            "timestamp": timestamp,
            "message": (
                f"SIMULATED ONLY: Recorded approved action '{proposed_action}' "
                f"for target {target}. No real system changes performed."
            ),
        }
        if state.get("use_mcp"):
            mcp_res = MicroSOCMCPClient().record_simulated_response(
                action=proposed_action,
                target_ip=target.get("source_ip") if isinstance(target, dict) else None,
                target_user=target.get("username") if isinstance(target, dict) else None,
                approved=True,
                reviewer=str(approval_decision.get("reviewer") or "human_analyst"),
                notes=str(approval_decision.get("comment") or ""),
            )
            mcp_context["record_simulated_response"] = {
                "status": mcp_res.get("status"),
                "recorded": bool(mcp_res.get("recorded", False)),
            }
            simulated_response["mcp_status"] = mcp_res.get("status")
            simulated_response["mcp_recorded"] = bool(mcp_res.get("recorded", False))
            if mcp_res.get("output_path"):
                simulated_response["output_path"] = mcp_res["output_path"]
            if mcp_res.get("error"):
                mcp_context["record_simulated_response"]["error"] = mcp_res["error"]
                simulated_response["mcp_error"] = mcp_res["error"]
                _LOGGER.warning(
                    "MCP record_simulated_response failed cleanly: %s",
                    mcp_res["error"],
                )
        _LOGGER.info(simulated_response["message"])
    elif approval_required and not approved:
        simulated_response = {
            "status": "rejected_by_analyst",
            "simulated": False,
            "action": proposed_action,
            "target": target,
            "timestamp": timestamp,
            "message": (
                f"Analyst rejected proposed action '{proposed_action}'. "
                "No simulated action recorded."
            ),
        }
        _LOGGER.info(simulated_response["message"])
    else:
        simulated_response = {
            "status": "no_action_needed",
            "simulated": False,
            "action": proposed_action,
            "target": target,
            "timestamp": timestamp,
            "message": "No containment action required; monitoring only.",
        }
        _LOGGER.info(simulated_response["message"])

    final_report = {
        "selected_alert": selected_alert,
        "triage_summary": state.get("triage_summary", ""),
        "investigation_summary": state.get("investigation_summary", ""),
        "investigation_evidence": evidence,
        "investigation_findings": findings,
        "risk_assessment": threat_assessment,
        "proposed_action": proposed_action,
        "approval_decision": approval_decision,
        "simulated_response": simulated_response,
        "generated_at": timestamp,
    }

    return {
        "simulated_response": simulated_response,
        "final_report": final_report,
        "mcp_context": mcp_context,
        "completed_steps": completed,
    }
