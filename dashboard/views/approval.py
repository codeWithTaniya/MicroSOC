"""Human Approval & Simulated Response view and shared approval controls."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import streamlit as st

from dashboard.helpers import submit_investigation_decision
from dashboard.ui import (
    render_info_panel,
    render_kpi_card,
    render_section_header,
    severity_badge_html,
    status_badge_html,
)


def record_session_investigation(
    result: dict[str, Any],
    alert_id: str | None = None,
) -> None:
    """Upsert an investigation run in session-level AI Agent Activity history."""
    if not isinstance(result, dict):
        return

    selected_alert = result.get("selected_alert") if isinstance(result.get("selected_alert"), dict) else {}
    thread_id = str(result.get("thread_id") or "")
    rule_id = str(selected_alert.get("rule_id") or "—")
    resolved_alert_id = alert_id or str(selected_alert.get("alert_id") or rule_id)
    assessment = result.get("threat_assessment") if isinstance(result.get("threat_assessment"), dict) else {}
    decision = result.get("approval_decision") if isinstance(result.get("approval_decision"), dict) else {}
    completed_steps = list(result.get("completed_steps") or [])

    entry = {
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "thread_id": thread_id or "none",
        "alert_id": resolved_alert_id,
        "rule_id": rule_id,
        "workflow_status": str(result.get("status") or "unknown"),
        "completed_stages": f"{len(completed_steps)}/5 nodes" if completed_steps else "0/5 nodes",
        "risk_level": str(assessment.get("risk_level") or "—"),
        "recommended_action": str(assessment.get("recommended_simulated_action") or "—"),
        "decision": str(decision.get("decision") or ("pending" if result.get("status") == "awaiting_approval" else "—")),
        "mcp_mode": "MCP (stdio)" if result.get("use_mcp") else "Direct (preloaded)",
    }

    history = [
        item
        for item in st.session_state.get("investigation_history", [])
        if not (thread_id and item.get("thread_id") == thread_id)
    ]
    history.insert(0, entry)
    st.session_state["investigation_history"] = history


def render_decision_status(result: dict[str, Any]) -> None:
    """Display the final decision and workflow status clearly."""
    status = str(result.get("status") or "")
    decision = result.get("approval_decision") or {}
    sim_response = result.get("simulated_response") or {}
    assessment = result.get("threat_assessment") or {}
    target = assessment.get("target") or {}

    st.divider()
    st.markdown("### Decision & Workflow Status")

    if status == "error":
        st.markdown(status_badge_html("error", label="FAILED"), unsafe_allow_html=True)
        st.error(f"FAILED: {result.get('error') or 'Action failed.'}")
        return

    if status == "awaiting_approval":
        st.markdown(status_badge_html("awaiting_approval", label="PENDING APPROVAL"), unsafe_allow_html=True)
        st.warning("PENDING: Awaiting human analyst approval before recording any simulated response.")
        return

    decision_label = decision.get("decision")
    if decision_label == "approved":
        st.markdown(status_badge_html("approved", label="APPROVED (SIMULATED)"), unsafe_allow_html=True)
        st.success(f"APPROVED (Simulated Only): {sim_response.get('message', '')}")
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            render_kpi_card("Simulated Action", str(sim_response.get("action") or "—"), accent="emerald")
        with c2:
            render_kpi_card("Reviewer", str(decision.get("reviewer") or "human_analyst"), accent="cyan")
        with c3:
            render_kpi_card("Target IP", str(target.get("source_ip") or "—"), accent="slate")
        with c4:
            render_kpi_card("Target User", str(target.get("username") or "—"), accent="slate")

        st.write(
            f"**Workflow Status:** `{status}` | "
            f"**Response Status:** `{sim_response.get('status', 'simulated_executed')}`"
        )
        if decision.get("comment"):
            st.write(f"**Analyst Note:** {decision['comment']}")
        if sim_response.get("output_path"):
            st.caption(f"Persisted to `{sim_response['output_path']}`")
    elif decision_label == "rejected":
        st.markdown(status_badge_html("rejected", label="REJECTED BY ANALYST"), unsafe_allow_html=True)
        st.error(f"REJECTED BY ANALYST: {sim_response.get('message', '')}")
        c1, c2, c3, c4 = st.columns(4)
        with c1:
            render_kpi_card("Proposed Action", str(sim_response.get("action") or "—"), "Rejected — not persisted", accent="critical")
        with c2:
            render_kpi_card("Reviewer", str(decision.get("reviewer") or "human_analyst"), accent="cyan")
        with c3:
            render_kpi_card("Target IP", str(target.get("source_ip") or "—"), accent="slate")
        with c4:
            render_kpi_card("Target User", str(target.get("username") or "—"), accent="slate")

        st.write(
            f"**Workflow Status:** `{status}` | "
            f"**Response Status:** `{sim_response.get('status', 'rejected_by_analyst')}`"
        )
        if decision.get("comment"):
            st.write(f"**Analyst Note:** {decision['comment']}")
        st.caption(
            "Session-only note: This rejection is recorded only in active browser session memory and is never persisted as an approved simulated response."
        )
    else:
        st.markdown(status_badge_html("no_action_needed", label="NO ACTION NEEDED"), unsafe_allow_html=True)
        st.info(f"COMPLETED (No Action Required): {sim_response.get('message', 'Monitoring only.')}")


def render_approval_panel(
    active_result: dict[str, Any],
    responses_path: Path,
    key_prefix: str,
) -> None:
    """Render the pending-approval review card and human decision controls."""
    selected_alert = active_result.get("selected_alert") if isinstance(active_result.get("selected_alert"), dict) else {}
    assessment = active_result.get("threat_assessment", {})
    evidence = active_result.get("evidence", [])
    proposed_action = str(
        assessment.get("recommended_simulated_action", "monitor_only")
    )
    target = assessment.get("target") or {}
    rule_id = str(selected_alert.get("rule_id") or assessment.get("alert_rule_id") or "unknown")
    alert_severity = str(selected_alert.get("severity") or assessment.get("risk_level") or "unknown")

    st.divider()
    st.markdown("### Pending Approval Review Card (Simulated Response Only)")
    st.markdown(
        f"{status_badge_html('awaiting_approval', label='PENDING HUMAN REVIEW')} &nbsp; "
        f"{severity_badge_html(alert_severity)} &nbsp; "
        f"`{rule_id}` · Thread `{active_result.get('thread_id') or 'none'}`",
        unsafe_allow_html=True,
    )
    st.warning(
        "MANDATORY SAFETY GATE: All actions are strictly simulated (allowlisted only). "
        "No host firewall, account, or file modifications will ever be executed."
    )

    p_col1, p_col2, p_col3, p_col4 = st.columns(4)
    with p_col1:
        render_kpi_card("Recommended Action", proposed_action, "Simulated response only", accent="cyan")
    with p_col2:
        render_kpi_card("Risk / Confidence", f"{str(assessment.get('risk_level', 'unknown')).upper()} / {str(assessment.get('confidence', 'unknown')).upper()}", accent=str(assessment.get("risk_level", "slate")))
    with p_col3:
        render_kpi_card("Target IP", str(target.get("source_ip") or "—"), accent="slate")
    with p_col4:
        render_kpi_card("Target User", str(target.get("username") or "—"), f"{len(evidence)} correlated event(s)", accent="slate")

    render_info_panel(
        title="AI Reasoning & Assessment",
        body=str(assessment.get("reasoning") or "No detailed reasoning provided."),
    )

    if evidence:
        with st.expander(f"Review Supporting Evidence ({len(evidence)} correlated event(s))"):
            preview_rows = [
                {
                    "event_id": ev.get("event_id"),
                    "timestamp": ev.get("timestamp"),
                    "event_type": ev.get("event_type"),
                    "source_ip": ev.get("source_ip") or "—",
                    "username": ev.get("username") or "—",
                    "severity": ev.get("severity"),
                    "match_reasons": ", ".join(ev.get("match_reasons", [])),
                }
                for ev in evidence
            ]
            st.dataframe(preview_rows, width="stretch", hide_index=True)

    reviewer = st.text_input(
        "Analyst Name",
        value="soc_analyst",
        key=f"{key_prefix}_reviewer",
    )
    comment = st.text_input(
        "Review Comments (Optional)",
        value="",
        placeholder="e.g. Confirmed brute-force pattern in raw logs",
        key=f"{key_prefix}_comment",
    )

    btn_col1, btn_col2 = st.columns(2)
    approve_clicked = btn_col1.button(
        "Approve action",
        type="primary",
        key=f"{key_prefix}_approve_btn",
    )
    reject_clicked = btn_col2.button(
        "Reject action",
        key=f"{key_prefix}_reject_btn",
    )

    if approve_clicked or reject_clicked:
        updated = submit_investigation_decision(
            investigation_result=active_result,
            approved=approve_clicked,
            reviewer=reviewer,
            comment=comment,
            responses_path=responses_path,
        )
        st.session_state["investigation_result"] = updated
        record_session_investigation(
            updated,
            alert_id=st.session_state.get("investigation_alert_id"),
        )
        if updated.get("approval_decision", {}).get("decision") == "rejected":
            history = list(st.session_state.get("session_decisions", []))
            history.insert(
                0,
                {
                    "timestamp": updated.get("simulated_response", {}).get("timestamp", ""),
                    "action": updated.get("simulated_response", {}).get("action", ""),
                    "status": "Rejected (Session Only)",
                    "target_ip": str(target.get("source_ip") or "—"),
                    "target_user": str(target.get("username") or "—"),
                    "reviewer": updated.get("approval_decision", {}).get("reviewer", "soc_analyst"),
                    "notes": updated.get("approval_decision", {}).get("comment", ""),
                },
            )
            st.session_state["session_decisions"] = history
        st.rerun()


def render_human_approval(
    active_result: dict[str, Any] | None,
    responses_path: Path,
) -> None:
    """Render the dedicated Human Approval & Simulated Response section."""
    current_status = (
        str(active_result.get("status"))
        if isinstance(active_result, dict)
        else "pending"
    )
    render_section_header(
        title="Human Approval & Simulated Response",
        subtitle="Mandatory analyst review gate before any simulated response is recorded.",
        badge_status=current_status if active_result else "pending",
    )

    if active_result is None:
        st.info(
            "No investigation is currently loaded for review. Open **Incident Investigation**, "
            "select an alert, and click **Investigate Selected Alert** to trigger an approval review."
        )
        return

    if active_result.get("status") == "awaiting_approval":
        render_approval_panel(
            active_result=active_result,
            responses_path=responses_path,
            key_prefix="tab",
        )
    else:
        render_decision_status(active_result)
