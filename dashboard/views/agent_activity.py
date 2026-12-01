"""Dedicated AI Agent Activity view for the MicroSOC dashboard."""

from typing import Any

import streamlit as st

from dashboard.helpers import build_agent_activity_trace
from dashboard.ui import (
    render_info_panel,
    render_kpi_card,
    render_section_header,
    status_badge_html,
)


def render_agent_activity(
    active_result: dict[str, Any] | None,
    session_history: list[dict[str, Any]] | None = None,
) -> None:
    """Render LangGraph agent stage execution trace, MCP status, and session history."""
    trace = build_agent_activity_trace(active_result)

    header_badge = trace["workflow_status"] if trace["has_activity"] else "pending"
    render_section_header(
        title="AI Agent Activity",
        subtitle="Real-time LangGraph workflow progression, node summaries, and MCP tool telemetry.",
        badge_status=header_badge,
    )

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card(
            "Workflow Status",
            trace["workflow_status"].replace("_", " ").upper(),
            f"Thread: {trace['thread_id'] or 'none'}",
            accent="cyan",
        )
    with c2:
        render_kpi_card(
            "Stages Completed",
            f"{trace['completed_count']} / {trace['total_stages']}",
            "LangGraph nodes finished",
            accent="emerald",
        )
    with c3:
        mcp_label = "MCP Enabled (stdio)" if trace["use_mcp"] else "Direct Mode"
        mcp_sub = "use_mcp=True" if trace["use_mcp"] else "use_mcp=False (preloaded)"
        render_kpi_card("MCP Integration Mode", mcp_label, mcp_sub, accent="violet")
    with c4:
        selected_alert = (
            active_result.get("selected_alert")
            if isinstance(active_result, dict) and isinstance(active_result.get("selected_alert"), dict)
            else {}
        )
        rule_id = str(selected_alert.get("rule_id") or "—")
        render_kpi_card("Active Alert Rule", rule_id, "Latest session run", accent="slate")

    if trace["error"]:
        st.error(f"Workflow Error: {trace['error']}")

    if not trace["has_activity"]:
        st.info(
            "No investigation has run in this browser session yet. "
            "Open **Incident Investigation** and click **Investigate Selected Alert** "
            "to inspect live agent execution."
        )
    else:
        progress_ratio = trace["completed_count"] / max(1, trace["total_stages"])
        st.progress(progress_ratio, text=f"Pipeline progress: {trace['completed_count']} of {trace['total_stages']} stages completed")

    st.markdown("### LangGraph Workflow Stages")
    for step in trace["steps"]:
        col_stage, col_badge, col_summary = st.columns([2.2, 1.4, 5.4])
        with col_stage:
            st.markdown(f"**{step['order']}. {step['agent']}**")
            st.caption(f"Node: `{step['stage_key']}`")
        with col_badge:
            st.markdown(status_badge_html(step["status"]), unsafe_allow_html=True)
        with col_summary:
            st.write(step["summary"])

    st.divider()
    st.markdown("### MCP Tool Execution Status")
    if trace["mcp_tool_statuses"]:
        st.dataframe(trace["mcp_tool_statuses"], width="stretch", hide_index=True)
    else:
        mode_note = (
            "MCP mode is enabled, and no tool call statuses have been recorded yet."
            if trace["use_mcp"]
            else (
                "Dashboard investigations run in direct preloaded mode (`use_mcp=False`) "
                "using local JSONL inputs and direct `record_simulated_response` calls after "
                "human approval. No MCP stdio tool status is available for this run."
            )
        )
        render_info_panel("MCP Telemetry Not Recorded for This Run", mode_note)

    if isinstance(active_result, dict) and active_result.get("status") not in (None, "error"):
        assessment = active_result.get("threat_assessment") or {}
        triage_results = active_result.get("triage_results") or {}
        if assessment or triage_results:
            with st.expander("Available Graph State Summaries"):
                if triage_results:
                    st.write("**Triage Results:**")
                    st.json(triage_results)
                if assessment:
                    st.write("**Threat Assessment:**")
                    st.json(assessment)

    st.divider()
    st.markdown("### Session Investigation Activity History")
    history = list(session_history or [])
    if history:
        st.dataframe(history, width="stretch", hide_index=True)
    else:
        st.info("No investigations recorded in this browser session yet.")
