"""Minimal view scaffold for upcoming Phase 2.3 MicroSOC agent telemetry."""

from typing import Any

import streamlit as st

from dashboard.ui import (
    render_info_panel,
    render_kpi_card,
    render_section_header,
    render_status_badge,
)


def render_agent_activity_scaffold(active_result: dict[str, Any] | None) -> None:
    """Render minimal scaffold for AI Agent Activity until Phase 2.3."""
    render_section_header(
        title="AI Agent Activity",
        subtitle="Visibility into LangGraph multi-agent execution steps and MCP tool status.",
        badge_status="scaffold",
        badge_label="PHASE 2.3 PLANNED",
    )

    if isinstance(active_result, dict) and active_result.get("thread_id"):
        status = str(active_result.get("status", "unknown"))
        selected_alert = active_result.get("selected_alert") or {}
        rule_id = selected_alert.get("rule_id", "unknown")

        c1, c2 = st.columns(2)
        with c1:
            render_kpi_card(
                "Active Investigation Thread",
                str(active_result.get("thread_id")),
                f"Alert rule: {rule_id}",
                accent="cyan",
            )
        with c2:
            st.markdown("**Current Workflow State**")
            render_status_badge(status)
    else:
        st.info(
            "No investigation has been executed in this browser session yet. "
            "Run an investigation under **Incident Investigation** first."
        )

    render_info_panel(
        title="Coming in Phase 2.3",
        body=(
            "This section will display the real node-by-node LangGraph execution trace "
            "(Supervisor, Alert Triage, Investigation, Threat Analysis, Human Approval Gate, "
            "and Simulated Response Logger) along with MCP mode/tool boundary status."
        ),
    )
