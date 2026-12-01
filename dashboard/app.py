"""Streamlit SOC dashboard application for MicroSOC."""

from pathlib import Path
import sys

# Ensure project root is importable when launched via `streamlit run dashboard/app.py`
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

import streamlit as st

from config.settings import PROJECT_NAME
from dashboard.helpers import (
    DEFAULT_ALERTS_PATH,
    DEFAULT_EVENTS_PATH,
    DEFAULT_SIMULATED_RESPONSES_PATH,
)
from dashboard.ui import inject_soc_theme, render_safety_banner
from dashboard.views.agent_activity import render_agent_activity
from dashboard.views.approval import render_human_approval
from dashboard.views.history import render_response_history
from dashboard.views.investigation import render_incident_investigation
from dashboard.views.monitoring import render_threat_monitoring
from dashboard.views.overview import render_soc_overview

_NAV_SECTIONS: tuple[str, ...] = (
    "SOC Overview",
    "Threat Monitoring & Alert Management",
    "Incident Investigation",
    "AI Agent Activity",
    "Human Approval & Simulated Response",
    "Response History",
)


def _handoff_to_investigation(alert_index: int) -> None:
    """Switch sidebar section to Incident Investigation with selected alert synced."""
    st.session_state["investigation_alert_selector"] = int(alert_index)
    st.session_state["_prev_investigation_table_rows"] = []
    st.session_state["nav_section"] = "Incident Investigation"


def main() -> None:
    """Configure page layout, dark SOC theme, sidebar navigation, and active view."""
    st.set_page_config(
        page_title=f"{PROJECT_NAME} | Security Operations Center",
        page_icon="🛡️",
        layout="wide",
    )
    inject_soc_theme()

    st.title(f"🛡️ {PROJECT_NAME} — Security Operations Center")
    st.caption("Agentic AI-Powered Security Monitoring Platform")
    render_safety_banner()

    with st.sidebar:
        st.header("SOC Navigation")
        page = st.radio("Select Section", options=list(_NAV_SECTIONS), key="nav_section")
        st.divider()
        st.caption(f"Alerts source: `{DEFAULT_ALERTS_PATH}`")
        st.caption(f"Events source: `{DEFAULT_EVENTS_PATH}`")
        st.caption(f"Responses log: `{DEFAULT_SIMULATED_RESPONSES_PATH}`")
        if st.button("Refresh Alerts"):
            st.rerun()

    if page == "SOC Overview":
        render_soc_overview(
            DEFAULT_ALERTS_PATH,
            DEFAULT_SIMULATED_RESPONSES_PATH,
            on_investigate=_handoff_to_investigation,
        )
    elif page == "Threat Monitoring & Alert Management":
        render_threat_monitoring(
            DEFAULT_ALERTS_PATH,
            DEFAULT_EVENTS_PATH,
            on_investigate=_handoff_to_investigation,
        )
    elif page == "Incident Investigation":
        render_incident_investigation(
            DEFAULT_ALERTS_PATH,
            DEFAULT_EVENTS_PATH,
            DEFAULT_SIMULATED_RESPONSES_PATH,
        )
    elif page == "AI Agent Activity":
        render_agent_activity(
            st.session_state.get("investigation_result"),
            st.session_state.get("investigation_history", []),
        )
    elif page == "Human Approval & Simulated Response":
        render_human_approval(
            st.session_state.get("investigation_result"),
            DEFAULT_SIMULATED_RESPONSES_PATH,
        )
    else:
        render_response_history(
            DEFAULT_SIMULATED_RESPONSES_PATH,
            st.session_state.get("session_decisions", []),
        )


if __name__ == "__main__":
    main()
