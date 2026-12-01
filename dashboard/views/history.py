"""Response History view displaying persisted approvals and session-only rejections."""

from pathlib import Path
from typing import Any

import streamlit as st

from dashboard.helpers import filter_response_entries, load_simulated_response_history
from dashboard.ui import render_kpi_card, render_section_header, status_badge_html


def render_response_history(
    responses_path: Path,
    session_rejected: list[dict[str, Any]] | None = None,
) -> None:
    """Render persisted simulated responses and session-only analyst rejections."""
    render_section_header(
        title="Response History",
        subtitle="Audit log of approved simulated responses (persisted JSONL) and active-session rejections.",
        badge_status="simulated_only",
        badge_label="AUDIT LOG",
    )

    persisted_entries, status_msg = load_simulated_response_history(responses_path)
    rejected_entries = list(session_rejected or [])

    distinct_actions = sorted(
        {
            str(item.get("action") or "").strip()
            for item in [*persisted_entries, *rejected_entries]
            if str(item.get("action") or "").strip()
        }
    )

    c1, c2, c3 = st.columns(3)
    with c1:
        render_kpi_card(
            "Approved Simulated Actions",
            len(persisted_entries),
            "Persisted in simulated_responses.jsonl",
            accent="emerald",
        )
    with c2:
        render_kpi_card(
            "Rejected Decisions (Session Only)",
            len(rejected_entries),
            "In-memory only; never persisted",
            accent="critical",
        )
    with c3:
        render_kpi_card(
            "Action Types Observed",
            len(distinct_actions),
            ", ".join(distinct_actions[:2]) if distinct_actions else "None yet",
            accent="cyan",
        )

    f_col1, f_col2 = st.columns([2, 1.5])
    with f_col1:
        search_query = st.text_input(
            "Search Response History",
            value="",
            placeholder="Filter by action, IP, username, reviewer, or notes",
            key="history_search_query",
        )
    with f_col2:
        selected_actions = st.multiselect(
            "Filter by Action Type",
            options=distinct_actions,
            default=distinct_actions,
            key="history_action_filter",
        )

    action_filter = selected_actions if distinct_actions else None
    filtered_persisted = filter_response_entries(
        persisted_entries,
        actions=action_filter,
        search_query=search_query,
    )
    filtered_rejected = filter_response_entries(
        rejected_entries,
        actions=action_filter,
        search_query=search_query,
    )

    st.divider()
    st.markdown("### Approved Simulated Responses (Persisted JSONL)")
    st.markdown(
        status_badge_html("approved", label="PERSISTED TO JSONL · SIMULATED ONLY"),
        unsafe_allow_html=True,
    )

    if status_msg and not persisted_entries:
        st.info(status_msg)
    elif not filtered_persisted:
        st.info("No persisted simulated responses match your current filters.")
    else:
        persisted_rows = [
            {
                "timestamp": item.get("timestamp", ""),
                "status": "Approved (Simulated)" if item.get("approved") else "Failed",
                "action": item.get("action", ""),
                "target_ip": (item.get("target") or {}).get("source_ip") or "—",
                "target_user": (item.get("target") or {}).get("username") or "—",
                "reviewer": item.get("reviewer", ""),
                "notes": item.get("notes", ""),
            }
            for item in filtered_persisted
        ]
        st.dataframe(persisted_rows, width="stretch", hide_index=True)

    st.divider()
    st.markdown("### Rejected Decisions (Active Session Only)")
    st.markdown(
        status_badge_html("rejected", label="SESSION ONLY · NOT RECORDED AS APPROVED"),
        unsafe_allow_html=True,
    )
    st.info(
        "Session-only visibility notice: Rejected decisions are held strictly in active "
        "Streamlit session state (`st.session_state`), are never written to "
        "`data/processed/simulated_responses.jsonl`, and may disappear on a full browser "
        "refresh or server restart."
    )

    if not rejected_entries:
        st.caption("No rejected decisions in the current browser session.")
    elif not filtered_rejected:
        st.info("No session-only rejected decisions match your current filters.")
    else:
        st.dataframe(filtered_rejected, width="stretch", hide_index=True)
