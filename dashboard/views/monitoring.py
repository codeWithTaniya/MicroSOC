"""Threat Monitoring & Alert Management view for the MicroSOC dashboard."""

from collections.abc import Callable
from pathlib import Path

import streamlit as st

from dashboard.charts import build_activity_timeline_chart, build_top_entities_chart
from dashboard.helpers import (
    build_alert_table_rows,
    compute_monitoring_analytics,
    filter_alert_rows,
    load_dashboard_alerts,
    load_dashboard_events,
    sync_alert_selection,
)
from dashboard.ui import (
    render_kpi_card,
    render_section_header,
    severity_badge_html,
)


def render_threat_monitoring(
    alerts_path: Path,
    events_path: Path,
    on_investigate: Callable[[int], None],
) -> None:
    """Render alert management queue, search/filters, and real monitoring analytics."""
    render_section_header(
        title="Threat Monitoring & Alert Management",
        subtitle="Search detected alerts, analyze targeted IPs and users, and hand off alerts to investigation.",
        badge_status="simulated_only",
        badge_label="LIVE DATA",
    )

    alerts, alert_msg = load_dashboard_alerts(alerts_path)
    events, event_msg = load_dashboard_events(events_path)

    if alert_msg:
        st.warning(alert_msg)
    if event_msg:
        st.info(event_msg)

    analytics = compute_monitoring_analytics(alerts, events, top_n=5)

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Alerts in Queue", analytics["total_alerts"], "Combined Rule + ML", accent="cyan")
    with k2:
        render_kpi_card("Raw Events Scanned", analytics["total_events"], "From security_events.jsonl", accent="slate")
    with k3:
        top_ip_label = analytics["top_source_ips"][0]["source_ip"] if analytics["top_source_ips"] else "—"
        render_kpi_card("Top Alerted IP", top_ip_label, "Most frequent source", accent="high")
    with k4:
        top_user_label = analytics["top_usernames"][0]["username"] if analytics["top_usernames"] else "—"
        render_kpi_card("Top Targeted User", top_user_label, "Most frequent account", accent="violet")

    st.markdown("### Security Activity Timeline")
    if analytics["timeline"]:
        st.altair_chart(build_activity_timeline_chart(analytics["timeline"]), width="stretch")
    else:
        st.info("No valid timestamps available to build the activity timeline.")

    ent_col1, ent_col2 = st.columns(2)
    with ent_col1:
        st.markdown("### Top Targeted Source IPs")
        if analytics["top_source_ips"]:
            st.altair_chart(
                build_top_entities_chart(
                    analytics["top_source_ips"],
                    entity_key="source_ip",
                    entity_label="Source IP",
                    bar_color="#38BDF8",
                ),
                width="stretch",
            )
            st.dataframe(analytics["top_source_ips"], width="stretch", hide_index=True)
        else:
            st.info("No source IP entities observed in loaded logs.")

    with ent_col2:
        st.markdown("### Top Targeted Usernames")
        if analytics["top_usernames"]:
            st.altair_chart(
                build_top_entities_chart(
                    analytics["top_usernames"],
                    entity_key="username",
                    entity_label="Username",
                    bar_color="#8B5CF6",
                ),
                width="stretch",
            )
            st.dataframe(analytics["top_usernames"], width="stretch", hide_index=True)
        else:
            st.info("No username entities observed in loaded logs.")

    st.divider()
    st.markdown("### Alert Queue & Investigation Handoff")
    if not alerts:
        st.info("No alerts available to display in the queue.")
        return

    rows = build_alert_table_rows(alerts)

    f_col1, f_col2, f_col3 = st.columns([2, 1.5, 1.5])
    with f_col1:
        search_query = st.text_input(
            "Search Alerts",
            value="",
            placeholder="Filter by Alert ID, Source IP, or Username",
            key="monitoring_search_query",
        )
    with f_col2:
        severities = sorted({row["severity"] for row in rows})
        selected_severities = st.multiselect(
            "Filter by Severity",
            options=severities,
            default=severities,
            key="monitoring_severity_filter",
        )
    with f_col3:
        detection_types = sorted({row["detection_type"] for row in rows})
        selected_types = st.multiselect(
            "Filter by Detection Type",
            options=detection_types,
            default=detection_types,
            key="monitoring_type_filter",
        )

    filtered_rows = filter_alert_rows(
        rows,
        severities=selected_severities,
        detection_types=selected_types,
        search_query=search_query,
    )

    if not filtered_rows:
        st.info("No alerts match your current search or filter criteria.")
        return

    display_columns = [
        "alert_id",
        "rule_id",
        "detection_type",
        "severity",
        "timestamp",
        "source_ip",
        "username",
        "description",
    ]
    display_rows = [{col: row[col] for col in display_columns} for row in filtered_rows]

    st.caption(f"Showing {len(filtered_rows)} of {len(rows)} alert(s). Select an alert to launch investigation.")
    table_event = st.dataframe(
        display_rows,
        width="stretch",
        hide_index=True,
        on_select="rerun",
        selection_mode="single-row",
        key="monitoring_alerts_table",
    )

    table_rows: list[int] = []
    if table_event and getattr(table_event, "selection", None):
        table_rows = list(table_event.selection.get("rows", []))

    synced_index, normalized_table_rows = sync_alert_selection(
        filtered_rows=filtered_rows,
        table_selected_rows=table_rows,
        prev_table_rows=st.session_state.get("_prev_monitoring_table_rows"),
        current_dropdown_index=st.session_state.get("monitoring_alert_selector"),
    )
    st.session_state["_prev_monitoring_table_rows"] = normalized_table_rows

    row_by_index = {row["index"]: row for row in filtered_rows}
    option_indices = [row["index"] for row in filtered_rows]
    if synced_index is not None:
        st.session_state["monitoring_alert_selector"] = synced_index

    sel_col, btn_col = st.columns([3.5, 1.5])
    with sel_col:
        selected_index = st.selectbox(
            "Selected Queue Alert",
            options=option_indices,
            key="monitoring_alert_selector",
            format_func=lambda idx: (
                f"{row_by_index[idx]['alert_id']} | "
                f"{row_by_index[idx]['severity'].upper()} | "
                f"{row_by_index[idx]['source_ip']} | "
                f"{row_by_index[idx]['username']}"
            ),
        )
    selected_row = row_by_index[selected_index]

    with btn_col:
        st.markdown("<div style='height:1.75rem;'></div>", unsafe_allow_html=True)
        st.button(
            "Open in Investigation",
            type="primary",
            key="monitoring_handoff_btn",
            on_click=on_investigate,
            args=(selected_index,),
        )

    st.markdown(
        f"{severity_badge_html(selected_row['severity'])} &nbsp; "
        f"**{selected_row['alert_id']}** (`{selected_row['rule_id']}`) — "
        f"{selected_row['description'] or 'No description provided.'}",
        unsafe_allow_html=True,
    )
