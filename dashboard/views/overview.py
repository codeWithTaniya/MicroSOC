"""SOC Overview view for the MicroSOC dashboard."""

from collections.abc import Callable
from pathlib import Path

import streamlit as st

from dashboard.charts import build_detection_source_chart, build_severity_chart
from dashboard.helpers import (
    compute_alert_overview,
    compute_monitoring_analytics,
    load_dashboard_alerts,
    load_simulated_response_history,
)
from dashboard.ui import (
    render_kpi_card,
    render_section_header,
    severity_badge_html,
)


def render_soc_overview(
    alerts_path: Path,
    responses_path: Path,
    on_investigate: Callable[[int], None],
) -> None:
    """Render upgraded SOC Overview KPIs, Altair charts, and high-priority spotlight."""
    render_section_header(
        title="SOC Overview",
        subtitle="Real-time posture summary from detected Rule + ML alerts and approved simulated responses.",
        badge_status="simulated_only",
        badge_label="LIVE DATA",
    )

    alerts, status_message = load_dashboard_alerts(alerts_path)
    overview = compute_alert_overview(alerts)
    responses, _ = load_simulated_response_history(responses_path)
    analytics = compute_monitoring_analytics(alerts, top_n=5)

    if status_message:
        st.warning(status_message)

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        render_kpi_card("Total Alerts", overview["total_alerts"], "Rule + ML detections", accent="cyan")
    with col2:
        render_kpi_card("Critical Alerts", overview["critical"], "Highest risk tier", accent="critical")
    with col3:
        render_kpi_card("High Alerts", overview["high"], "Priority triage queue", accent="high")
    with col4:
        render_kpi_card("ML-Detected Alerts", overview["ml_based"], "Isolation Forest (ML-001)", accent="violet")

    sub_col1, sub_col2, sub_col3 = st.columns(3)
    with sub_col1:
        render_kpi_card("Rule-Based Alerts", overview["rule_based"], "RULE-001 to RULE-004", accent="cyan")
    with sub_col2:
        render_kpi_card(
            "Medium / Low Alerts",
            overview["medium"] + overview["low"],
            f"{overview['medium']} medium · {overview['low']} low",
            accent="medium",
        )
    with sub_col3:
        render_kpi_card("Simulated Responses", len(responses), "Approved actions logged", accent="emerald")

    if overview["total_alerts"] == 0:
        st.info("Run the MicroSOC detection pipeline (`python -m src.main`) to populate alerts.")
        return

    chart_col1, chart_col2 = st.columns(2)
    with chart_col1:
        st.markdown("### Severity Distribution")
        st.altair_chart(build_severity_chart(overview), width="stretch")

    with chart_col2:
        st.markdown("### Rule-Based vs. ML Detection")
        st.altair_chart(build_detection_source_chart(overview), width="stretch")

    st.divider()
    st.markdown("### High-Priority Alert Spotlight")
    spotlight = analytics["high_priority_alerts"]
    if not spotlight:
        st.info("No alerts available to spotlight.")
        return

    for row in spotlight:
        c_badge, c_info, c_action = st.columns([1.2, 5.8, 1.5])
        with c_badge:
            st.markdown(severity_badge_html(row["severity"]), unsafe_allow_html=True)
            st.caption(f"`{row['rule_id']}`")
        with c_info:
            st.markdown(f"**{row['alert_id']}** — {row['description'] or 'No description provided.'}")
            st.caption(
                f"Source IP: `{row['source_ip']}` · User: `{row['username']}` · "
                f"Type: `{row['detection_type']}` · Timestamp: `{row['timestamp'] or 'N/A'}`"
            )
        with c_action:
            st.button(
                "Investigate",
                key=f"overview_spotlight_{row['index']}",
                on_click=on_investigate,
                args=(row["index"],),
            )
