"""Upgraded Incident Investigation view for the MicroSOC dashboard."""

from pathlib import Path

import streamlit as st

from dashboard.charts import build_evidence_timeline_chart
from dashboard.helpers import (
    build_alert_table_rows,
    investigate_selected_alert,
    load_dashboard_alerts,
    sync_alert_selection,
)
from dashboard.ui import (
    render_info_panel,
    render_kpi_card,
    render_section_header,
    severity_badge_html,
    status_badge_html,
)
from dashboard.views.approval import (
    record_session_investigation,
    render_approval_panel,
    render_decision_status,
)
from src.agents.state import extract_alert_identifiers


def render_incident_investigation(
    alerts_path: Path,
    events_path: Path,
    responses_path: Path,
) -> None:
    """Render alert selector, incident header, timeline, findings, and approval gate."""
    render_section_header(
        title="Incident Investigation",
        subtitle="Inspect alerts, correlate raw security events, and review AI risk assessments.",
    )

    alerts, status_message = load_dashboard_alerts(alerts_path)
    if status_message:
        st.warning(status_message)
    if not alerts:
        st.info("No alerts are available to investigate.")
        return

    rows = build_alert_table_rows(alerts)

    filter_col1, filter_col2 = st.columns(2)
    with filter_col1:
        severities = sorted({row["severity"] for row in rows})
        selected_severities = st.multiselect(
            "Filter by Severity",
            options=severities,
            default=severities,
        )
    with filter_col2:
        detection_types = sorted({row["detection_type"] for row in rows})
        selected_types = st.multiselect(
            "Filter by Detection Type",
            options=detection_types,
            default=detection_types,
        )

    filtered_rows = [
        row
        for row in rows
        if row["severity"] in selected_severities
        and row["detection_type"] in selected_types
    ]

    if not filtered_rows:
        st.info("No alerts match the selected filters.")
        return

    display_columns = [
        "alert_id",
        "rule_id",
        "detection_type",
        "severity",
        "timestamp",
        "source_ip",
        "username",
    ]
    display_rows = [{col: row[col] for col in display_columns} for row in filtered_rows]

    st.caption("Click a row in the table or use the dropdown below; both selections stay synchronized.")
    table_event = st.dataframe(
        display_rows,
        width="stretch",
        hide_index=True,
        on_select="rerun",
        selection_mode="single-row",
        key="investigation_alerts_table",
    )

    table_rows: list[int] = []
    if table_event and getattr(table_event, "selection", None):
        table_rows = list(table_event.selection.get("rows", []))

    synced_index, normalized_table_rows = sync_alert_selection(
        filtered_rows=filtered_rows,
        table_selected_rows=table_rows,
        prev_table_rows=st.session_state.get("_prev_investigation_table_rows"),
        current_dropdown_index=st.session_state.get("investigation_alert_selector"),
    )
    st.session_state["_prev_investigation_table_rows"] = normalized_table_rows

    row_by_index = {row["index"]: row for row in filtered_rows}
    option_indices = [row["index"] for row in filtered_rows]
    if synced_index is not None:
        st.session_state["investigation_alert_selector"] = synced_index

    selected_index = st.selectbox(
        "Selected Alert",
        options=option_indices,
        key="investigation_alert_selector",
        format_func=lambda idx: (
            f"{row_by_index[idx]['alert_id']} | "
            f"{row_by_index[idx]['severity'].upper()} | "
            f"{row_by_index[idx]['source_ip']}"
        ),
    )

    selected_row = row_by_index[selected_index]
    selected_alert = alerts[selected_row["index"]]
    identifiers = extract_alert_identifiers(selected_alert)

    # 1. Clear incident header with alert ID, severity, detection type, source IP, username
    st.divider()
    st.markdown("### Incident Header")
    st.markdown(
        f"{severity_badge_html(selected_row['severity'])} &nbsp; "
        f"**{selected_row['alert_id']}** &nbsp; · &nbsp; "
        f"`{selected_row['rule_id']}` ({selected_row['detection_type']})",
        unsafe_allow_html=True,
    )

    h_col1, h_col2, h_col3, h_col4, h_col5 = st.columns(5)
    with h_col1:
        render_kpi_card("Alert ID", selected_row["alert_id"], accent="cyan")
    with h_col2:
        render_kpi_card("Severity", selected_row["severity"].upper(), accent=selected_row["severity"])
    with h_col3:
        render_kpi_card("Detection Type", selected_row["detection_type"], selected_row["rule_id"], accent="violet")
    with h_col4:
        render_kpi_card("Source IP", selected_row["source_ip"], accent="slate")
    with h_col5:
        render_kpi_card("Username", selected_row["username"], accent="slate")

    st.write(f"**Timestamp:** `{selected_row['timestamp'] or 'N/A'}`")
    st.write(f"**Description:** {selected_row['description'] or 'No description provided.'}")
    if "anomaly_score" in selected_alert:
        st.write(f"**ML Anomaly Score:** `{selected_alert['anomaly_score']}`")
    if identifiers["event_ids"]:
        st.write(f"**Related Event IDs:** `{', '.join(identifiers['event_ids'])}`")

    with st.expander("Raw Alert Payload"):
        st.json(selected_alert)

    if st.button("Investigate Selected Alert", type="primary"):
        with st.spinner("Running LangGraph investigation workflow..."):
            result = investigate_selected_alert(
                selected_alert,
                events_path=events_path,
            )
        st.session_state["investigation_alert_id"] = selected_row["alert_id"]
        st.session_state["investigation_result"] = result
        record_session_investigation(result, alert_id=selected_row["alert_id"])

    active_result = (
        st.session_state.get("investigation_result")
        if st.session_state.get("investigation_alert_id") == selected_row["alert_id"]
        else None
    )

    if active_result is None:
        return

    st.divider()
    st.markdown("### Investigation Results & Threat Assessment")
    if active_result.get("status") == "error":
        st.error(active_result.get("error") or "Investigation failed.")
        return

    assessment = active_result.get("threat_assessment", {})
    findings = active_result.get("investigation_findings", {})
    evidence = active_result.get("evidence", [])
    triage_results = active_result.get("triage_results", {})

    # 2. Risk level, confidence, and recommended simulated action cards
    r_col1, r_col2, r_col3, r_col4 = st.columns(4)
    with r_col1:
        risk = str(assessment.get("risk_level", "unknown")).upper()
        render_kpi_card("Risk Level", risk, accent=str(assessment.get("risk_level", "slate")))
    with r_col2:
        render_kpi_card("Confidence", str(assessment.get("confidence", "unknown")).upper(), accent="cyan")
    with r_col3:
        render_kpi_card(
            "Priority Tier",
            str(triage_results.get("selected_priority_tier") or "—"),
            f"Score: {triage_results.get('selected_priority_score', '—')}",
            accent="violet",
        )
    with r_col4:
        render_kpi_card(
            "Recommended Action",
            str(assessment.get("recommended_simulated_action", "monitor_only")),
            "Simulated response only",
            accent="emerald",
        )

    st.markdown(
        f"**Workflow State:** {status_badge_html(str(active_result.get('status', 'unknown')))} &nbsp; "
        f"**Threat Category:** {assessment.get('threat_category', 'Unknown')}",
        unsafe_allow_html=True,
    )

    # 6. Recommended simulated action and its reasoning
    recommended_action = str(assessment.get("recommended_simulated_action", "monitor_only"))
    reasoning = str(assessment.get("reasoning") or "No reasoning recorded.")
    render_info_panel(
        title=f"Recommended Simulated Action: {recommended_action}",
        body=reasoning,
    )

    # 3. Investigation findings & patterns
    f1, f2, f3 = st.columns(3)
    with f1:
        render_kpi_card("Events Reviewed", findings.get("total_events_reviewed", 0), accent="slate")
    with f2:
        render_kpi_card("Correlated Matches", findings.get("matched_event_count", len(evidence)), accent="cyan")
    with f3:
        breakdown = findings.get("match_breakdown") or {}
        breakdown_text = ", ".join(f"{k}: {v}" for k, v in breakdown.items()) or "None"
        render_kpi_card("Correlation Signals", len(breakdown), breakdown_text, accent="slate")

    st.write(f"**Investigation Summary:** {active_result.get('investigation_summary', '')}")

    patterns = findings.get("observed_patterns", [])
    if patterns:
        st.markdown("**Observed Findings & Patterns**")
        for pattern in patterns:
            st.write(f"- {pattern}")
    else:
        st.info("No multi-event suspicious patterns were observed for this alert.")

    # 5. Chronological evidence timeline using actual event timestamps
    st.markdown("### Chronological Evidence Timeline")
    timeline_start = findings.get("timeline_start")
    timeline_end = findings.get("timeline_end")
    if timeline_start or timeline_end:
        st.caption(f"Observed span: `{timeline_start or 'N/A'}` → `{timeline_end or 'N/A'}`")

    timeline_chart = build_evidence_timeline_chart(evidence)
    if timeline_chart is not None:
        st.altair_chart(timeline_chart, width="stretch")
    else:
        st.info("No valid event timestamps available to plot an evidence timeline.")

    # 4. Correlated security events in a readable evidence table
    st.markdown(f"### Correlated Evidence ({len(evidence)})")
    if evidence:
        evidence_rows = [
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
        st.dataframe(evidence_rows, width="stretch", hide_index=True)
        with st.expander("Full Correlated Event Details"):
            st.json(evidence)
    else:
        st.info("No correlated raw security events were found for this alert.")

    if active_result.get("status") == "awaiting_approval":
        render_approval_panel(
            active_result=active_result,
            responses_path=responses_path,
            key_prefix="inv",
        )
    else:
        render_decision_status(active_result)
