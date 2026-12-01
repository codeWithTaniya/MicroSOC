"""Streamlit SOC dashboard foundation for MicroSOC."""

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
    build_alert_table_rows,
    compute_alert_overview,
    investigate_selected_alert,
    load_dashboard_alerts,
    load_simulated_response_history,
    submit_investigation_decision,
)
from src.agents.state import extract_alert_identifiers


def _render_overview(alerts_path: Path) -> None:
    """Render the SOC Overview metrics and breakdown charts."""
    alerts, status_message = load_dashboard_alerts(alerts_path)
    overview = compute_alert_overview(alerts)

    st.subheader("SOC Overview")
    if status_message:
        st.warning(status_message)

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Alerts", overview["total_alerts"])
    col2.metric("High Severity", overview["high"])
    col3.metric("Medium Severity", overview["medium"])
    col4.metric("Low Severity", overview["low"])

    det_col1, det_col2, det_col3 = st.columns(3)
    det_col1.metric("Rule-Based Alerts", overview["rule_based"])
    det_col2.metric("ML-Based Alerts (ML-001)", overview["ml_based"])
    det_col3.metric("Critical Severity", overview["critical"])

    if overview["total_alerts"] == 0:
        st.info("Run the MicroSOC detection pipeline to populate alerts for visualization.")
        return

    chart_col1, chart_col2 = st.columns(2)
    with chart_col1:
        st.markdown("**Severity Breakdown**")
        severity_chart_data = {
            "Severity": ["Critical", "High", "Medium", "Low"],
            "Count": [
                overview["critical"],
                overview["high"],
                overview["medium"],
                overview["low"],
            ],
        }
        st.bar_chart(severity_chart_data, x="Severity", y="Count")

    with chart_col2:
        st.markdown("**Detection Source Breakdown**")
        detection_chart_data = {
            "Source": ["Rule-Based", "ML-Based"],
            "Count": [overview["rule_based"], overview["ml_based"]],
        }
        st.bar_chart(detection_chart_data, x="Source", y="Count")


def _render_alert_investigation(alerts_path: Path, events_path: Path) -> None:
    """Render the selectable alerts table, alert details, and LangGraph investigation."""
    st.subheader("Alert Investigation")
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

    st.caption("Click a row in the table below (or use the selector) to inspect an alert.")
    table_event = st.dataframe(
        display_rows,
        width="stretch",
        hide_index=True,
        on_select="rerun",
        selection_mode="single-row",
    )

    selected_pos = 0
    if table_event and getattr(table_event, "selection", None):
        selected_indices = table_event.selection.get("rows", [])
        if selected_indices and 0 <= selected_indices[0] < len(filtered_rows):
            selected_pos = selected_indices[0]

    selected_pos = st.selectbox(
        "Selected Alert",
        options=list(range(len(filtered_rows))),
        index=selected_pos,
        format_func=lambda idx: (
            f"{filtered_rows[idx]['alert_id']} | "
            f"{filtered_rows[idx]['severity'].upper()} | "
            f"{filtered_rows[idx]['source_ip']}"
        ),
    )

    selected_row = filtered_rows[selected_pos]
    selected_alert = alerts[selected_row["index"]]
    identifiers = extract_alert_identifiers(selected_alert)

    st.divider()
    st.markdown("### Selected Alert Details")
    d_col1, d_col2, d_col3, d_col4 = st.columns(4)
    d_col1.metric("Alert ID", selected_row["alert_id"])
    d_col2.metric("Rule / Type", f"{selected_row['rule_id']} ({selected_row['detection_type']})")
    d_col3.metric("Severity", selected_row["severity"].upper())
    d_col4.metric("Source IP", selected_row["source_ip"])

    st.write(f"**Timestamp:** `{selected_row['timestamp'] or 'N/A'}`")
    st.write(f"**Username:** `{selected_row['username']}`")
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

    active_result = (
        st.session_state.get("investigation_result")
        if st.session_state.get("investigation_alert_id") == selected_row["alert_id"]
        else None
    )

    if active_result is not None:
        st.divider()
        st.markdown("### Investigation Results")
        if active_result.get("status") == "error":
            st.error(active_result.get("error") or "Investigation failed.")
            return

        assessment = active_result.get("threat_assessment", {})
        findings = active_result.get("investigation_findings", {})
        evidence = active_result.get("evidence", [])

        r_col1, r_col2, r_col3 = st.columns(3)
        r_col1.metric("Risk Level", str(assessment.get("risk_level", "unknown")).upper())
        r_col2.metric("Confidence", str(assessment.get("confidence", "unknown")).upper())
        r_col3.metric(
            "Recommended Action",
            str(assessment.get("recommended_simulated_action", "monitor_only")),
        )

        st.write(f"**Threat Category:** {assessment.get('threat_category', 'Unknown')}")
        st.write(f"**Investigation Summary:** {active_result.get('investigation_summary', '')}")
        st.write(f"**Reasoning:** {assessment.get('reasoning', '')}")

        patterns = findings.get("observed_patterns", [])
        if patterns:
            st.markdown("**Observed Findings & Patterns**")
            for pattern in patterns:
                st.write(f"- {pattern}")
        else:
            st.info("No multi-event suspicious patterns were observed for this alert.")

        st.markdown(f"**Correlated Events / Evidence ({len(evidence)})**")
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
            _render_approval_panel(
                active_result=active_result,
                responses_path=DEFAULT_SIMULATED_RESPONSES_PATH,
                key_prefix="inv",
            )
        else:
            _render_decision_status(active_result)


def _render_decision_status(result: dict) -> None:
    """Display the final decision and workflow status clearly."""
    status = result.get("status", "")
    decision = result.get("approval_decision", {})
    sim_response = result.get("simulated_response", {})

    st.divider()
    st.markdown("### Decision & Workflow Status")

    if status == "error":
        st.error(f"FAILED: {result.get('error') or 'Action failed.'}")
        return

    if status == "awaiting_approval":
        st.warning("PENDING: Awaiting human analyst approval before recording any simulated response.")
        return

    decision_label = decision.get("decision")
    if decision_label == "approved":
        st.success(
            f"APPROVED (Simulated Only): {sim_response.get('message', '')}"
        )
        st.write(
            f"**Reviewer:** `{decision.get('reviewer', 'human_analyst')}` | "
            f"**Workflow Status:** `{status}` | "
            f"**Response Status:** `{sim_response.get('status', 'simulated_executed')}`"
        )
        if decision.get("comment"):
            st.write(f"**Analyst Note:** {decision['comment']}")
        if sim_response.get("output_path"):
            st.caption(f"Persisted to `{sim_response['output_path']}`")
    elif decision_label == "rejected":
        st.error(
            f"REJECTED BY ANALYST: {sim_response.get('message', '')}"
        )
        st.write(
            f"**Reviewer:** `{decision.get('reviewer', 'human_analyst')}` | "
            f"**Workflow Status:** `{status}` | "
            f"**Response Status:** `{sim_response.get('status', 'rejected_by_analyst')}`"
        )
        if decision.get("comment"):
            st.write(f"**Analyst Note:** {decision['comment']}")
    else:
        st.info(
            f"COMPLETED (No Action Required): {sim_response.get('message', 'Monitoring only.')}"
        )


def _render_approval_panel(
    active_result: dict,
    responses_path: Path,
    key_prefix: str,
) -> None:
    """Render the human approval / rejection controls for a paused investigation."""
    assessment = active_result.get("threat_assessment", {})
    evidence = active_result.get("evidence", [])
    proposed_action = str(
        assessment.get("recommended_simulated_action", "monitor_only")
    )
    target = assessment.get("target") or {}

    st.divider()
    st.markdown("### Human Approval Gate (Simulated Response Only)")
    st.warning(
        "PENDING APPROVAL: No real system changes will ever run. "
        "Review the AI recommendation and evidence before approving or rejecting."
    )

    p_col1, p_col2, p_col3 = st.columns(3)
    p_col1.metric("AI-Recommended Action", proposed_action)
    p_col2.metric("Target IP", str(target.get("source_ip") or "—"))
    p_col3.metric("Target User", str(target.get("username") or "—"))

    st.write(f"**Reasoning:** {assessment.get('reasoning', '')}")
    st.write(f"**Supporting Evidence Count:** `{len(evidence)}` correlated event(s)")

    reviewer = st.text_input(
        "Analyst Name",
        value="soc_analyst",
        key=f"{key_prefix}_reviewer",
    )
    comment = st.text_input(
        "Decision Note (Optional)",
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
        if updated.get("approval_decision", {}).get("decision") == "rejected":
            history = list(st.session_state.get("session_decisions", []))
            history.insert(
                0,
                {
                    "timestamp": updated.get("simulated_response", {}).get("timestamp", ""),
                    "action": updated.get("simulated_response", {}).get("action", ""),
                    "status": "Rejected",
                    "target_ip": str(target.get("source_ip") or "—"),
                    "target_user": str(target.get("username") or "—"),
                    "reviewer": updated.get("approval_decision", {}).get("reviewer", "soc_analyst"),
                    "notes": updated.get("approval_decision", {}).get("comment", ""),
                },
            )
            st.session_state["session_decisions"] = history
        st.rerun()


def _render_approval_and_history(responses_path: Path) -> None:
    """Render the active approval gate/status and persisted simulated response history."""
    st.subheader("Human Approval & Simulated Responses")

    active_result = st.session_state.get("investigation_result")
    if active_result is None:
        st.info(
            "Select and investigate an alert in the **Alert Investigation** view first "
            "to review an AI-recommended action here."
        )
    elif active_result.get("status") == "awaiting_approval":
        _render_approval_panel(
            active_result=active_result,
            responses_path=responses_path,
            key_prefix="tab",
        )
    else:
        _render_decision_status(active_result)

    st.divider()
    st.markdown("### Simulated Response History")
    entries, status_msg = load_simulated_response_history(responses_path)
    if status_msg and not entries:
        st.info(status_msg)
    elif entries:
        history_rows = [
            {
                "timestamp": item.get("timestamp", ""),
                "status": "Approved (Simulated)" if item.get("approved") else "Failed",
                "action": item.get("action", ""),
                "target_ip": (item.get("target") or {}).get("source_ip") or "—",
                "target_user": (item.get("target") or {}).get("username") or "—",
                "reviewer": item.get("reviewer", ""),
                "notes": item.get("notes", ""),
            }
            for item in entries
        ]
        st.dataframe(history_rows, width="stretch", hide_index=True)

    session_rejected = st.session_state.get("session_decisions", [])
    if session_rejected:
        st.markdown("### Rejected Decisions (Current Session — Not Recorded as Approved)")
        st.dataframe(session_rejected, width="stretch", hide_index=True)


def main() -> None:
    """Configure page layout, sidebar navigation, and active dashboard view."""
    st.set_page_config(
        page_title=f"{PROJECT_NAME} | Security Operations Center",
        page_icon="🛡️",
        layout="wide",
    )

    st.title(f"🛡️ {PROJECT_NAME} — Security Operations Center")
    st.caption("Agentic AI-Powered Security Monitoring (Educational Simulation)")

    with st.sidebar:
        st.header("Navigation")
        page = st.radio(
            "Select View",
            options=[
                "SOC Overview",
                "Alert Investigation",
                "Human Approval & Responses",
            ],
        )
        st.divider()
        st.caption(f"Alerts source: `{DEFAULT_ALERTS_PATH}`")
        st.caption(f"Events source: `{DEFAULT_EVENTS_PATH}`")
        st.caption(f"Responses log: `{DEFAULT_SIMULATED_RESPONSES_PATH}`")
        if st.button("Refresh Alerts"):
            st.rerun()

    if page == "SOC Overview":
        _render_overview(DEFAULT_ALERTS_PATH)
    elif page == "Alert Investigation":
        _render_alert_investigation(DEFAULT_ALERTS_PATH, DEFAULT_EVENTS_PATH)
    else:
        _render_approval_and_history(DEFAULT_SIMULATED_RESPONSES_PATH)


if __name__ == "__main__":
    main()
