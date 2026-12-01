"""Unit tests for MicroSOC dashboard data-loading and overview helpers."""

import json
from pathlib import Path
import tempfile
import unittest

from dashboard.charts import (
    build_activity_timeline_chart,
    build_detection_source_chart,
    build_evidence_timeline_chart,
    build_severity_chart,
    build_top_entities_chart,
)
from dashboard.helpers import (
    build_agent_activity_trace,
    build_alert_table_rows,
    compute_alert_overview,
    compute_monitoring_analytics,
    filter_alert_rows,
    filter_response_entries,
    investigate_selected_alert,
    load_dashboard_alerts,
    load_dashboard_events,
    load_simulated_response_history,
    submit_investigation_decision,
    sync_alert_selection,
)
from dashboard.ui import severity_badge_html, status_badge_html
from src.generator.schema import SecurityEvent
from src.generator.writer import JSONLWriter


class TestDashboardHelpers(unittest.TestCase):
    """Verify safe alert loading and accurate overview metric calculations."""

    def test_compute_alert_overview_counts_real_breakdown(self) -> None:
        sample_alerts = [
            {"rule_id": "RULE-001", "severity": "high"},
            {"rule_id": "RULE-002", "severity": "critical"},
            {"rule_id": "RULE-003", "severity": "medium"},
            {"rule_id": "RULE-004", "severity": "medium"},
            {"rule_id": "ML-001", "severity": "low"},
            {"rule_id": "ML-001", "severity": "high"},
        ]

        overview = compute_alert_overview(sample_alerts)

        self.assertEqual(overview["total_alerts"], 6)
        self.assertEqual(overview["critical"], 1)
        self.assertEqual(overview["high"], 2)
        self.assertEqual(overview["medium"], 2)
        self.assertEqual(overview["low"], 1)
        self.assertEqual(overview["rule_based"], 4)
        self.assertEqual(overview["ml_based"], 2)

    def test_compute_alert_overview_empty_input(self) -> None:
        overview = compute_alert_overview([])
        self.assertEqual(
            overview,
            {
                "total_alerts": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "rule_based": 0,
                "ml_based": 0,
            },
        )

    def test_load_dashboard_alerts_handles_missing_empty_and_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            missing_alerts, missing_msg = load_dashboard_alerts(tmp / "missing.jsonl")
            self.assertEqual(missing_alerts, [])
            self.assertIsNotNone(missing_msg)
            self.assertIn("not found", missing_msg)

            empty_file = tmp / "empty.jsonl"
            empty_file.write_text("", encoding="utf-8")
            empty_alerts, empty_msg = load_dashboard_alerts(empty_file)
            self.assertEqual(empty_alerts, [])
            self.assertIsNotNone(empty_msg)
            self.assertIn("No alerts found", empty_msg)

            bad_file = tmp / "bad.jsonl"
            bad_file.write_text("{broken json\n", encoding="utf-8")
            bad_alerts, bad_msg = load_dashboard_alerts(bad_file)
            self.assertEqual(bad_alerts, [])
            self.assertIsNotNone(bad_msg)
            self.assertIn("Unable to read alerts", bad_msg)

    def test_load_dashboard_alerts_existing_project_dataset(self) -> None:
        alerts, status_msg = load_dashboard_alerts()
        self.assertIsNone(status_msg)
        self.assertGreater(len(alerts), 0)

        overview = compute_alert_overview(alerts)
        self.assertEqual(overview["total_alerts"], len(alerts))
        self.assertEqual(
            overview["rule_based"] + overview["ml_based"], overview["total_alerts"]
        )

    def test_build_alert_table_rows_normalizes_rule_and_ml_alerts(self) -> None:
        alerts = [
            {
                "rule_id": "RULE-001",
                "severity": "high",
                "timestamp": "2026-12-01T10:00:00Z",
                "event_ids": ["evt-1", "evt-2"],
                "source_ips": ["192.168.1.250"],
                "usernames": ["admin"],
                "description": "Brute force detected",
            },
            {
                "alert_id": "ml-001-evt-3",
                "rule_id": "ML-001",
                "severity": "low",
                "timestamp": "2026-12-01T10:01:00Z",
                "event_id": "evt-3",
                "description": "ML anomaly",
                "context": {"source_ip": None, "username": "eve"},
            },
        ]

        rows = build_alert_table_rows(alerts)

        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["alert_id"], "RULE-001-evt-1")
        self.assertEqual(rows[0]["detection_type"], "Rule-Based")
        self.assertEqual(rows[0]["source_ip"], "192.168.1.250")
        self.assertEqual(rows[0]["username"], "admin")

        self.assertEqual(rows[1]["alert_id"], "ml-001-evt-3")
        self.assertEqual(rows[1]["detection_type"], "ML Anomaly")
        self.assertEqual(rows[1]["source_ip"], "—")
        self.assertEqual(rows[1]["username"], "eve")

    def test_investigate_selected_alert_correlates_real_events(self) -> None:
        events = [
            SecurityEvent(
                event_id=f"evt-dash-{i}",
                timestamp=f"2026-12-01T11:00:0{i}Z",
                event_type="login",
                source_ip="192.168.1.250",
                username="admin",
                severity="high",
                details={"status": "failed", "auth_method": "password"},
            )
            for i in range(6)
        ]
        alert = {
            "rule_id": "RULE-001",
            "severity": "high",
            "event_ids": [e.event_id for e in events],
            "source_ips": ["192.168.1.250"],
            "usernames": ["admin"],
            "description": "6 consecutive failed logins",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            events_path = Path(tmpdir) / "events.jsonl"
            JSONLWriter(events_path).write(events)

            result = investigate_selected_alert(alert, events_path=events_path)

            self.assertEqual(result["status"], "awaiting_approval")
            self.assertIsNone(result["error"])
            self.assertEqual(len(result["evidence"]), 6)
            self.assertEqual(result["threat_assessment"]["risk_level"], "high")
            self.assertEqual(result["threat_assessment"]["confidence"], "high")
            self.assertEqual(
                result["threat_assessment"]["recommended_simulated_action"],
                "simulate_block_ip",
            )

    def test_investigate_selected_alert_handles_missing_and_empty_inputs(self) -> None:
        none_res = investigate_selected_alert(None)
        self.assertEqual(none_res["status"], "error")
        self.assertIn("No alert selected", none_res["error"])

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            missing_res = investigate_selected_alert(
                {"rule_id": "RULE-003", "severity": "medium"},
                events_path=tmp / "missing_events.jsonl",
            )
            self.assertEqual(missing_res["status"], "error")
            self.assertIn("not found", missing_res["error"])

            empty_events = tmp / "empty_events.jsonl"
            empty_events.write_text("", encoding="utf-8")
            empty_res = investigate_selected_alert(
                {"rule_id": "RULE-003", "severity": "medium", "event_ids": ["evt-x"]},
                events_path=empty_events,
            )
            self.assertEqual(empty_res["status"], "awaiting_approval")
            self.assertEqual(empty_res["evidence"], [])
            self.assertEqual(empty_res["threat_assessment"]["confidence"], "low")

    def test_submit_decision_approve_persists_and_blocks_duplicate(self) -> None:
        events = [
            SecurityEvent(
                event_id=f"evt-app-{i}",
                timestamp=f"2026-12-01T11:30:0{i}Z",
                event_type="login",
                source_ip="192.168.1.250",
                username="admin",
                severity="high",
                details={"status": "failed", "auth_method": "password"},
            )
            for i in range(6)
        ]
        alert = {
            "rule_id": "RULE-001",
            "severity": "high",
            "event_ids": [e.event_id for e in events],
            "source_ips": ["192.168.1.250"],
            "usernames": ["admin"],
            "description": "6 consecutive failed logins",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            events_path = tmp / "events.jsonl"
            responses_path = tmp / "simulated_responses.jsonl"
            JSONLWriter(events_path).write(events)

            inv = investigate_selected_alert(alert, events_path=events_path)
            self.assertEqual(inv["status"], "awaiting_approval")

            approved = submit_investigation_decision(
                inv,
                approved=True,
                reviewer="analyst_ui",
                comment="Confirmed brute force.",
                responses_path=responses_path,
            )
            self.assertEqual(approved["status"], "completed")
            self.assertEqual(approved["approval_decision"]["decision"], "approved")
            self.assertTrue(approved["simulated_response"]["persisted"])

            history, msg = load_simulated_response_history(responses_path)
            self.assertIsNone(msg)
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["action"], "simulate_block_ip")
            self.assertTrue(history[0]["approved"])

            # Duplicate submission must be blocked cleanly
            dup = submit_investigation_decision(
                approved,
                approved=True,
                responses_path=responses_path,
            )
            self.assertIn("duplicate submission blocked", dup["error"].lower())
            history_after, _ = load_simulated_response_history(responses_path)
            self.assertEqual(len(history_after), 1)

    def test_submit_decision_reject_never_records_response(self) -> None:
        events = [
            SecurityEvent(
                event_id=f"evt-rej-{i}",
                timestamp=f"2026-12-01T11:35:0{i}Z",
                event_type="login",
                source_ip="192.168.1.250",
                username="admin",
                severity="high",
                details={"status": "failed", "auth_method": "password"},
            )
            for i in range(6)
        ]
        alert = {
            "rule_id": "RULE-001",
            "severity": "high",
            "event_ids": [e.event_id for e in events],
            "source_ips": ["192.168.1.250"],
            "usernames": ["admin"],
            "description": "6 consecutive failed logins",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            events_path = tmp / "events.jsonl"
            responses_path = tmp / "simulated_responses.jsonl"
            JSONLWriter(events_path).write(events)

            inv = investigate_selected_alert(alert, events_path=events_path)
            rejected = submit_investigation_decision(
                inv,
                approved=False,
                reviewer="analyst_ui",
                comment="Authorized scanner test.",
                responses_path=responses_path,
            )

            self.assertEqual(rejected["status"], "completed")
            self.assertEqual(rejected["approval_decision"]["decision"], "rejected")
            self.assertEqual(
                rejected["simulated_response"]["status"], "rejected_by_analyst"
            )
            self.assertFalse(responses_path.exists())

            history, msg = load_simulated_response_history(responses_path)
            self.assertEqual(history, [])
            self.assertIn("No simulated responses", msg)

    def test_sync_alert_selection_handles_table_clicks_and_dropdown_changes(self) -> None:
        filtered_rows = [{"index": 10}, {"index": 20}, {"index": 30}]

        # Initial load falls back to first visible alert index
        selected, prev_rows = sync_alert_selection(filtered_rows, [], None, None)
        self.assertEqual(selected, 10)
        self.assertEqual(prev_rows, [])

        # Clicking row 2 in table updates dropdown selection to index 30
        selected, prev_rows = sync_alert_selection(filtered_rows, [2], prev_rows, selected)
        self.assertEqual(selected, 30)
        self.assertEqual(prev_rows, [2])

        # Changing dropdown manually to index 20 stays synced even while table stays at [2]
        selected, prev_rows = sync_alert_selection(filtered_rows, [2], prev_rows, 20)
        self.assertEqual(selected, 20)
        self.assertEqual(prev_rows, [2])

        # Clicking row 0 in table afterward updates dropdown selection to index 10
        selected, prev_rows = sync_alert_selection(filtered_rows, [0], prev_rows, selected)
        self.assertEqual(selected, 10)
        self.assertEqual(prev_rows, [0])

        # Filtering away current selection cleanly resets to first visible item
        selected, _ = sync_alert_selection([{"index": 99}], [], [], 10)
        self.assertEqual(selected, 99)

        # Empty table returns None
        selected, prev_rows = sync_alert_selection([], [], [], None)
        self.assertIsNone(selected)
        self.assertEqual(prev_rows, [])

    def test_ui_badge_helpers_escape_html_and_preserve_labels(self) -> None:
        sev_html = severity_badge_html("high")
        self.assertIn("HIGH", sev_html)

        xss_html = severity_badge_html("<script>alert(1)</script>")
        self.assertNotIn("<script>", xss_html)
        self.assertIn("&lt;SCRIPT&gt;", xss_html)

        status_html = status_badge_html("awaiting_approval", label="PENDING APPROVAL")
        self.assertIn("PENDING APPROVAL", status_html)

    def test_load_dashboard_events_handles_missing_empty_and_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            missing_events, missing_msg = load_dashboard_events(tmp / "missing.jsonl")
            self.assertEqual(missing_events, [])
            self.assertIn("not found", missing_msg)

            empty_path = tmp / "empty.jsonl"
            empty_path.write_text("", encoding="utf-8")
            empty_events, empty_msg = load_dashboard_events(empty_path)
            self.assertEqual(empty_events, [])
            self.assertIn("No security events", empty_msg)

            valid_path = tmp / "events.jsonl"
            JSONLWriter(valid_path).write(
                [
                    SecurityEvent(
                        event_id="evt-mon-1",
                        timestamp="2026-12-01T10:00:00Z",
                        event_type="login",
                        source_ip="10.0.1.25",
                        username="alice",
                        severity="low",
                        details={"status": "success"},
                    )
                ]
            )
            loaded, msg = load_dashboard_events(valid_path)
            self.assertIsNone(msg)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["event_id"], "evt-mon-1")

    def test_filter_alert_rows_by_severity_type_and_search(self) -> None:
        alerts = [
            {
                "rule_id": "RULE-001",
                "severity": "high",
                "timestamp": "2026-12-01T10:00:00Z",
                "event_ids": ["evt-1"],
                "source_ips": ["192.168.1.250"],
                "usernames": ["admin"],
                "description": "Brute force",
            },
            {
                "alert_id": "ml-001-evt-2",
                "rule_id": "ML-001",
                "severity": "medium",
                "timestamp": "2026-12-01T10:02:00Z",
                "event_id": "evt-2",
                "description": "Anomalous file",
                "context": {"source_ip": "10.0.1.99", "username": "dana"},
            },
        ]
        rows = build_alert_table_rows(alerts)

        self.assertEqual(len(filter_alert_rows(rows)), 2)
        self.assertEqual(len(filter_alert_rows(rows, severities=["high"])), 1)
        self.assertEqual(
            filter_alert_rows(rows, detection_types=["ML Anomaly"])[0]["alert_id"],
            "ml-001-evt-2",
        )
        self.assertEqual(
            filter_alert_rows(rows, search_query="192.168.1.250")[0]["rule_id"],
            "RULE-001",
        )
        self.assertEqual(
            filter_alert_rows(rows, search_query="DANA")[0]["alert_id"],
            "ml-001-evt-2",
        )
        self.assertEqual(
            filter_alert_rows(rows, search_query="ml-001-evt-2")[0]["alert_id"],
            "ml-001-evt-2",
        )
        self.assertEqual(filter_alert_rows(rows, search_query="not-found"), [])
        self.assertEqual(filter_alert_rows([], search_query="admin"), [])

    def test_compute_monitoring_analytics_real_aggregation_and_edge_cases(self) -> None:
        empty_stats = compute_monitoring_analytics([], [])
        self.assertEqual(empty_stats["total_alerts"], 0)
        self.assertEqual(empty_stats["total_events"], 0)
        self.assertEqual(empty_stats["top_source_ips"], [])
        self.assertEqual(empty_stats["top_usernames"], [])
        self.assertEqual(empty_stats["timeline"], [])
        self.assertEqual(empty_stats["high_priority_alerts"], [])

        alerts = [
            {
                "rule_id": "RULE-001",
                "severity": "high",
                "timestamp": "2026-12-01T10:00:15Z",
                "event_ids": ["evt-1", "evt-2"],
                "source_ips": ["192.168.1.250"],
                "usernames": ["admin"],
            },
            {
                "rule_id": "RULE-002",
                "severity": "critical",
                "timestamp": "2026-12-01T10:01:05Z",
                "event_ids": ["evt-3"],
                "source_ips": ["192.168.1.250"],
                "usernames": [],
            },
            {
                "alert_id": "ml-001-evt-4",
                "rule_id": "ML-001",
                "severity": "low",
                "timestamp": "invalid-timestamp",
                "event_id": "evt-4",
                "context": {"source_ip": None, "username": "eve"},
            },
        ]
        events = [
            {
                "event_id": "evt-1",
                "timestamp": "2026-12-01T10:00:10Z",
                "source_ip": "192.168.1.250",
                "username": "admin",
            },
            {
                "event_id": "evt-5",
                "timestamp": "bad-ts",
                "source_ip": "10.0.1.50",
                "username": None,
            },
        ]

        stats = compute_monitoring_analytics(alerts, events, top_n=3)
        self.assertEqual(stats["total_alerts"], 3)
        self.assertEqual(stats["total_events"], 2)
        self.assertEqual(stats["top_source_ips"][0]["source_ip"], "192.168.1.250")
        self.assertEqual(stats["top_source_ips"][0]["alert_count"], 2)
        self.assertEqual(stats["top_source_ips"][0]["event_count"], 1)
        self.assertEqual(stats["top_usernames"][0]["username"], "admin")
        self.assertEqual(len(stats["timeline"]), 2)
        self.assertEqual(stats["timeline"][0]["time_bucket"], "2026-12-01 10:00")
        self.assertEqual(stats["high_priority_alerts"][0]["rule_id"], "RULE-002")

        # Verify Altair chart builders accept overview and analytics output cleanly
        overview = compute_alert_overview(alerts)
        self.assertIsNotNone(build_severity_chart(overview).to_dict())
        self.assertIsNotNone(build_detection_source_chart(overview).to_dict())
        self.assertIsNotNone(build_activity_timeline_chart(stats["timeline"]).to_dict())
        self.assertIsNotNone(
            build_top_entities_chart(stats["top_source_ips"], "source_ip", "Source IP").to_dict()
        )

    def test_build_agent_activity_trace_handles_empty_incomplete_interrupted_and_completed(self) -> None:
        # 1. None / empty input produces idle pending trace without fabrication
        idle_trace = build_agent_activity_trace(None)
        self.assertFalse(idle_trace["has_activity"])
        self.assertEqual(idle_trace["workflow_status"], "idle")
        self.assertEqual(idle_trace["completed_count"], 0)
        self.assertEqual(idle_trace["mcp_tool_statuses"], [])
        self.assertTrue(all(s["status"] == "pending" for s in idle_trace["steps"]))

        # 2. Failed early error preserves empty downstream steps cleanly
        early_error = investigate_selected_alert(None)
        err_trace = build_agent_activity_trace(early_error)
        self.assertTrue(err_trace["has_activity"])
        self.assertEqual(err_trace["workflow_status"], "error")
        self.assertEqual(err_trace["completed_count"], 0)
        by_stage = {s["stage_key"]: s for s in err_trace["steps"]}
        self.assertEqual(by_stage["supervisor"]["status"], "failed")
        self.assertEqual(by_stage["investigate"]["status"], "pending")
        self.assertEqual(by_stage["response"]["status"], "pending")

        # 3. Real workflow paused at human approval then completed after decision
        events = [
            SecurityEvent(
                event_id=f"evt-trace-{i}",
                timestamp=f"2026-12-01T12:00:0{i}Z",
                event_type="login",
                source_ip="192.168.1.250",
                username="admin",
                severity="high",
                details={"status": "failed", "auth_method": "password"},
            )
            for i in range(6)
        ]
        alert = {
            "rule_id": "RULE-001",
            "severity": "high",
            "event_ids": [e.event_id for e in events],
            "source_ips": ["192.168.1.250"],
            "usernames": ["admin"],
            "description": "6 consecutive failed logins",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            events_path = tmp / "events.jsonl"
            responses_path = tmp / "simulated_responses.jsonl"
            JSONLWriter(events_path).write(events)

            inv = investigate_selected_alert(alert, events_path=events_path)
            self.assertEqual(inv["completed_steps"], ["triage", "investigate", "analyze"])
            self.assertIn("selected_priority_tier", inv["triage_results"])
            self.assertFalse(inv["use_mcp"])

            paused_trace = build_agent_activity_trace(inv)
            self.assertEqual(paused_trace["workflow_status"], "awaiting_approval")
            self.assertEqual(paused_trace["completed_count"], 4)
            self.assertEqual(paused_trace["mcp_tool_statuses"], [])
            paused_map = {s["stage_key"]: s for s in paused_trace["steps"]}
            self.assertEqual(paused_map["supervisor"]["status"], "completed")
            self.assertEqual(paused_map["triage"]["status"], "completed")
            self.assertEqual(paused_map["investigate"]["status"], "completed")
            self.assertEqual(paused_map["analyze"]["status"], "completed")
            self.assertEqual(paused_map["approval"]["status"], "interrupted")
            self.assertEqual(paused_map["response"]["status"], "pending")

            # Chronological evidence timeline builds on valid evidence timestamps
            self.assertIsNotNone(build_evidence_timeline_chart(inv["evidence"]).to_dict())
            self.assertIsNone(build_evidence_timeline_chart([]))
            self.assertIsNone(build_evidence_timeline_chart([{"event_id": "x", "timestamp": "bad"}]))

            done = submit_investigation_decision(
                inv,
                approved=False,
                reviewer="analyst_trace",
                comment="False positive drill.",
                responses_path=responses_path,
            )
            self.assertEqual(
                done["completed_steps"],
                ["triage", "investigate", "analyze", "approval", "response"],
            )
            done_trace = build_agent_activity_trace(done)
            self.assertEqual(done_trace["workflow_status"], "completed")
            self.assertEqual(done_trace["completed_count"], 6)
            self.assertTrue(all(s["status"] == "completed" for s in done_trace["steps"]))

        # 4. Known MCP context populates mcp_tool_statuses accurately
        mcp_trace = build_agent_activity_trace(
            {
                "status": "completed",
                "thread_id": "mcp-thread-1",
                "use_mcp": True,
                "completed_steps": ["triage", "investigate", "analyze", "approval", "response"],
                "mcp_context": {
                    "get_alerts": {"status": "ok"},
                    "get_event_details": {"status": "ok", "fetched_count": 3},
                },
            }
        )
        self.assertTrue(mcp_trace["use_mcp"])
        self.assertEqual(len(mcp_trace["mcp_tool_statuses"]), 2)
        self.assertEqual(mcp_trace["mcp_tool_statuses"][1]["fetched_count"], 3)

    def test_filter_response_entries_supports_persisted_and_session_formats(self) -> None:
        persisted = [
            {
                "timestamp": "2026-12-01T12:00:00Z",
                "action": "simulate_block_ip",
                "target": {"source_ip": "192.168.1.250", "username": "admin"},
                "approved": True,
                "reviewer": "alice_soc",
                "notes": "Verified brute force",
            },
            {
                "timestamp": "2026-12-01T12:05:00Z",
                "action": "simulate_rate_limit_ip",
                "target": {"source_ip": "10.0.1.50", "username": None},
                "approved": True,
                "reviewer": "bob_soc",
                "notes": "High transfer",
            },
        ]
        session_rejected = [
            {
                "timestamp": "2026-12-01T12:10:00Z",
                "action": "flag_for_analyst_review",
                "status": "Rejected (Session Only)",
                "target_ip": "172.16.10.5",
                "target_user": "charlie",
                "reviewer": "alice_soc",
                "notes": "Authorized pentest",
            }
        ]

        self.assertEqual(filter_response_entries([]), [])
        self.assertEqual(len(filter_response_entries(persisted)), 2)
        self.assertEqual(
            len(filter_response_entries(persisted, actions=["simulate_block_ip"])),
            1,
        )
        self.assertEqual(
            filter_response_entries(persisted, search_query="10.0.1.50")[0]["action"],
            "simulate_rate_limit_ip",
        )
        self.assertEqual(
            filter_response_entries(session_rejected, search_query="PENTEST")[0]["target_user"],
            "charlie",
        )
        self.assertEqual(filter_response_entries(session_rejected, search_query="missing"), [])


if __name__ == "__main__":
    unittest.main()
