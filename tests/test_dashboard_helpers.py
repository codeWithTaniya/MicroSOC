"""Unit tests for MicroSOC dashboard data-loading and overview helpers."""

import json
from pathlib import Path
import tempfile
import unittest

from dashboard.helpers import (
    build_alert_table_rows,
    compute_alert_overview,
    investigate_selected_alert,
    load_dashboard_alerts,
    load_simulated_response_history,
    submit_investigation_decision,
)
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


if __name__ == "__main__":
    unittest.main()
