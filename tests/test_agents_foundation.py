"""Focused tests for Milestone 6 Task 1: LangGraph Foundation."""

import json
from pathlib import Path
import tempfile
import unittest

from src.agents.graph import (
    build_investigation_graph,
    load_alerts_and_events,
    run_investigation_workflow,
)
from src.agents.state import create_initial_state
from src.generator.schema import SecurityEvent
from src.generator.writer import JSONLWriter


class TestAgentsFoundation(unittest.TestCase):
    """Verify state definition, data loading, and LangGraph state transitions."""

    def test_create_initial_state_defaults(self) -> None:
        state = create_initial_state(
            alerts=[{"rule_id": "RULE-001", "severity": "high"}],
            events=[{"event_id": "evt-1"}],
        )

        self.assertEqual(len(state["alerts"]), 1)
        self.assertEqual(len(state["events"]), 1)
        self.assertIsNone(state["selected_alert"])
        self.assertEqual(state["completed_steps"], [])
        self.assertEqual(state["status"], "initialized")

    def test_workflow_state_transitions_with_synthetic_files(self) -> None:
        events = [
            SecurityEvent(
                event_id="evt-lg-1",
                timestamp="2026-12-01T04:40:00Z",
                event_type="login",
                source_ip="192.168.1.250",
                username="admin",
                severity="high",
                details={"status": "failed", "auth_method": "password"},
            )
        ]
        alert_record = {
            "rule_id": "RULE-001",
            "rule_name": "Brute Force Failed Logins",
            "severity": "high",
            "event_ids": ["evt-lg-1"],
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            events_path = tmp / "events.jsonl"
            alerts_path = tmp / "alerts.jsonl"

            JSONLWriter(events_path).write(events)
            alerts_path.write_text(json.dumps(alert_record) + "\n", encoding="utf-8")

            final_state = run_investigation_workflow(
                alerts_path=alerts_path,
                events_path=events_path,
                approved=True,
            )

            self.assertEqual(
                final_state["completed_steps"],
                ["triage", "investigate", "analyze", "approval", "response"],
            )
            self.assertEqual(final_state["next_step"], "finish")
            self.assertEqual(final_state["status"], "completed")
            self.assertEqual(final_state["selected_alert"], alert_record)
            self.assertIn("1 alert(s)", final_state["triage_summary"])
            self.assertIn("1 event(s)", final_state["investigation_summary"])
            self.assertEqual(final_state["threat_assessment"]["risk_level"], "high")

    def test_workflow_handles_empty_alerts_and_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            events_path = tmp / "empty_events.jsonl"
            alerts_path = tmp / "empty_alerts.jsonl"
            events_path.write_text("", encoding="utf-8")
            alerts_path.write_text("", encoding="utf-8")

            final_state = run_investigation_workflow(
                alerts_path=alerts_path,
                events_path=events_path,
            )

            self.assertEqual(final_state["alerts"], [])
            self.assertEqual(final_state["events"], [])
            self.assertIsNone(final_state["selected_alert"])
            self.assertEqual(
                final_state["completed_steps"],
                ["triage", "investigate", "analyze", "approval", "response"],
            )
            self.assertEqual(final_state["status"], "completed")

    def test_missing_alerts_file_raises_clear_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_alerts = Path(tmpdir) / "missing_alerts.jsonl"
            events_path = Path(tmpdir) / "events.jsonl"
            events_path.write_text("", encoding="utf-8")

            with self.assertRaises(FileNotFoundError):
                load_alerts_and_events(
                    alerts_path=missing_alerts,
                    events_path=events_path,
                )

    def test_workflow_runs_against_existing_project_data(self) -> None:
        final_state = run_investigation_workflow(approved=True)
        self.assertGreater(len(final_state["alerts"]), 0)
        self.assertEqual(len(final_state["events"]), 100)
        self.assertEqual(
            final_state["completed_steps"],
            ["triage", "investigate", "analyze", "approval", "response"],
        )
        self.assertEqual(final_state["status"], "completed")

    def test_graph_compiles_cleanly(self) -> None:
        graph = build_investigation_graph()
        self.assertIsNotNone(graph)


if __name__ == "__main__":
    unittest.main()
