"""Focused tests for Milestone 6 Task 3: Human Approval & Simulated Response."""

import json
from pathlib import Path
import tempfile
import unittest

from src.agents.graph import resume_investigation, start_investigation
from src.generator.schema import SecurityEvent
from src.generator.writer import JSONLWriter


def _write_synthetic_incident(tmpdir: str) -> tuple[Path, Path]:
    """Write a synthetic brute-force alert and matching events to temp files."""
    tmp = Path(tmpdir)
    events_path = tmp / "events.jsonl"
    alerts_path = tmp / "alerts.jsonl"

    events = [
        SecurityEvent(
            event_id=f"evt-hitl-{i}",
            timestamp=f"2026-12-01T05:20:0{i}Z",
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
        "rule_name": "Brute Force Failed Logins",
        "description": "Detected 6 consecutive failed login attempts for user 'admin' from 192.168.1.250.",
        "severity": "high",
        "event_ids": [e.event_id for e in events],
        "timestamp": events[-1].timestamp,
        "source_ips": ["192.168.1.250"],
        "usernames": ["admin"],
        "metadata": {"attempt_count": 6},
    }

    JSONLWriter(events_path).write(events)
    alerts_path.write_text(json.dumps(alert) + "\n", encoding="utf-8")
    return alerts_path, events_path


class TestHumanApprovalWorkflow(unittest.TestCase):
    """Test LangGraph interrupt(), MemorySaver checkpointing, and simulated response."""

    def test_workflow_pauses_at_human_approval_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            alerts_path, events_path = _write_synthetic_incident(tmpdir)
            thread_id = "test-pause-thread"

            _, paused_state = start_investigation(
                alerts_path=alerts_path,
                events_path=events_path,
                thread_id=thread_id,
            )

            self.assertIn("__interrupt__", paused_state)
            interrupt_payload = paused_state["__interrupt__"][0].value
            self.assertEqual(interrupt_payload["proposed_action"], "simulate_block_ip")
            self.assertEqual(interrupt_payload["risk_level"], "high")
            self.assertIn("Investigated", interrupt_payload["investigation_summary"])
            self.assertEqual(interrupt_payload["selected_alert"]["rule_id"], "RULE-001")

    def test_analyst_approval_resumes_and_records_simulated_action(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            alerts_path, events_path = _write_synthetic_incident(tmpdir)
            thread_id = "test-approve-thread"

            graph, paused_state = start_investigation(
                alerts_path=alerts_path,
                events_path=events_path,
                thread_id=thread_id,
            )
            self.assertIn("__interrupt__", paused_state)

            final_state = resume_investigation(
                graph=graph,
                thread_id=thread_id,
                approved=True,
                reviewer="analyst_alex",
                comment="Confirmed repeated failed logins.",
            )

            self.assertNotIn("__interrupt__", final_state)
            self.assertEqual(final_state["status"], "completed")
            self.assertEqual(
                final_state["completed_steps"],
                ["triage", "investigate", "analyze", "approval", "response"],
            )

            decision = final_state["approval_decision"]
            self.assertTrue(decision["required"])
            self.assertTrue(decision["approved"])
            self.assertEqual(decision["decision"], "approved")
            self.assertEqual(decision["reviewer"], "analyst_alex")

            sim_response = final_state["simulated_response"]
            self.assertEqual(sim_response["status"], "simulated_executed")
            self.assertTrue(sim_response["simulated"])
            self.assertEqual(sim_response["action"], "simulate_block_ip")
            self.assertIn("SIMULATED ONLY", sim_response["message"])

            report = final_state["final_report"]
            self.assertEqual(report["selected_alert"]["rule_id"], "RULE-001")
            self.assertEqual(len(report["investigation_evidence"]), 6)
            self.assertEqual(report["risk_assessment"]["risk_level"], "high")
            self.assertEqual(report["proposed_action"], "simulate_block_ip")
            self.assertEqual(report["approval_decision"]["decision"], "approved")

    def test_analyst_rejection_skips_simulated_action(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            alerts_path, events_path = _write_synthetic_incident(tmpdir)
            thread_id = "test-reject-thread"

            graph, paused_state = start_investigation(
                alerts_path=alerts_path,
                events_path=events_path,
                thread_id=thread_id,
            )
            self.assertIn("__interrupt__", paused_state)

            final_state = resume_investigation(
                graph=graph,
                thread_id=thread_id,
                approved=False,
                reviewer="analyst_sam",
                comment="Authorized penetration test activity.",
            )

            self.assertEqual(final_state["status"], "completed")
            decision = final_state["approval_decision"]
            self.assertTrue(decision["required"])
            self.assertFalse(decision["approved"])
            self.assertEqual(decision["decision"], "rejected")
            self.assertEqual(decision["reviewer"], "analyst_sam")

            sim_response = final_state["simulated_response"]
            self.assertEqual(sim_response["status"], "rejected_by_analyst")
            self.assertFalse(sim_response["simulated"])
            self.assertIn("rejected", sim_response["message"].lower())

            report = final_state["final_report"]
            self.assertEqual(report["approval_decision"]["decision"], "rejected")
            self.assertEqual(report["proposed_action"], "simulate_block_ip")

    def test_existing_dataset_pause_and_resume_end_to_end(self) -> None:
        thread_id = "test-real-dataset-hitl"
        graph, paused_state = start_investigation(thread_id=thread_id)
        self.assertIn("__interrupt__", paused_state)

        final_state = resume_investigation(
            graph=graph,
            thread_id=thread_id,
            approved=True,
            reviewer="soc_lead",
        )
        self.assertEqual(final_state["status"], "completed")
        self.assertEqual(final_state["final_report"]["selected_alert"]["rule_id"], "RULE-001")
        self.assertEqual(
            final_state["final_report"]["simulated_response"]["status"],
            "simulated_executed",
        )


if __name__ == "__main__":
    unittest.main()
