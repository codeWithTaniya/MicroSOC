"""Focused tests for Milestone 6 Task 2: Triage, Investigation, and Threat Analysis."""

import unittest

from src.agents.graph import build_investigation_graph, run_investigation_workflow
from src.agents.nodes.analyst import threat_analysis_node
from src.agents.nodes.investigator import investigation_node
from src.agents.nodes.triage import triage_node
from src.agents.state import create_initial_state


def _sample_alerts_and_events() -> tuple[list[dict], list[dict]]:
    """Create realistic Rule + ML alerts and matching synthetic events."""
    events = [
        *[
            {
                "event_id": f"evt-bf-{i}",
                "timestamp": f"2026-12-01T05:00:0{i}+00:00",
                "event_type": "login",
                "source_ip": "192.168.1.250",
                "username": "admin",
                "severity": "high",
                "details": {"status": "failed", "auth_method": "password"},
            }
            for i in range(6)
        ],
        {
            "event_id": "evt-net-1",
            "timestamp": "2026-12-01T05:01:00+00:00",
            "event_type": "network",
            "source_ip": "10.0.1.33",
            "username": "alice",
            "severity": "medium",
            "details": {
                "destination_ip": "10.0.1.99",
                "destination_port": 80,
                "protocol": "TCP",
                "bytes_transferred": 55000,
            },
        },
        {
            "event_id": "evt-norm-1",
            "timestamp": "2026-12-01T05:02:00+00:00",
            "event_type": "file",
            "source_ip": None,
            "username": "bob",
            "severity": "low",
            "details": {"file_path": "/home/bob/notes.txt", "action": "read"},
        },
    ]

    alerts = [
        {
            "alert_id": "ml-001-evt-norm-1",
            "rule_id": "ML-001",
            "event_id": "evt-norm-1",
            "timestamp": "2026-12-01T05:02:00+00:00",
            "anomaly_score": -0.012,
            "description": "Anomalous file event detected by Isolation Forest.",
            "severity": "low",
            "context": {"event_type": "file", "source_ip": None, "username": "bob"},
        },
        {
            "rule_id": "RULE-003",
            "rule_name": "Suspicious Network Activity",
            "description": "Suspicious network activity: high data volume (55000 bytes).",
            "severity": "medium",
            "event_ids": ["evt-net-1"],
            "timestamp": "2026-12-01T05:01:00+00:00",
            "source_ips": ["10.0.1.33"],
            "usernames": ["alice"],
            "metadata": {"bytes_transferred": 55000},
        },
        {
            "rule_id": "RULE-001",
            "rule_name": "Brute Force Failed Logins",
            "description": "Detected 6 consecutive failed login attempts for user 'admin' from 192.168.1.250.",
            "severity": "high",
            "event_ids": [f"evt-bf-{i}" for i in range(6)],
            "timestamp": "2026-12-01T05:00:05+00:00",
            "source_ips": ["192.168.1.250"],
            "usernames": ["admin"],
            "metadata": {"attempt_count": 6},
        },
    ]
    return alerts, events


class TestAgentsLogic(unittest.TestCase):
    """Test real deterministic agent logic and LangGraph integration."""

    def test_triage_prioritizes_highest_severity_and_brute_force(self) -> None:
        alerts, events = _sample_alerts_and_events()
        state = create_initial_state(alerts=alerts, events=events)

        result = triage_node(state)

        self.assertEqual(result["selected_alert"]["rule_id"], "RULE-001")
        self.assertEqual(result["triage_results"]["total_alerts"], 3)
        self.assertEqual(
            result["triage_results"]["prioritized_incidents"][0]["rule_id"],
            "RULE-001",
        )
        self.assertGreater(
            result["triage_results"]["selected_priority_score"], 80.0
        )

    def test_investigator_correlates_without_inventing_evidence(self) -> None:
        alerts, events = _sample_alerts_and_events()
        state = create_initial_state(alerts=alerts, events=events)
        state.update(triage_node(state))

        result = investigation_node(state)
        evidence_ids = [ev["event_id"] for ev in result["evidence"]]

        self.assertEqual(evidence_ids, [f"evt-bf-{i}" for i in range(6)])
        self.assertNotIn("evt-net-1", evidence_ids)
        self.assertNotIn("evt-norm-1", evidence_ids)
        self.assertEqual(result["investigation_findings"]["matched_event_count"], 6)
        self.assertIn("192.168.1.250", result["investigation_findings"]["involved_source_ips"])
        self.assertTrue(
            any("failed login" in p.lower() for p in result["investigation_findings"]["observed_patterns"])
        )

    def test_investigator_supports_ml_alert_context_correlation(self) -> None:
        alerts, events = _sample_alerts_and_events()
        ml_only = [alerts[0]]
        state = create_initial_state(alerts=ml_only, events=events)
        state.update(triage_node(state))

        result = investigation_node(state)
        self.assertEqual([ev["event_id"] for ev in result["evidence"]], ["evt-norm-1"])

    def test_threat_analysis_produces_structured_assessment(self) -> None:
        alerts, events = _sample_alerts_and_events()
        state = create_initial_state(alerts=alerts, events=events)
        state.update(triage_node(state))
        state.update(investigation_node(state))

        result = threat_analysis_node(state)
        assessment = result["threat_assessment"]

        self.assertEqual(assessment["status"], "completed")
        self.assertEqual(assessment["alert_rule_id"], "RULE-001")
        self.assertEqual(assessment["risk_level"], "high")
        self.assertEqual(assessment["confidence"], "high")
        self.assertEqual(assessment["recommended_simulated_action"], "simulate_block_ip")
        self.assertTrue(assessment["requires_human_approval"])
        self.assertEqual(assessment["target"]["source_ip"], "192.168.1.250")
        self.assertEqual(len(assessment["evidence_event_ids"]), 6)

    def test_end_to_end_langgraph_workflow_on_existing_dataset(self) -> None:
        final_state = run_investigation_workflow(approved=True)

        self.assertEqual(final_state["status"], "completed")
        self.assertEqual(
            final_state["completed_steps"],
            ["triage", "investigate", "analyze", "approval", "response"],
        )
        self.assertIsNotNone(final_state["selected_alert"])
        self.assertEqual(final_state["selected_alert"]["rule_id"], "RULE-001")
        self.assertGreaterEqual(len(final_state["evidence"]), 6)
        self.assertIn(
            final_state["threat_assessment"]["risk_level"],
            ("high", "critical"),
        )
        self.assertEqual(
            final_state["threat_assessment"]["recommended_simulated_action"],
            "simulate_block_ip",
        )

    def test_full_graph_empty_alerts_safe_assessment(self) -> None:
        graph = build_investigation_graph()
        state = create_initial_state(alerts=[], events=[])
        final_state = graph.invoke(
            state, config={"configurable": {"thread_id": "test-empty-alerts"}}
        )

        self.assertEqual(final_state["status"], "completed")
        self.assertEqual(final_state["evidence"], [])
        self.assertEqual(final_state["threat_assessment"]["risk_level"], "none")
        self.assertEqual(
            final_state["threat_assessment"]["recommended_simulated_action"],
            "monitor_only",
        )
        self.assertFalse(final_state["threat_assessment"]["requires_human_approval"])


if __name__ == "__main__":
    unittest.main()
