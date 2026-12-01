"""Focused integration tests for MCP + LangGraph workflow integration."""

import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from src.agents.graph import (
    fetch_investigation_report_via_mcp,
    resume_investigation,
    start_investigation,
)
from src.generator.schema import SecurityEvent
from src.generator.writer import JSONLWriter
from src.mcp_tools import tools as mcp_tools_impl
from src.mcp_tools.client import MicroSOCMCPClient


def _write_temp_dataset(tmpdir: str) -> tuple[Path, Path, Path]:
    """Create isolated temp alerts, events, and simulated_responses paths."""
    tmp = Path(tmpdir)
    alerts_path = tmp / "alerts.jsonl"
    events_path = tmp / "events.jsonl"
    sim_path = tmp / "simulated_responses.jsonl"

    events = [
        SecurityEvent(
            event_id=f"evt-mcpi-{i}",
            timestamp=f"2026-12-01T06:00:0{i}Z",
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
    return alerts_path, events_path, sim_path


class TestMCPIntegration(unittest.TestCase):
    """Verify MCP client behavior, error handling, and LangGraph integration."""

    def test_mcp_client_handles_connection_failure_gracefully(self) -> None:
        client = MicroSOCMCPClient(timeout_seconds=1.0)

        def fail_coro(coro: object) -> dict:
            if hasattr(coro, "close"):
                coro.close()
            raise ConnectionError("MCP server unreachable")

        with patch.object(client, "_run_coro", side_effect=fail_coro):
            alerts_res = client.get_alerts()
            self.assertEqual(alerts_res["status"], "mcp_error")
            self.assertIn("unreachable", alerts_res["error"])

            rec_res = client.record_simulated_response(
                action="simulate_block_ip",
                target_ip="192.168.1.250",
                approved=True,
            )
            self.assertEqual(rec_res["status"], "mcp_error")
            self.assertFalse(rec_res["recorded"])

    def test_mcp_client_parses_result_formats(self) -> None:
        structured = SimpleNamespace(
            is_error=False,
            structured_content={"status": "ok", "count": 2},
            content=[],
        )
        self.assertEqual(
            MicroSOCMCPClient._parse_call_result("get_alerts", structured),
            {"status": "ok", "count": 2},
        )

        json_text = SimpleNamespace(
            is_error=False,
            structured_content=None,
            content=[SimpleNamespace(text='{"status": "ok", "events": []}')],
        )
        self.assertEqual(
            MicroSOCMCPClient._parse_call_result("get_event_details", json_text),
            {"status": "ok", "events": []},
        )

        err_res = SimpleNamespace(
            is_error=True,
            structured_content=None,
            content=[SimpleNamespace(text="Tool failure")],
        )
        parsed_err = MicroSOCMCPClient._parse_call_result("get_alerts", err_res)
        self.assertEqual(parsed_err["status"], "mcp_error")
        self.assertEqual(parsed_err["error"], "Tool failure")

    def test_langgraph_mcp_workflow_records_only_after_approval(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            alerts_path, events_path, sim_path = _write_temp_dataset(tmpdir)
            calls: list[str] = []

            def fake_call_tool(
                self_client: MicroSOCMCPClient,
                tool_name: str,
                arguments: dict | None = None,
            ) -> dict:
                args = arguments or {}
                calls.append(tool_name)
                if tool_name == "get_alerts":
                    return mcp_tools_impl.get_alerts(alerts_path=alerts_path, **args)
                if tool_name == "get_event_details":
                    return mcp_tools_impl.get_event_details(
                        events_path=events_path, **args
                    )
                if tool_name == "record_simulated_response":
                    return mcp_tools_impl.record_simulated_response(
                        output_path=sim_path, **args
                    )
                return {"status": "mcp_error", "error": f"Unknown tool: {tool_name}"}

            with patch.object(
                MicroSOCMCPClient, "call_tool", autospec=True, side_effect=fake_call_tool
            ):
                thread_id = "mcp-approve-thread"
                graph, paused = start_investigation(thread_id=thread_id, use_mcp=True)

                self.assertIn("__interrupt__", paused)
                self.assertIn("get_alerts", calls)
                self.assertIn("get_event_details", calls)
                self.assertNotIn("record_simulated_response", calls)
                self.assertFalse(sim_path.exists())

                final_state = resume_investigation(
                    graph=graph,
                    thread_id=thread_id,
                    approved=True,
                    reviewer="soc_analyst",
                    comment="Approved via MCP integration test.",
                )

                self.assertEqual(final_state["status"], "completed")
                self.assertIn("record_simulated_response", calls)
                self.assertTrue(final_state["simulated_response"]["mcp_recorded"])
                self.assertEqual(
                    final_state["simulated_response"]["mcp_status"], "recorded"
                )
                self.assertTrue(sim_path.exists())

                written = json.loads(sim_path.read_text(encoding="utf-8").strip())
                self.assertEqual(written["action"], "simulate_block_ip")
                self.assertTrue(written["approved"])

    def test_langgraph_mcp_rejection_never_calls_record_tool(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            alerts_path, events_path, sim_path = _write_temp_dataset(tmpdir)
            calls: list[str] = []

            def fake_call_tool(
                self_client: MicroSOCMCPClient,
                tool_name: str,
                arguments: dict | None = None,
            ) -> dict:
                args = arguments or {}
                calls.append(tool_name)
                if tool_name == "get_alerts":
                    return mcp_tools_impl.get_alerts(alerts_path=alerts_path, **args)
                if tool_name == "get_event_details":
                    return mcp_tools_impl.get_event_details(
                        events_path=events_path, **args
                    )
                if tool_name == "record_simulated_response":
                    return mcp_tools_impl.record_simulated_response(
                        output_path=sim_path, **args
                    )
                return {"status": "mcp_error", "error": f"Unknown tool: {tool_name}"}

            with patch.object(
                MicroSOCMCPClient, "call_tool", autospec=True, side_effect=fake_call_tool
            ):
                thread_id = "mcp-reject-thread"
                graph, paused = start_investigation(thread_id=thread_id, use_mcp=True)
                self.assertIn("__interrupt__", paused)

                final_state = resume_investigation(
                    graph=graph,
                    thread_id=thread_id,
                    approved=False,
                    reviewer="soc_analyst",
                    comment="False positive.",
                )

                self.assertEqual(final_state["status"], "completed")
                self.assertNotIn("record_simulated_response", calls)
                self.assertFalse(sim_path.exists())
                self.assertEqual(
                    final_state["simulated_response"]["status"], "rejected_by_analyst"
                )

    def test_langgraph_handles_mcp_failure_during_response_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            alerts_path, events_path, _ = _write_temp_dataset(tmpdir)

            with patch.object(
                MicroSOCMCPClient,
                "record_simulated_response",
                return_value={
                    "status": "mcp_error",
                    "recorded": False,
                    "error": "Simulated stdio pipe error",
                },
            ):
                thread_id = "mcp-failure-thread"
                graph, paused = start_investigation(
                    alerts_path=alerts_path,
                    events_path=events_path,
                    thread_id=thread_id,
                    use_mcp=True,
                )
                self.assertIn("__interrupt__", paused)

                final_state = resume_investigation(
                    graph=graph,
                    thread_id=thread_id,
                    approved=True,
                )
                self.assertEqual(final_state["status"], "completed")
                self.assertFalse(final_state["simulated_response"]["mcp_recorded"])
                self.assertEqual(
                    final_state["simulated_response"]["mcp_status"], "mcp_error"
                )
                self.assertIn(
                    "Simulated stdio pipe error",
                    final_state["simulated_response"]["mcp_error"],
                )

    def test_fetch_investigation_report_via_mcp_helper(self) -> None:
        fake_client = MicroSOCMCPClient()
        with patch.object(
            fake_client,
            "get_investigation_report",
            return_value={"status": "awaiting_human_approval", "report": None},
        ) as mock_get:
            res = fetch_investigation_report_via_mcp(client=fake_client)
            self.assertEqual(res["status"], "awaiting_human_approval")
            mock_get.assert_called_once()


if __name__ == "__main__":
    unittest.main()
