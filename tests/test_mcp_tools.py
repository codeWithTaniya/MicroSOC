"""Focused unit tests for MicroSOC MCP controlled tools and server."""

import json
from pathlib import Path
import tempfile
import unittest

from src.generator.schema import SecurityEvent
from src.generator.writer import JSONLWriter
from src.mcp_tools.server import mcp
from src.mcp_tools.tools import (
    ALLOWED_SIMULATED_ACTIONS,
    get_alerts,
    get_event_details,
    get_investigation_report,
    record_simulated_response,
)


class TestMCPTools(unittest.TestCase):
    """Verify safe MCP tool functions using isolated temporary directories."""

    def test_get_alerts_with_and_without_severity_filter(self) -> None:
        alerts = [
            {"rule_id": "RULE-001", "severity": "high", "description": "Brute force"},
            {"rule_id": "RULE-003", "severity": "medium", "description": "High bytes"},
            {"rule_id": "ML-001", "severity": "low", "description": "Minor anomaly"},
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            alerts_path = Path(tmpdir) / "alerts.jsonl"
            alerts_path.write_text(
                "\n".join(json.dumps(a) for a in alerts) + "\n", encoding="utf-8"
            )

            all_res = get_alerts(limit=10, alerts_path=alerts_path)
            self.assertEqual(all_res["status"], "ok")
            self.assertEqual(all_res["count"], 3)
            self.assertEqual(all_res["total_matching"], 3)

            high_res = get_alerts(limit=10, severity="high", alerts_path=alerts_path)
            self.assertEqual(high_res["status"], "ok")
            self.assertEqual(high_res["count"], 1)
            self.assertEqual(high_res["alerts"][0]["rule_id"], "RULE-001")

    def test_get_alerts_handles_missing_file_and_invalid_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "missing_alerts.jsonl"
            res = get_alerts(alerts_path=missing)
            self.assertEqual(res["status"], "missing_file")
            self.assertEqual(res["count"], 0)

        with self.assertRaises(ValueError):
            get_alerts(limit=0)
        with self.assertRaises(ValueError):
            get_alerts(severity="extreme")

    def test_get_event_details_filters_matching_events_only(self) -> None:
        events = [
            SecurityEvent(
                event_id="evt-mcp-1",
                timestamp="2026-12-01T05:30:00Z",
                event_type="login",
                source_ip="192.168.1.250",
                username="admin",
                severity="high",
                details={"status": "failed", "auth_method": "password"},
            ),
            SecurityEvent(
                event_id="evt-mcp-2",
                timestamp="2026-12-01T05:30:05Z",
                event_type="network",
                source_ip="10.0.1.20",
                username="alice",
                severity="low",
                details={
                    "destination_ip": "10.0.1.50",
                    "destination_port": 443,
                    "protocol": "TCP",
                    "bytes_transferred": 512,
                },
            ),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            events_path = Path(tmpdir) / "events.jsonl"
            JSONLWriter(events_path).write(events)

            by_id = get_event_details(event_id="evt-mcp-2", events_path=events_path)
            self.assertEqual(by_id["status"], "ok")
            self.assertEqual(by_id["count"], 1)
            self.assertEqual(by_id["events"][0]["event_id"], "evt-mcp-2")

            by_ip = get_event_details(source_ip="192.168.1.250", events_path=events_path)
            self.assertEqual(by_ip["count"], 1)
            self.assertEqual(by_ip["events"][0]["username"], "admin")

            missing_file = Path(tmpdir) / "no_events.jsonl"
            missing_res = get_event_details(event_id="evt-mcp-1", events_path=missing_file)
            self.assertEqual(missing_res["status"], "missing_file")

        with self.assertRaises(ValueError):
            get_event_details()

    def test_get_investigation_report_saved_and_awaiting_approval(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            report_path = tmp / "investigation_report.json"
            events_path = tmp / "events.jsonl"
            alerts_path = tmp / "alerts.jsonl"

            # 1. Missing files -> missing_file (never fabricate a report)
            missing_res = get_investigation_report(
                alerts_path=alerts_path,
                events_path=events_path,
                report_path=report_path,
            )
            self.assertEqual(missing_res["status"], "missing_file")
            self.assertIsNone(missing_res["report"])

            # 2. Alert present without saved report -> pauses at human approval
            ev = SecurityEvent(
                event_id="evt-rep-1",
                timestamp="2026-12-01T05:31:00Z",
                event_type="file",
                source_ip=None,
                username="bob",
                severity="high",
                details={"file_path": "/etc/passwd", "action": "modify"},
            )
            JSONLWriter(events_path).write([ev])
            alerts_path.write_text(
                json.dumps(
                    {
                        "rule_id": "RULE-004",
                        "severity": "high",
                        "event_ids": ["evt-rep-1"],
                        "usernames": ["bob"],
                        "source_ips": [],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            awaiting_res = get_investigation_report(
                alerts_path=alerts_path,
                events_path=events_path,
                report_path=report_path,
            )
            self.assertEqual(awaiting_res["status"], "awaiting_human_approval")
            self.assertIsNone(awaiting_res["report"])

            # 3. Saved report file -> returns saved report cleanly
            sample_report = {"selected_alert": {"rule_id": "RULE-004"}, "status": "completed"}
            report_path.write_text(json.dumps(sample_report), encoding="utf-8")
            saved_res = get_investigation_report(
                alerts_path=alerts_path,
                events_path=events_path,
                report_path=report_path,
            )
            self.assertEqual(saved_res["status"], "ok")
            self.assertEqual(saved_res["source"], "saved_report")
            self.assertEqual(saved_res["report"], sample_report)

    def test_record_simulated_response_enforces_approval_and_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "simulated_responses.jsonl"

            # Unapproved action must be rejected
            unapproved = record_simulated_response(
                action=ALLOWED_SIMULATED_ACTIONS[0],
                target_ip="192.168.1.250",
                approved=False,
                output_path=out_path,
            )
            self.assertEqual(unapproved["status"], "rejected")
            self.assertFalse(unapproved["recorded"])
            self.assertFalse(out_path.exists())

            # Disallowed action must be rejected even if approved=True
            disallowed = record_simulated_response(
                action="rm_rf_root",
                approved=True,
                output_path=out_path,
            )
            self.assertEqual(disallowed["status"], "rejected")
            self.assertFalse(disallowed["recorded"])
            self.assertFalse(out_path.exists())

            # Approved allowlisted action must append one simulated JSONL record
            approved_res = record_simulated_response(
                action="simulate_block_ip",
                target_ip="192.168.1.250",
                target_user="admin",
                approved=True,
                reviewer="soc_analyst",
                notes="Confirmed brute force.",
                output_path=out_path,
            )
            self.assertEqual(approved_res["status"], "recorded")
            self.assertTrue(approved_res["recorded"])
            self.assertTrue(out_path.exists())

            lines = out_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            entry = json.loads(lines[0])
            self.assertEqual(entry["action"], "simulate_block_ip")
            self.assertTrue(entry["approved"])
            self.assertTrue(entry["simulated"])
            self.assertEqual(entry["target"]["source_ip"], "192.168.1.250")

    def test_mcp_server_registers_all_four_tools(self) -> None:
        coro = mcp.list_tools()
        try:
            coro.send(None)
        except StopIteration as stop:
            tools_list = stop.value
        else:
            coro.close()
            self.fail("Expected MCPServer.list_tools() to complete without suspending.")

        registered = {tool.name for tool in tools_list}
        self.assertEqual(
            registered,
            {
                "get_alerts",
                "get_event_details",
                "get_investigation_report",
                "record_simulated_response",
            },
        )


if __name__ == "__main__":
    unittest.main()
