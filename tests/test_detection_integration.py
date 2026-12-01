"""Integration tests for connecting log ingestion, processing, and detection."""

import json
from pathlib import Path
import tempfile
import unittest

from src.detection.rule_engine import Alert
from src.generator.schema import SecurityEvent
from src.generator.writer import JSONLWriter
from src.main import run_processing_and_detection


class TestDetectionIntegration(unittest.TestCase):
    """Focused integration tests independent of real project data files."""

    def test_raw_events_flow_to_detection_and_alerts_jsonl(self) -> None:
        synthetic_events = [
            SecurityEvent(
                event_id="evt-int-norm",
                timestamp="2026-12-01T04:00:00Z",
                event_type="login",
                source_ip="10.0.1.15",
                username="alice",
                severity="low",
                details={"status": "success", "auth_method": "mfa"},
            ),
            *[
                SecurityEvent(
                    event_id=f"evt-int-bf-{i}",
                    timestamp=f"2026-12-01T04:01:0{i}Z",
                    event_type="login",
                    source_ip="192.168.1.250",
                    username="admin",
                    severity="high",
                    details={"status": "failed", "auth_method": "password"},
                )
                for i in range(6)
            ],
            SecurityEvent(
                event_id="evt-int-net",
                timestamp="2026-12-01T04:02:00Z",
                event_type="network",
                source_ip="10.0.1.20",
                username=None,
                severity="medium",
                details={
                    "destination_ip": "10.0.1.99",
                    "destination_port": 445,
                    "protocol": "TCP",
                    "bytes_transferred": 62000,
                },
            ),
            SecurityEvent(
                event_id="evt-int-file",
                timestamp="2026-12-01T04:03:00Z",
                event_type="file",
                source_ip=None,
                username="bob",
                severity="medium",
                details={"file_path": "/etc/passwd", "action": "modify"},
            ),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            raw_path = tmp / "raw" / "events.jsonl"
            processed_path = tmp / "processed" / "processed_events.jsonl"
            alerts_path = tmp / "processed" / "nested" / "alerts.jsonl"

            JSONLWriter(raw_path).write(synthetic_events)

            processed_records, alerts = run_processing_and_detection(
                raw_input_path=raw_path,
                processed_output_path=processed_path,
                alerts_output_path=alerts_path,
            )

            self.assertEqual(len(processed_records), len(synthetic_events))
            self.assertEqual(len(alerts), 3)
            self.assertTrue(all(isinstance(a, Alert) for a in alerts))
            self.assertEqual({a.rule_id for a in alerts}, {"RULE-001", "RULE-003", "RULE-004"})

            self.assertTrue(alerts_path.exists())
            alert_lines = alerts_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(alert_lines), 3)

            expected_keys = {
                "rule_id",
                "rule_name",
                "description",
                "severity",
                "event_ids",
                "timestamp",
                "source_ips",
                "usernames",
                "metadata",
            }
            parsed_alerts = [json.loads(line) for line in alert_lines]
            for idx, record in enumerate(parsed_alerts):
                self.assertEqual(set(record.keys()), expected_keys)
                self.assertEqual(record, alerts[idx].to_dict())

    def test_empty_event_input_handled_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            raw_path = tmp / "raw" / "empty.jsonl"
            processed_path = tmp / "processed" / "processed_events.jsonl"
            alerts_path = tmp / "processed" / "alerts.jsonl"

            JSONLWriter(raw_path).write([])

            processed_records, alerts = run_processing_and_detection(
                raw_input_path=raw_path,
                processed_output_path=processed_path,
                alerts_output_path=alerts_path,
            )

            self.assertEqual(processed_records, [])
            self.assertEqual(alerts, [])
            self.assertTrue(alerts_path.exists())
            self.assertEqual(alerts_path.read_text(encoding="utf-8"), "")

    def test_normal_events_produce_empty_alerts_file(self) -> None:
        normal_events = [
            SecurityEvent(
                event_id="evt-ok-1",
                timestamp="2026-12-01T04:10:00Z",
                event_type="login",
                source_ip="10.0.1.30",
                username="dana",
                severity="low",
                details={"status": "success", "auth_method": "ssh_key"},
            ),
            SecurityEvent(
                event_id="evt-ok-2",
                timestamp="2026-12-01T04:10:05Z",
                event_type="file",
                source_ip=None,
                username="dana",
                severity="low",
                details={"file_path": "/home/alice/report.csv", "action": "read"},
            ),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            raw_path = tmp / "raw" / "normal.jsonl"
            processed_path = tmp / "processed" / "processed_events.jsonl"
            alerts_path = tmp / "processed" / "alerts.jsonl"

            JSONLWriter(raw_path).write(normal_events)

            processed_records, alerts = run_processing_and_detection(
                raw_input_path=raw_path,
                processed_output_path=processed_path,
                alerts_output_path=alerts_path,
            )

            self.assertEqual(len(processed_records), 2)
            self.assertEqual(alerts, [])
            self.assertTrue(alerts_path.exists())
            self.assertEqual(alerts_path.read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main()
