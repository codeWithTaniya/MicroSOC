"""Unit tests for the MicroSOC rule-based threat detection engine."""

import unittest

from src.detection.rule_engine import Alert, RuleBasedDetector, RuleConfig
from src.generator.schema import SecurityEvent
from src.ingestion.reader import JSONLReader


class TestRuleBasedDetector(unittest.TestCase):
    """Focused tests for each detection rule, normal traffic, and edge cases."""

    def setUp(self) -> None:
        self.detector = RuleBasedDetector()

    def test_empty_input_returns_no_alerts(self) -> None:
        self.assertEqual(self.detector.detect([]), [])

    def test_normal_activity_triggers_no_alerts(self) -> None:
        normal_events = [
            SecurityEvent(
                event_id="evt-norm-1",
                timestamp="2026-11-29T01:00:00Z",
                event_type="login",
                source_ip="10.0.1.10",
                username="alice",
                severity="low",
                details={"status": "success", "auth_method": "mfa"},
            ),
            SecurityEvent(
                event_id="evt-norm-2",
                timestamp="2026-11-29T01:00:05Z",
                event_type="network",
                source_ip="10.0.1.10",
                username="alice",
                severity="low",
                details={
                    "destination_ip": "10.0.1.20",
                    "destination_port": 443,
                    "protocol": "TCP",
                    "bytes_transferred": 1024,
                },
            ),
            SecurityEvent(
                event_id="evt-norm-3",
                timestamp="2026-11-29T01:00:10Z",
                event_type="file",
                source_ip=None,
                username="alice",
                severity="low",
                details={"file_path": "/home/alice/report.csv", "action": "read"},
            ),
        ]

        alerts = self.detector.detect(normal_events)
        self.assertEqual(alerts, [])

    def test_rule_001_consecutive_failed_logins_single_alert(self) -> None:
        streak = [
            SecurityEvent(
                event_id=f"evt-bf-{i}",
                timestamp=f"2026-11-29T01:00:0{i}Z",
                event_type="login",
                source_ip="192.168.1.250",
                username="admin",
                severity="high",
                details={"status": "failed", "auth_method": "password"},
            )
            for i in range(6)
        ]

        alerts = self.detector.detect(streak)

        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertIsInstance(alert, Alert)
        self.assertEqual(alert.rule_id, "RULE-001")
        self.assertEqual(alert.severity, "high")
        self.assertEqual(len(alert.event_ids), 6)
        self.assertEqual(alert.source_ips, ["192.168.1.250"])
        self.assertEqual(alert.usernames, ["admin"])
        self.assertEqual(alert.metadata["attempt_count"], 6)

    def test_rule_002_critical_severity_event(self) -> None:
        critical_event = SecurityEvent(
            event_id="evt-crit-1",
            timestamp="2026-11-29T01:05:00Z",
            event_type="login",
            source_ip="172.16.10.50",
            username="root",
            severity="critical",
            details={"status": "failed", "auth_method": "password"},
        )

        alerts = self.detector.detect([critical_event])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "RULE-002")
        self.assertEqual(alerts[0].severity, "critical")
        self.assertEqual(alerts[0].event_ids, ["evt-crit-1"])

    def test_rule_003_suspicious_network_activity_and_no_duplicate(self) -> None:
        high_volume_suspicious_port = SecurityEvent(
            event_id="evt-net-high",
            timestamp="2026-11-29T01:10:00Z",
            event_type="network",
            source_ip="10.0.1.40",
            username=None,
            severity="medium",
            details={
                "destination_ip": "10.0.1.99",
                "destination_port": 445,
                "protocol": "TCP",
                "bytes_transferred": 60000,
            },
        )

        alerts = self.detector.detect([high_volume_suspicious_port])

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "RULE-003")
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(alerts[0].event_ids, ["evt-net-high"])

    def test_rule_004_suspicious_file_activity(self) -> None:
        sensitive_modify = SecurityEvent(
            event_id="evt-file-sens",
            timestamp="2026-11-29T01:12:00Z",
            event_type="file",
            source_ip=None,
            username="bob",
            severity="medium",
            details={"file_path": "/etc/passwd", "action": "modify"},
        )
        normal_delete = SecurityEvent(
            event_id="evt-file-del",
            timestamp="2026-11-29T01:12:05Z",
            event_type="file",
            source_ip=None,
            username="bob",
            severity="medium",
            details={"file_path": "/home/alice/report.csv", "action": "delete"},
        )

        alerts = self.detector.detect([sensitive_modify, normal_delete])

        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[0].rule_id, "RULE-004")
        self.assertEqual(alerts[0].severity, "high")
        self.assertEqual(alerts[1].rule_id, "RULE-004")
        self.assertEqual(alerts[1].severity, "medium")

    def test_duplicate_event_objects_do_not_produce_duplicate_alerts(self) -> None:
        event = SecurityEvent(
            event_id="evt-dup-1",
            timestamp="2026-11-29T01:15:00Z",
            event_type="file",
            source_ip=None,
            username="eve",
            severity="medium",
            details={"file_path": "/etc/passwd", "action": "delete"},
        )

        alerts = self.detector.detect([event, event])
        self.assertEqual(len(alerts), 1)

    def test_configurable_thresholds(self) -> None:
        custom = RuleBasedDetector(
            config=RuleConfig(failed_login_threshold=3, high_bytes_threshold=1000)
        )
        events = [
            SecurityEvent(
                event_id=f"evt-cfg-{i}",
                timestamp=f"2026-11-29T01:20:0{i}Z",
                event_type="login",
                source_ip="192.168.1.99",
                username="dana",
                severity="medium",
                details={"status": "failed", "auth_method": "password"},
            )
            for i in range(3)
        ] + [
            SecurityEvent(
                event_id="evt-cfg-net",
                timestamp="2026-11-29T01:20:10Z",
                event_type="network",
                source_ip="10.0.1.5",
                username=None,
                severity="low",
                details={
                    "destination_ip": "10.0.1.6",
                    "destination_port": 80,
                    "protocol": "TCP",
                    "bytes_transferred": 2000,
                },
            )
        ]

        alerts = custom.detect(events)
        rule_ids = [a.rule_id for a in alerts]
        self.assertEqual(rule_ids, ["RULE-001", "RULE-003"])

    def test_detection_on_synthetic_dataset(self) -> None:
        events = JSONLReader("data/raw/security_events.jsonl").read()
        alerts = self.detector.detect(events)

        self.assertGreater(len(alerts), 0)
        rule_ids = {a.rule_id for a in alerts}
        self.assertIn("RULE-001", rule_ids)
        for alert in alerts:
            serialized = alert.to_dict()
            self.assertIn("rule_id", serialized)
            self.assertIn("description", serialized)
            self.assertIn("severity", serialized)
            self.assertIn("event_ids", serialized)


if __name__ == "__main__":
    unittest.main()
