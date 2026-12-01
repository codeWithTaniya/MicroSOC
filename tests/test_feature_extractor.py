"""Unit tests for the MicroSOC feature extractor."""

from copy import deepcopy
import unittest

from src.generator.schema import SecurityEvent
from src.ingestion.reader import JSONLReader
from src.processing.feature_extractor import FEATURE_NAMES, FeatureExtractor


class TestFeatureExtractor(unittest.TestCase):
    """Focused unit tests covering all event types and edge cases."""

    def setUp(self) -> None:
        self.extractor = FeatureExtractor()

    def test_login_failed_and_success_features(self) -> None:
        failed_login = SecurityEvent(
            event_id="evt-login-1",
            timestamp="2026-11-29T01:30:00+00:00",
            event_type="login",
            source_ip="192.168.1.250",
            username="admin",
            severity="high",
            details={"status": "failed", "auth_method": "password"},
        )
        success_login = SecurityEvent(
            event_id="evt-login-2",
            timestamp="2026-11-29T02:15:00Z",
            event_type="login",
            source_ip="10.0.1.25",
            username="alice",
            severity="low",
            details={"status": "success", "auth_method": "mfa"},
        )

        failed_features = self.extractor.extract_event_features(failed_login)
        success_features = self.extractor.extract_event_features(success_login)

        self.assertEqual(failed_features["is_login_event"], 1)
        self.assertEqual(failed_features["is_login_failed"], 1)
        self.assertEqual(failed_features["is_login_success"], 0)
        self.assertEqual(failed_features["is_password_auth"], 1)
        self.assertEqual(failed_features["severity_score"], 3)
        self.assertEqual(failed_features["hour_of_day"], 1)

        self.assertEqual(success_features["is_login_event"], 1)
        self.assertEqual(success_features["is_login_success"], 1)
        self.assertEqual(success_features["is_login_failed"], 0)
        self.assertEqual(success_features["is_password_auth"], 0)
        self.assertEqual(success_features["severity_score"], 1)
        self.assertEqual(success_features["hour_of_day"], 2)

    def test_network_event_features(self) -> None:
        event = SecurityEvent(
            event_id="evt-net-1",
            timestamp="2026-11-29T14:05:00+00:00",
            event_type="network",
            source_ip="172.16.10.20",
            username=None,
            severity="medium",
            details={
                "destination_ip": "10.0.1.99",
                "destination_port": 443,
                "protocol": "TCP",
                "bytes_transferred": 60000,
            },
        )

        features = self.extractor.extract_event_features(event)

        self.assertEqual(features["is_network_event"], 1)
        self.assertEqual(features["is_login_event"], 0)
        self.assertEqual(features["is_file_event"], 0)
        self.assertEqual(features["destination_port"], 443)
        self.assertEqual(features["bytes_transferred"], 60000)
        self.assertEqual(features["is_high_volume_network"], 1)
        self.assertEqual(features["is_tcp"], 1)
        self.assertEqual(features["is_udp"], 0)
        self.assertEqual(features["has_destination_ip"], 1)
        self.assertEqual(features["has_source_ip"], 1)
        self.assertEqual(features["has_username"], 0)

    def test_file_event_features(self) -> None:
        event = SecurityEvent(
            event_id="evt-file-1",
            timestamp="2026-11-29T09:00:00+00:00",
            event_type="file",
            source_ip=None,
            username="bob",
            severity="medium",
            details={"file_path": "/etc/passwd", "action": "modify"},
        )

        features = self.extractor.extract_event_features(event)

        self.assertEqual(features["is_file_event"], 1)
        self.assertEqual(features["is_file_modify_or_delete"], 1)
        self.assertEqual(features["is_sensitive_file"], 1)
        self.assertEqual(features["has_source_ip"], 0)
        self.assertEqual(features["has_username"], 1)

    def test_severity_mapping(self) -> None:
        expected = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        for severity, score in expected.items():
            event = SecurityEvent(
                event_id=f"evt-{severity}",
                timestamp="2026-11-29T00:00:00Z",
                event_type="login",
                source_ip=None,
                username=None,
                severity=severity,  # type: ignore[arg-type]
                details={},
            )
            features = self.extractor.extract_event_features(event)
            self.assertEqual(features["severity_score"], score)

    def test_missing_optional_values_and_empty_details(self) -> None:
        event = SecurityEvent(
            event_id="evt-missing",
            timestamp="2026-11-29T00:00:00Z",
            event_type="network",
            source_ip=None,
            username=None,
            severity="low",
            details={},
        )

        features = self.extractor.extract_event_features(event)

        self.assertEqual(tuple(features.keys()), FEATURE_NAMES)
        self.assertEqual(features["has_source_ip"], 0)
        self.assertEqual(features["has_username"], 0)
        self.assertEqual(features["destination_port"], 0)
        self.assertEqual(features["bytes_transferred"], 0)
        self.assertEqual(features["has_destination_ip"], 0)
        self.assertEqual(features["is_tcp"], 0)
        self.assertEqual(features["is_udp"], 0)

    def test_multiple_events_empty_input_and_immutability(self) -> None:
        self.assertEqual(self.extractor.extract_features([]), [])

        event = SecurityEvent(
            event_id="evt-immut",
            timestamp="2026-11-29T10:00:00Z",
            event_type="file",
            source_ip="192.168.1.5",
            username="dana",
            severity="critical",
            details={"file_path": "/opt/app/config.yaml", "action": "read"},
        )
        snapshot = deepcopy(event)

        batch = self.extractor.extract_features([event, event])
        self.assertEqual(len(batch), 2)
        self.assertEqual(batch[0], batch[1])
        self.assertEqual(event, snapshot)

    def test_real_dataset_from_jsonl_reader(self) -> None:
        events = JSONLReader("data/raw/security_events.jsonl").read()
        features = self.extractor.extract_features(events)

        self.assertEqual(len(events), 100)
        self.assertEqual(len(features), 100)
        for row in features:
            self.assertEqual(tuple(row.keys()), FEATURE_NAMES)


if __name__ == "__main__":
    unittest.main()
