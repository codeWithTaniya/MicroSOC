"""Unit tests for the MicroSOC Isolation Forest ML threat detector."""

import math
from pathlib import Path
import tempfile
import unittest

from src.detection.ml_detector import (
    EXCLUDED_METADATA_FIELDS,
    MLAlert,
    ML_FEATURE_COLUMNS,
    MLThreatDetector,
)


def _make_feature_record(
    event_id: str,
    timestamp: str = "2026-12-01T04:00:00+00:00",
    event_type: str = "network",
    source_ip: str | None = "10.0.1.10",
    username: str | None = "alice",
    severity: str = "low",
    severity_score: int = 1,
    hour_of_day: int = 12,
    destination_port: int = 443,
    bytes_transferred: int = 1500,
    is_high_volume_network: int = 0,
    is_login_failed: int = 0,
    is_sensitive_file: int = 0,
    is_file_modify_or_delete: int = 0,
) -> dict[str, object]:
    """Build a complete 24-field extracted feature dictionary for testing."""
    is_login = int(event_type == "login")
    is_network = int(event_type == "network")
    is_file = int(event_type == "file")
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "hour_of_day": hour_of_day,
        "event_type": event_type,
        "source_ip": source_ip,
        "username": username,
        "severity": severity,
        "severity_score": severity_score,
        "has_source_ip": int(source_ip is not None),
        "has_username": int(username is not None),
        "is_login_event": is_login,
        "is_network_event": is_network,
        "is_file_event": is_file,
        "is_login_success": int(is_login and not is_login_failed),
        "is_login_failed": is_login_failed,
        "is_password_auth": is_login,
        "destination_port": destination_port if is_network else 0,
        "bytes_transferred": bytes_transferred if is_network else 0,
        "is_high_volume_network": is_high_volume_network,
        "is_tcp": is_network,
        "is_udp": 0,
        "has_destination_ip": is_network,
        "is_file_modify_or_delete": is_file_modify_or_delete,
        "is_sensitive_file": is_sensitive_file,
    }


def _build_training_dataset() -> list[dict[str, object]]:
    """Create a deterministic baseline dataset with normal traffic and clear outliers."""
    normal_records = [
        _make_feature_record(
            event_id=f"evt-norm-{i}",
            hour_of_day=10 + (i % 4),
            destination_port=443 if i % 2 == 0 else 80,
            bytes_transferred=1200 + (i * 25),
        )
        for i in range(40)
    ]
    outlier_records = [
        _make_feature_record(
            event_id="evt-outlier-1",
            event_type="network",
            severity="high",
            severity_score=3,
            hour_of_day=3,
            destination_port=31337,
            bytes_transferred=950000,
            is_high_volume_network=1,
        ),
        _make_feature_record(
            event_id="evt-outlier-2",
            event_type="file",
            severity="critical",
            severity_score=4,
            hour_of_day=2,
            is_sensitive_file=1,
            is_file_modify_or_delete=1,
        ),
    ]
    return normal_records + outlier_records


class TestMLThreatDetector(unittest.TestCase):
    """Focused tests for IsolationForest training, scoring, alerts, and persistence."""

    def test_excluded_metadata_fields_not_in_ml_columns(self) -> None:
        for field_name in EXCLUDED_METADATA_FIELDS:
            self.assertNotIn(field_name, ML_FEATURE_COLUMNS)
        self.assertEqual(len(ML_FEATURE_COLUMNS), 18)

    def test_training_and_normal_vs_anomalous_predictions(self) -> None:
        dataset = _build_training_dataset()
        detector = MLThreatDetector(contamination=0.05, random_state=42)
        detector.train(dataset)

        self.assertTrue(detector.is_trained)
        self.assertGreater(len(detector.active_features_), 0)
        # Constant features such as is_udp should have been excluded from training
        self.assertNotIn("is_udp", detector.active_features_)

        normal_probe = _make_feature_record(
            event_id="evt-probe-norm",
            hour_of_day=11,
            destination_port=443,
            bytes_transferred=1400,
        )
        anomaly_probe = _make_feature_record(
            event_id="evt-probe-anom",
            event_type="network",
            severity="critical",
            severity_score=4,
            hour_of_day=3,
            destination_port=31337,
            bytes_transferred=990000,
            is_high_volume_network=1,
        )

        predictions = detector.predict([normal_probe, anomaly_probe])
        self.assertEqual(len(predictions), 2)

        self.assertEqual(predictions[0]["prediction"], 1)
        self.assertFalse(predictions[0]["is_anomaly"])
        self.assertGreaterEqual(predictions[0]["anomaly_score"], 0.0)

        self.assertEqual(predictions[1]["prediction"], -1)
        self.assertTrue(predictions[1]["is_anomaly"])
        self.assertLess(predictions[1]["anomaly_score"], 0.0)

    def test_structured_ml_001_alert_generation(self) -> None:
        dataset = _build_training_dataset()
        detector = MLThreatDetector(contamination=0.05, random_state=42).train(dataset)

        normal_probe = _make_feature_record(
            event_id="evt-clean",
            hour_of_day=11,
            destination_port=443,
            bytes_transferred=1400,
        )
        anomaly_probe = _make_feature_record(
            event_id="evt-alert-1",
            event_type="network",
            source_ip="192.168.1.99",
            username="admin",
            severity="high",
            severity_score=3,
            hour_of_day=3,
            destination_port=31337,
            bytes_transferred=990000,
            is_high_volume_network=1,
        )

        alerts = detector.detect([normal_probe, anomaly_probe])
        self.assertEqual(len(alerts), 1)

        alert = alerts[0]
        self.assertIsInstance(alert, MLAlert)
        self.assertEqual(alert.alert_id, "ml-001-evt-alert-1")
        self.assertEqual(alert.rule_id, "ML-001")
        self.assertEqual(alert.event_id, "evt-alert-1")
        self.assertEqual(alert.timestamp, "2026-12-01T04:00:00+00:00")
        self.assertIsInstance(alert.anomaly_score, float)
        self.assertLess(alert.anomaly_score, 0.0)
        self.assertIn("Isolation Forest", alert.description)
        self.assertEqual(alert.severity, "high")
        self.assertEqual(alert.context["source_ip"], "192.168.1.99")
        self.assertEqual(alert.context["username"], "admin")

        serialized = alert.to_dict()
        self.assertEqual(serialized["rule_id"], "ML-001")

    def test_empty_training_and_empty_prediction_input(self) -> None:
        untrained = MLThreatDetector()
        untrained.train([])
        self.assertFalse(untrained.is_trained)
        self.assertEqual(untrained.predict([]), [])
        self.assertEqual(untrained.detect([]), [])

        trained = MLThreatDetector().train(_build_training_dataset())
        self.assertEqual(trained.predict([]), [])
        self.assertEqual(trained.detect([]), [])

    def test_constant_features_only_handled_without_crashing(self) -> None:
        constant_records = [
            _make_feature_record(
                event_id=f"evt-const-{i}",
                hour_of_day=12,
                destination_port=443,
                bytes_transferred=1500,
            )
            for i in range(15)
        ]

        detector = MLThreatDetector(random_state=42).train(constant_records)
        self.assertTrue(detector.is_trained)
        self.assertEqual(detector.active_features_, [])

        predictions = detector.predict(constant_records[:3])
        self.assertEqual(len(predictions), 3)
        self.assertTrue(all(p["prediction"] == 1 for p in predictions))
        self.assertEqual(detector.detect(constant_records[:3]), [])

    def test_missing_and_invalid_feature_values_do_not_trigger_alerts(self) -> None:
        detector = MLThreatDetector(contamination=0.05, random_state=42).train(
            _build_training_dataset()
        )

        missing_key = _make_feature_record(event_id="evt-missing")
        del missing_key["bytes_transferred"]

        nan_value = _make_feature_record(event_id="evt-nan")
        nan_value["bytes_transferred"] = math.nan

        inf_value = _make_feature_record(event_id="evt-inf")
        inf_value["bytes_transferred"] = math.inf

        text_value = _make_feature_record(event_id="evt-text")
        text_value["destination_port"] = "invalid-port"

        none_value = _make_feature_record(event_id="evt-none")
        none_value["hour_of_day"] = None

        valid_normal = _make_feature_record(
            event_id="evt-valid",
            hour_of_day=11,
            destination_port=443,
            bytes_transferred=1400,
        )

        batch = [missing_key, nan_value, inf_value, text_value, none_value, valid_normal]
        predictions = detector.predict(batch)
        alerts = detector.detect(batch)

        self.assertEqual(len(predictions), 1)
        self.assertEqual(predictions[0]["event_id"], "evt-valid")
        self.assertEqual(alerts, [])

    def test_save_and_load_model_with_consistent_predictions(self) -> None:
        dataset = _build_training_dataset()
        detector = MLThreatDetector(contamination=0.05, random_state=42).train(dataset)

        probe_batch = [
            _make_feature_record(
                event_id="evt-save-norm",
                hour_of_day=11,
                destination_port=443,
                bytes_transferred=1450,
            ),
            _make_feature_record(
                event_id="evt-save-anom",
                event_type="network",
                severity="critical",
                severity_score=4,
                hour_of_day=3,
                destination_port=31337,
                bytes_transferred=950000,
                is_high_volume_network=1,
            ),
        ]
        preds_before = detector.predict(probe_batch)
        alerts_before = detector.detect(probe_batch)

        with tempfile.TemporaryDirectory() as tmpdir:
            model_file = Path(tmpdir) / "models" / "isolation_forest.joblib"
            saved_path = detector.save(model_file)
            self.assertTrue(saved_path.exists())

            loaded = MLThreatDetector.load(saved_path)
            preds_after = loaded.predict(probe_batch)
            alerts_after = loaded.detect(probe_batch)

            self.assertEqual(loaded.active_features_, detector.active_features_)
            self.assertEqual(preds_before, preds_after)
            self.assertEqual(
                [a.to_dict() for a in alerts_before],
                [a.to_dict() for a in alerts_after],
            )


if __name__ == "__main__":
    unittest.main()
