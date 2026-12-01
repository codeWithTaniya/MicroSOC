"""Integration tests for combined rule-based and ML threat detection."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.detection.ml_detector import MLAlert, MLThreatDetector
from src.detection.rule_engine import Alert
from src.generator.schema import SecurityEvent
from src.generator.writer import JSONLWriter
from src.main import run_processing_and_detection
from src.processing.feature_extractor import FeatureExtractor


def _build_synthetic_events() -> list[SecurityEvent]:
    """Create a diverse synthetic event batch with normal and suspicious events."""
    normal_events = [
        SecurityEvent(
            event_id=f"evt-mlint-norm-{i}",
            timestamp=f"2026-12-01T10:00:{i:02d}Z",
            event_type="network",
            source_ip="10.0.1.10",
            username="alice",
            severity="low",
            details={
                "destination_ip": "10.0.1.20",
                "destination_port": 443,
                "protocol": "TCP",
                "bytes_transferred": 1200 + (i * 20),
            },
        )
        for i in range(25)
    ]
    brute_force = [
        SecurityEvent(
            event_id=f"evt-mlint-bf-{i}",
            timestamp=f"2026-12-01T10:01:0{i}Z",
            event_type="login",
            source_ip="192.168.1.250",
            username="admin",
            severity="high",
            details={"status": "failed", "auth_method": "password"},
        )
        for i in range(6)
    ]
    network_outlier = SecurityEvent(
        event_id="evt-mlint-net-outlier",
        timestamp="2026-12-01T10:02:00Z",
        event_type="network",
        source_ip="10.0.1.50",
        username=None,
        severity="high",
        details={
            "destination_ip": "10.0.1.99",
            "destination_port": 445,
            "protocol": "UDP",
            "bytes_transferred": 950000,
        },
    )
    file_tamper = SecurityEvent(
        event_id="evt-mlint-file-tamper",
        timestamp="2026-12-01T10:03:00Z",
        event_type="file",
        source_ip=None,
        username="bob",
        severity="medium",
        details={"file_path": "/etc/passwd", "action": "modify"},
    )
    return normal_events + brute_force + [network_outlier, file_tamper]


class TestMLDetectionIntegration(unittest.TestCase):
    """Verify combined rule + ML detection workflow in isolated temp folders."""

    def test_combined_rule_and_ml_detection_saves_all_fields(self) -> None:
        events = _build_synthetic_events()
        features = FeatureExtractor().extract_features(events)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            model_path = tmp / "models" / "isolation_forest.joblib"
            raw_path = tmp / "raw" / "events.jsonl"
            processed_path = tmp / "processed" / "processed_events.jsonl"
            alerts_path = tmp / "processed" / "alerts.jsonl"

            MLThreatDetector(contamination=0.1, random_state=42).train(features).save(
                model_path
            )
            JSONLWriter(raw_path).write(events)

            processed_records, combined_alerts = run_processing_and_detection(
                raw_input_path=raw_path,
                processed_output_path=processed_path,
                alerts_output_path=alerts_path,
                model_path=model_path,
            )

            self.assertEqual(len(processed_records), len(events))

            rule_alerts = [a for a in combined_alerts if isinstance(a, Alert)]
            ml_alerts = [a for a in combined_alerts if isinstance(a, MLAlert)]
            self.assertGreaterEqual(len(rule_alerts), 3)
            self.assertGreaterEqual(len(ml_alerts), 1)

            rule_ids = {a.rule_id for a in combined_alerts}
            self.assertTrue({"RULE-001", "RULE-003", "RULE-004", "ML-001"}.issubset(rule_ids))

            alert_lines = alerts_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(alert_lines), len(combined_alerts))

            parsed = [json.loads(line) for line in alert_lines]
            for idx, record in enumerate(parsed):
                self.assertEqual(record, combined_alerts[idx].to_dict())

            ml_records = [r for r in parsed if r["rule_id"] == "ML-001"]
            self.assertTrue(
                all("anomaly_score" in r and "alert_id" in r and "context" in r for r in ml_records)
            )

    def test_missing_model_file_raises_clear_error(self) -> None:
        events = _build_synthetic_events()[:5]

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            raw_path = tmp / "raw" / "events.jsonl"
            processed_path = tmp / "processed" / "processed_events.jsonl"
            alerts_path = tmp / "processed" / "alerts.jsonl"
            missing_model = tmp / "models" / "does_not_exist.joblib"

            JSONLWriter(raw_path).write(events)

            with self.assertRaises(FileNotFoundError) as ctx:
                run_processing_and_detection(
                    raw_input_path=raw_path,
                    processed_output_path=processed_path,
                    alerts_output_path=alerts_path,
                    model_path=missing_model,
                )

            self.assertIn("Saved ML model not found", str(ctx.exception))

    def test_empty_events_with_saved_model_handled_cleanly(self) -> None:
        events = _build_synthetic_events()
        features = FeatureExtractor().extract_features(events)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            model_path = tmp / "models" / "isolation_forest.joblib"
            raw_path = tmp / "raw" / "empty.jsonl"
            processed_path = tmp / "processed" / "processed_events.jsonl"
            alerts_path = tmp / "processed" / "alerts.jsonl"

            MLThreatDetector(contamination=0.1, random_state=42).train(features).save(
                model_path
            )
            JSONLWriter(raw_path).write([])

            processed_records, combined_alerts = run_processing_and_detection(
                raw_input_path=raw_path,
                processed_output_path=processed_path,
                alerts_output_path=alerts_path,
                model_path=model_path,
            )

            self.assertEqual(processed_records, [])
            self.assertEqual(combined_alerts, [])
            self.assertTrue(alerts_path.exists())
            self.assertEqual(alerts_path.read_text(encoding="utf-8"), "")

    def test_no_duplicate_ml_processing_per_run(self) -> None:
        events = _build_synthetic_events()[:15]
        features = FeatureExtractor().extract_features(events)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            model_path = tmp / "models" / "isolation_forest.joblib"
            raw_path = tmp / "raw" / "events.jsonl"
            processed_path = tmp / "processed" / "processed_events.jsonl"
            alerts_path = tmp / "processed" / "alerts.jsonl"

            MLThreatDetector(contamination=0.1, random_state=42).train(features).save(
                model_path
            )
            JSONLWriter(raw_path).write(events)

            original_detect = MLThreatDetector.detect
            with patch.object(
                MLThreatDetector, "detect", autospec=True, side_effect=original_detect
            ) as mock_detect:
                run_processing_and_detection(
                    raw_input_path=raw_path,
                    processed_output_path=processed_path,
                    alerts_output_path=alerts_path,
                    model_path=model_path,
                )

                self.assertEqual(mock_detect.call_count, 1)


if __name__ == "__main__":
    unittest.main()
