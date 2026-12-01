"""End-to-end integration tests spanning generation, detection, agents, and dashboard."""

from pathlib import Path
import tempfile
import unittest

from dashboard.helpers import (
    build_alert_table_rows,
    compute_alert_overview,
    investigate_selected_alert,
    load_dashboard_alerts,
    load_simulated_response_history,
    submit_investigation_decision,
)
from src.detection.ml_detector import MLThreatDetector
from src.generator.generator import SyntheticLogGenerator
from src.generator.writer import JSONLWriter
from src.ingestion.reader import JSONLReader
from src.main import run_processing_and_detection
from src.processing.feature_extractor import FeatureExtractor


def _prepare_temp_pipeline_artifacts(
    tmp: Path,
) -> tuple[Path, Path, Path, Path, Path]:
    """Generate 100 synthetic events and train an isolated Isolation Forest model."""
    raw_path = tmp / "data" / "raw" / "security_events.jsonl"
    processed_path = tmp / "data" / "processed" / "processed_events.jsonl"
    alerts_path = tmp / "data" / "processed" / "alerts.jsonl"
    model_path = tmp / "data" / "models" / "isolation_forest.joblib"
    responses_path = tmp / "data" / "processed" / "simulated_responses.jsonl"

    events = SyntheticLogGenerator(seed=42).generate_events(count=100)
    JSONLWriter(raw_path).write(events)

    loaded_events = JSONLReader(raw_path).read()
    features = FeatureExtractor().extract_features(loaded_events)
    MLThreatDetector(contamination=0.1, random_state=42).train(features).save(
        model_path
    )

    return raw_path, processed_path, alerts_path, model_path, responses_path


class TestEndToEndIntegration(unittest.TestCase):
    """Verify full MicroSOC pipeline + dashboard workflow in isolated temp folders."""

    def test_end_to_end_approved_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_path, processed_path, alerts_path, model_path, responses_path = (
                _prepare_temp_pipeline_artifacts(Path(tmpdir))
            )

            processed_records, combined_alerts = run_processing_and_detection(
                raw_input_path=raw_path,
                processed_output_path=processed_path,
                alerts_output_path=alerts_path,
                model_path=model_path,
            )

            self.assertEqual(len(processed_records), 100)
            self.assertGreater(len(combined_alerts), 0)
            rule_ids = {a.rule_id for a in combined_alerts}
            self.assertIn("RULE-001", rule_ids)
            self.assertIn("ML-001", rule_ids)

            loaded_alerts, status_msg = load_dashboard_alerts(alerts_path)
            self.assertIsNone(status_msg)
            self.assertEqual(len(loaded_alerts), len(combined_alerts))

            overview = compute_alert_overview(loaded_alerts)
            self.assertEqual(overview["total_alerts"], len(loaded_alerts))
            self.assertGreater(overview["rule_based"], 0)
            self.assertGreater(overview["ml_based"], 0)

            rows = build_alert_table_rows(loaded_alerts)
            rule_001_row = next(r for r in rows if r["rule_id"] == "RULE-001")
            selected_alert = loaded_alerts[rule_001_row["index"]]

            inv = investigate_selected_alert(selected_alert, events_path=raw_path)
            self.assertEqual(inv["status"], "awaiting_approval")
            self.assertIsNone(inv["error"])
            self.assertGreaterEqual(len(inv["evidence"]), 6)
            self.assertIn(
                inv["threat_assessment"]["risk_level"], ("high", "critical")
            )
            self.assertEqual(
                inv["threat_assessment"]["recommended_simulated_action"],
                "simulate_block_ip",
            )

            approved = submit_investigation_decision(
                inv,
                approved=True,
                reviewer="e2e_analyst",
                comment="Confirmed brute force in E2E test.",
                responses_path=responses_path,
            )

            self.assertEqual(approved["status"], "completed")
            self.assertEqual(approved["approval_decision"]["decision"], "approved")
            self.assertTrue(approved["simulated_response"]["persisted"])

            history, hist_msg = load_simulated_response_history(responses_path)
            self.assertIsNone(hist_msg)
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["action"], "simulate_block_ip")
            self.assertTrue(history[0]["approved"])
            self.assertTrue(history[0]["simulated"])
            self.assertEqual(history[0]["target"]["source_ip"], "192.168.1.250")

            # Duplicate submission must not create a second persisted record
            dup = submit_investigation_decision(
                approved,
                approved=True,
                responses_path=responses_path,
            )
            self.assertIn("duplicate submission blocked", dup["error"].lower())
            history_after, _ = load_simulated_response_history(responses_path)
            self.assertEqual(len(history_after), 1)

    def test_end_to_end_rejected_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_path, processed_path, alerts_path, model_path, responses_path = (
                _prepare_temp_pipeline_artifacts(Path(tmpdir))
            )

            run_processing_and_detection(
                raw_input_path=raw_path,
                processed_output_path=processed_path,
                alerts_output_path=alerts_path,
                model_path=model_path,
            )

            loaded_alerts, _ = load_dashboard_alerts(alerts_path)
            rows = build_alert_table_rows(loaded_alerts)
            rule_001_row = next(r for r in rows if r["rule_id"] == "RULE-001")
            selected_alert = loaded_alerts[rule_001_row["index"]]

            inv = investigate_selected_alert(selected_alert, events_path=raw_path)
            self.assertEqual(inv["status"], "awaiting_approval")

            rejected = submit_investigation_decision(
                inv,
                approved=False,
                reviewer="e2e_analyst",
                comment="Authorized security drill.",
                responses_path=responses_path,
            )

            self.assertEqual(rejected["status"], "completed")
            self.assertEqual(rejected["approval_decision"]["decision"], "rejected")
            self.assertEqual(
                rejected["simulated_response"]["status"], "rejected_by_analyst"
            )
            self.assertFalse(responses_path.exists())

            history, hist_msg = load_simulated_response_history(responses_path)
            self.assertEqual(history, [])
            self.assertIn("No simulated responses", hist_msg)

    def test_end_to_end_missing_and_empty_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            raw_path, processed_path, alerts_path, model_path, responses_path = (
                _prepare_temp_pipeline_artifacts(tmp)
            )

            # 1. Empty raw events flow
            empty_raw = tmp / "empty_raw.jsonl"
            empty_raw.write_text("", encoding="utf-8")
            empty_processed = tmp / "empty_processed.jsonl"
            empty_alerts = tmp / "empty_alerts.jsonl"

            proc_records, alerts = run_processing_and_detection(
                raw_input_path=empty_raw,
                processed_output_path=empty_processed,
                alerts_output_path=empty_alerts,
                model_path=model_path,
            )
            self.assertEqual(proc_records, [])
            self.assertEqual(alerts, [])

            loaded_empty, empty_msg = load_dashboard_alerts(empty_alerts)
            self.assertEqual(loaded_empty, [])
            self.assertIn("No alerts found", empty_msg)
            self.assertEqual(compute_alert_overview(loaded_empty)["total_alerts"], 0)

            # 2. Missing raw file and missing model file errors
            with self.assertRaises(FileNotFoundError):
                run_processing_and_detection(
                    raw_input_path=tmp / "missing_raw.jsonl",
                    processed_output_path=processed_path,
                    alerts_output_path=alerts_path,
                    model_path=model_path,
                )

            with self.assertRaises(FileNotFoundError):
                run_processing_and_detection(
                    raw_input_path=raw_path,
                    processed_output_path=processed_path,
                    alerts_output_path=alerts_path,
                    model_path=tmp / "missing_model.joblib",
                )

            # 3. Missing files in dashboard helpers
            miss_alerts, miss_alerts_msg = load_dashboard_alerts(
                tmp / "missing_alerts.jsonl"
            )
            self.assertEqual(miss_alerts, [])
            self.assertIn("not found", miss_alerts_msg)

            inv_err = investigate_selected_alert(
                {"rule_id": "RULE-001", "severity": "high"},
                events_path=tmp / "missing_events.jsonl",
            )
            self.assertEqual(inv_err["status"], "error")
            self.assertIn("not found", inv_err["error"])

            miss_hist, miss_hist_msg = load_simulated_response_history(responses_path)
            self.assertEqual(miss_hist, [])
            self.assertIn("No simulated responses", miss_hist_msg)


if __name__ == "__main__":
    unittest.main()
