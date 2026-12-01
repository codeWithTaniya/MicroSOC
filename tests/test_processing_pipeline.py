"""Integration tests for the MicroSOC log processing pipeline."""

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from src.generator.schema import SecurityEvent
from src.generator.writer import JSONLWriter
from src.ingestion.reader import JSONLReader
from src.processing.feature_extractor import FEATURE_NAMES, FeatureExtractor
from src.processing.pipeline import ProcessingPipeline


class TestProcessingPipeline(unittest.TestCase):
    """Focused integration tests for JSONLReader -> FeatureExtractor workflow."""

    def setUp(self) -> None:
        self.pipeline = ProcessingPipeline()

    def test_pipeline_with_existing_raw_dataset(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            output_file = Path(tmpdir) / "processed_events.jsonl"
            records = self.pipeline.run(
                input_path="data/raw/security_events.jsonl",
                output_path=output_file,
            )

            self.assertEqual(len(records), 100)
            for row in records:
                self.assertEqual(tuple(row.keys()), FEATURE_NAMES)

            lines = output_file.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 100)
            parsed_first = json.loads(lines[0])
            self.assertEqual(parsed_first, records[0])

    def test_pipeline_does_not_modify_original_events(self) -> None:
        sample_event = SecurityEvent(
            event_id="evt-pipe-1",
            timestamp="2026-11-29T01:40:00Z",
            event_type="login",
            source_ip="192.168.1.50",
            username="admin",
            severity="high",
            details={"status": "failed", "auth_method": "password"},
        )
        snapshot = deepcopy(sample_event)

        with tempfile.TemporaryDirectory() as tmpdir:
            raw_file = Path(tmpdir) / "raw.jsonl"
            JSONLWriter(raw_file).write([sample_event])

            events = JSONLReader(raw_file).read()
            features = FeatureExtractor().extract_features(events)

            self.assertEqual(len(features), 1)
            self.assertEqual(events[0], snapshot)

    def test_pipeline_empty_input_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            empty_raw = Path(tmpdir) / "empty.jsonl"
            empty_raw.write_text("", encoding="utf-8")
            output_file = Path(tmpdir) / "out" / "processed.jsonl"

            records = self.pipeline.run(
                input_path=empty_raw,
                output_path=output_file,
            )

            self.assertEqual(records, [])
            self.assertTrue(output_file.exists())
            self.assertEqual(output_file.read_text(encoding="utf-8"), "")

    def test_pipeline_missing_input_file_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "missing.jsonl"
            with self.assertRaises(FileNotFoundError):
                self.pipeline.run(input_path=missing, output_path=None)

    def test_pipeline_corrupted_jsonl_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_file = Path(tmpdir) / "corrupted.jsonl"
            bad_file.write_text("{broken json\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                self.pipeline.run(input_path=bad_file, output_path=None)


if __name__ == "__main__":
    unittest.main()
