"""Modular log processing pipeline for MicroSOC."""

import json
from pathlib import Path
from typing import Any

from config.settings import PROCESSED_DATA_DIR, RAW_DATA_DIR
from src.ingestion.reader import JSONLReader
from src.processing.feature_extractor import FeatureExtractor
from src.utils.logger import get_logger

DEFAULT_INPUT_PATH = RAW_DATA_DIR / "security_events.jsonl"
DEFAULT_OUTPUT_PATH = PROCESSED_DATA_DIR / "processed_events.jsonl"


class ProcessingPipeline:
    """Coordinate log ingestion and feature extraction for MicroSOC."""

    def __init__(
        self,
        reader: JSONLReader | None = None,
        extractor: FeatureExtractor | None = None,
    ) -> None:
        """Initialize the pipeline with reusable reader and extractor components."""
        self.reader = reader or JSONLReader()
        self.extractor = extractor or FeatureExtractor()
        self.logger = get_logger("microsoc.processing")

    @staticmethod
    def _write_processed_jsonl(
        records: list[dict[str, Any]], output_path: str | Path
    ) -> Path:
        """Write extracted feature dictionaries to a UTF-8 JSONL file."""
        if isinstance(output_path, str) and not output_path.strip():
            raise ValueError("'output_path' must not be empty.")

        target_path = Path(output_path)
        target_path.parent.mkdir(parents=True, exist_ok=True)

        with target_path.open("w", encoding="utf-8") as handle:
            for record in records:
                handle.write(f"{json.dumps(record, ensure_ascii=False)}\n")

        return target_path

    def run(
        self,
        input_path: str | Path = DEFAULT_INPUT_PATH,
        output_path: str | Path | None = DEFAULT_OUTPUT_PATH,
    ) -> list[dict[str, Any]]:
        """Read raw security events, extract features, and optionally save output."""
        try:
            events = self.reader.read(input_path)
        except (FileNotFoundError, ValueError) as exc:
            self.logger.error(
                "Failed to read security events from %s: %s", input_path, exc
            )
            raise

        if not events:
            self.logger.info(
                "No events found in %s; extracted 0 feature records.", input_path
            )
            if output_path is not None:
                saved_path = self._write_processed_jsonl([], output_path)
                self.logger.info("Wrote empty processed output to %s", saved_path)
            return []

        processed_records = self.extractor.extract_features(events)
        self.logger.info(
            "Processed %d security events from %s.", len(processed_records), input_path
        )

        if output_path is not None:
            saved_path = self._write_processed_jsonl(processed_records, output_path)
            self.logger.info("Saved processed features to %s", saved_path)

        return processed_records
