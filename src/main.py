"""Entry point for the MicroSOC application."""

from collections import Counter
import json
from pathlib import Path
from typing import Any

from config.settings import (
    MODELS_DIR,
    PROCESSED_DATA_DIR,
    PROJECT_NAME,
    PROJECT_ROOT,
    RAW_DATA_DIR,
)
from src.detection.ml_detector import MLAlert, MLThreatDetector
from src.detection.rule_engine import Alert, RuleBasedDetector
from src.generator.generator import SyntheticLogGenerator
from src.generator.writer import JSONLWriter
from src.ingestion.reader import JSONLReader
from src.processing.pipeline import ProcessingPipeline
from src.utils.logger import get_logger

CombinedAlert = Alert | MLAlert


def _write_alerts_jsonl(alerts: list[CombinedAlert], output_path: Path) -> Path:
    """Write rule and ML alert objects as UTF-8 JSON Lines using to_dict()."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        for alert in alerts:
            handle.write(f"{json.dumps(alert.to_dict(), ensure_ascii=False)}\n")
    return output_path


def run_processing_and_detection(
    raw_input_path: Path,
    processed_output_path: Path,
    alerts_output_path: Path,
    model_path: Path | None = None,
) -> tuple[list[dict[str, Any]], list[CombinedAlert]]:
    """Read raw events, extract features, run rule & ML detection, and save alerts."""
    logger = get_logger("microsoc.main")

    pipeline = ProcessingPipeline()
    processed_records = pipeline.run(
        input_path=raw_input_path,
        output_path=processed_output_path,
    )

    events = JSONLReader(raw_input_path).read()
    rule_detector = RuleBasedDetector()
    rule_alerts = rule_detector.detect(events)

    ml_alerts: list[MLAlert] = []
    if model_path is not None:
        try:
            ml_detector = MLThreatDetector.load(model_path)
        except FileNotFoundError as exc:
            logger.error(
                "Saved ML model not found at %s. Train and save the model before running ML detection.",
                model_path,
            )
            raise FileNotFoundError(
                f"Saved ML model not found at '{model_path}'. "
                "Please train and save the Isolation Forest model first."
            ) from exc

        ml_alerts = ml_detector.detect(processed_records)

    combined_alerts: list[CombinedAlert] = [*rule_alerts, *ml_alerts]
    saved_alerts_path = _write_alerts_jsonl(combined_alerts, alerts_output_path)

    rule_breakdown = dict(Counter(alert.rule_id for alert in combined_alerts))
    severity_breakdown = dict(Counter(alert.severity for alert in combined_alerts))

    logger.info("Total events processed: %d", len(processed_records))
    logger.info("Rule-based alerts generated: %d", len(rule_alerts))
    logger.info("ML alerts generated: %d", len(ml_alerts))
    logger.info("Total alerts generated: %d", len(combined_alerts))
    logger.info("Alert breakdown by rule ID: %s", rule_breakdown)
    logger.info("Alert breakdown by severity: %s", severity_breakdown)
    logger.info("Saved alerts to %s", saved_alerts_path)

    return processed_records, combined_alerts


def main() -> None:
    """Initialize MicroSOC, generate logs, process features, and run rule & ML detection."""
    logger = get_logger("microsoc.main")

    logger.info("Starting %s (root: %s)", PROJECT_NAME, PROJECT_ROOT)

    generator = SyntheticLogGenerator()
    events = generator.generate_events(count=100)

    raw_output_path = RAW_DATA_DIR / "security_events.jsonl"
    writer = JSONLWriter(output_path=raw_output_path)
    saved_raw_path = writer.write(events)

    logger.info("Generated %d synthetic security events.", len(events))
    logger.info("Saved security events to %s", saved_raw_path)

    run_processing_and_detection(
        raw_input_path=saved_raw_path,
        processed_output_path=PROCESSED_DATA_DIR / "processed_events.jsonl",
        alerts_output_path=PROCESSED_DATA_DIR / "alerts.jsonl",
        model_path=MODELS_DIR / "isolation_forest.joblib",
    )


if __name__ == "__main__":
    main()
