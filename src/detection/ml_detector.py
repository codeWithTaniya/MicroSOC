"""ML-based threat detection for MicroSOC using scikit-learn Isolation Forest."""

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
import math
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from config.settings import MODELS_DIR
from src.processing.feature_extractor import FEATURE_NAMES
from src.utils.logger import get_logger

DEFAULT_MODEL_PATH = MODELS_DIR / "isolation_forest.joblib"

# Non-numeric / identifier fields excluded from ML model inputs
EXCLUDED_METADATA_FIELDS: frozenset[str] = frozenset(
    {
        "event_id",
        "timestamp",
        "event_type",
        "source_ip",
        "username",
        "severity",
    }
)

# Default 18 numerical/binary features derived from FeatureExtractor
ML_FEATURE_COLUMNS: tuple[str, ...] = tuple(
    name for name in FEATURE_NAMES if name not in EXCLUDED_METADATA_FIELDS
)


@dataclass
class MLAlert:
    """Structured anomaly alert produced by the Isolation Forest detector."""

    alert_id: str
    rule_id: str
    event_id: str
    timestamp: str
    anomaly_score: float
    description: str
    severity: str
    context: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert the alert into a JSON-serializable dictionary."""
        return asdict(self)


def _is_valid_number(value: Any) -> bool:
    """Return True if value is a finite int or float (excluding booleans)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


class MLThreatDetector:
    """Unsupervised anomaly detector powered by scikit-learn Isolation Forest.

    Note on anomaly scores:
        IsolationForest.decision_function(X) returns a signed isolation score,
        NOT a probability:
        - Negative values (< 0) indicate anomalies (more negative = more unusual).
        - Non-negative values (>= 0) indicate normal events.
    """

    def __init__(
        self,
        contamination: float | str = 0.1,
        n_estimators: int = 100,
        random_state: int = 42,
        feature_columns: Sequence[str] | None = None,
    ) -> None:
        """Initialize detector hyperparameters and feature configuration."""
        if contamination != "auto":
            if (
                not isinstance(contamination, (int, float))
                or isinstance(contamination, bool)
                or not (0 < float(contamination) <= 0.5)
            ):
                raise ValueError(
                    "'contamination' must be 'auto' or a float in (0, 0.5]."
                )
        if not isinstance(n_estimators, int) or isinstance(n_estimators, bool) or n_estimators < 1:
            raise ValueError("'n_estimators' must be a positive integer.")
        if not isinstance(random_state, int) or isinstance(random_state, bool):
            raise ValueError("'random_state' must be an integer.")

        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.feature_columns: tuple[str, ...] = tuple(
            feature_columns if feature_columns is not None else ML_FEATURE_COLUMNS
        )
        if not self.feature_columns:
            raise ValueError("'feature_columns' must contain at least one feature.")

        self.active_features_: list[str] = []
        self.is_trained: bool = False
        self._all_constant_training: bool = False
        self._model: IsolationForest | None = None
        self.logger = get_logger("microsoc.ml_detection")

    def _extract_valid_matrix(
        self,
        records: Sequence[Mapping[str, Any]],
        columns: Sequence[str],
    ) -> tuple[np.ndarray, list[Mapping[str, Any]]]:
        """Validate numeric features and build a clean 2D NumPy array.

        Records with missing, non-numeric, NaN, or infinite values are skipped
        so they are never silently turned into misleading anomalies.
        """
        valid_rows: list[list[float]] = []
        valid_records: list[Mapping[str, Any]] = []
        skipped = 0

        for record in records:
            if not isinstance(record, Mapping):
                skipped += 1
                continue

            row_values: list[float] = []
            is_valid = True
            for col in columns:
                if col not in record:
                    is_valid = False
                    break
                val = record[col]
                if not _is_valid_number(val):
                    is_valid = False
                    break
                row_values.append(float(val))

            if is_valid:
                valid_rows.append(row_values)
                valid_records.append(record)
            else:
                skipped += 1

        if skipped > 0:
            self.logger.warning(
                "Skipped %d invalid record(s) with missing or non-finite numeric values.",
                skipped,
            )

        if not valid_rows:
            return np.empty((0, len(columns)), dtype=float), []

        return np.asarray(valid_rows, dtype=float), valid_records

    def train(self, records: Sequence[Mapping[str, Any]]) -> "MLThreatDetector":
        """Train Isolation Forest on non-constant numerical features."""
        if not records:
            self.logger.warning("Empty training input provided; model remains untrained.")
            self.is_trained = False
            self.active_features_ = []
            self._all_constant_training = False
            self._model = None
            return self

        matrix, valid_records = self._extract_valid_matrix(records, self.feature_columns)
        if len(valid_records) == 0:
            self.logger.warning(
                "No valid training records remained after validation; model remains untrained."
            )
            self.is_trained = False
            self.active_features_ = []
            self._all_constant_training = False
            self._model = None
            return self

        # Drop zero-variance (constant) columns before training
        non_constant_indices: list[int] = []
        active_features: list[str] = []
        for idx, col_name in enumerate(self.feature_columns):
            if np.ptp(matrix[:, idx]) > 0.0:
                non_constant_indices.append(idx)
                active_features.append(col_name)

        self.active_features_ = active_features

        # If every numeric feature is constant, handle gracefully without crashing
        if not active_features:
            self.logger.warning(
                "All numeric features have zero variance; skipping Isolation Forest fit "
                "and treating uniform events as normal."
            )
            self._model = None
            self._all_constant_training = True
            self.is_trained = True
            return self

        filtered_matrix = matrix[:, non_constant_indices]
        model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
        )
        model.fit(filtered_matrix)

        self._model = model
        self._all_constant_training = False
        self.is_trained = True

        self.logger.info(
            "Trained IsolationForest on %d valid record(s) using %d non-constant feature(s).",
            len(valid_records),
            len(active_features),
        )
        return self

    def predict(self, records: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """Score valid feature records and return prediction summaries."""
        if not records:
            return []

        if not self.is_trained:
            raise RuntimeError(
                "MLThreatDetector must be trained or loaded before calling predict()."
            )

        columns_to_check = (
            self.active_features_
            if self.active_features_
            else self.feature_columns
        )
        matrix, valid_records = self._extract_valid_matrix(records, columns_to_check)
        if len(valid_records) == 0:
            return []

        if self._all_constant_training or self._model is None:
            raw_predictions = np.ones(len(valid_records), dtype=int)
            raw_scores = np.zeros(len(valid_records), dtype=float)
        else:
            # IsolationForest.predict returns -1 for anomalies and 1 for normal events
            raw_predictions = self._model.predict(matrix)
            # decision_function < 0 means anomaly; >= 0 means normal (not a probability)
            raw_scores = self._model.decision_function(matrix)

        results: list[dict[str, Any]] = []
        for idx, record in enumerate(valid_records):
            pred = int(raw_predictions[idx])
            score = round(float(raw_scores[idx]), 6)
            results.append(
                {
                    "event_id": str(record.get("event_id") or f"unknown-{idx}"),
                    "timestamp": str(record.get("timestamp") or ""),
                    "prediction": pred,
                    "is_anomaly": pred == -1,
                    "anomaly_score": score,
                    "severity": str(record.get("severity") or "unknown"),
                    "context": {
                        "event_type": record.get("event_type"),
                        "source_ip": record.get("source_ip"),
                        "username": record.get("username"),
                    },
                }
            )

        return results

    def detect(self, records: Sequence[Mapping[str, Any]]) -> list[MLAlert]:
        """Run anomaly detection and return structured ML-001 alerts for anomalies."""
        predictions = self.predict(records)
        alerts: list[MLAlert] = []

        for item in predictions:
            if not item["is_anomaly"]:
                continue

            event_id = item["event_id"]
            score = item["anomaly_score"]
            event_type = item["context"].get("event_type") or "unknown"

            alerts.append(
                MLAlert(
                    alert_id=f"ml-001-{event_id}",
                    rule_id="ML-001",
                    event_id=event_id,
                    timestamp=item["timestamp"],
                    anomaly_score=score,
                    description=(
                        f"Anomalous {event_type} event detected by Isolation Forest "
                        f"(event_id={event_id}, anomaly_score={score:.6f})."
                    ),
                    severity=item["severity"],
                    context={
                        **item["context"],
                        "model": "IsolationForest",
                        "active_features_count": len(self.active_features_),
                    },
                )
            )

        self.logger.info(
            "ML detector evaluated %d valid record(s) and generated %d ML-001 alert(s).",
            len(predictions),
            len(alerts),
        )
        return alerts

    def save(self, model_path: str | Path = DEFAULT_MODEL_PATH) -> Path:
        """Persist the trained MLThreatDetector state to disk using Joblib."""
        if not self.is_trained:
            raise RuntimeError("Cannot save an untrained MLThreatDetector.")
        if isinstance(model_path, str) and not model_path.strip():
            raise ValueError("'model_path' must not be empty.")

        target_path = Path(model_path)
        target_path.parent.mkdir(parents=True, exist_ok=True)

        payload = {
            "model": self._model,
            "feature_columns": self.feature_columns,
            "active_features": self.active_features_,
            "contamination": self.contamination,
            "n_estimators": self.n_estimators,
            "random_state": self.random_state,
            "all_constant_training": self._all_constant_training,
        }
        joblib.dump(payload, target_path)
        self.logger.info("Saved ML detector model to %s", target_path)
        return target_path

    @classmethod
    def load(cls, model_path: str | Path = DEFAULT_MODEL_PATH) -> "MLThreatDetector":
        """Load a previously saved MLThreatDetector from disk using Joblib."""
        if isinstance(model_path, str) and not model_path.strip():
            raise ValueError("'model_path' must not be empty.")

        target_path = Path(model_path)
        if not target_path.exists():
            raise FileNotFoundError(f"Saved ML model not found: {target_path}")

        payload = joblib.load(target_path)
        detector = cls(
            contamination=payload["contamination"],
            n_estimators=payload["n_estimators"],
            random_state=payload["random_state"],
            feature_columns=payload["feature_columns"],
        )
        detector._model = payload["model"]
        detector.active_features_ = list(payload["active_features"])
        detector._all_constant_training = bool(payload["all_constant_training"])
        detector.is_trained = True
        return detector
