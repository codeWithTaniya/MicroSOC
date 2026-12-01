"""JSON Lines (JSONL) reader for ingesting MicroSOC security events."""

import json
from pathlib import Path

from config.settings import RAW_DATA_DIR
from src.generator.schema import SecurityEvent

DEFAULT_INPUT_PATH = RAW_DATA_DIR / "security_events.jsonl"


class JSONLReader:
    """Read and validate SecurityEvent objects from a UTF-8 JSONL file."""

    def __init__(self, input_path: str | Path = DEFAULT_INPUT_PATH) -> None:
        """Initialize the reader with a configurable input file path."""
        self.input_path = self._resolve_path(input_path)

    @staticmethod
    def _resolve_path(path_value: str | Path) -> Path:
        """Validate and convert a path input into a Path object."""
        if isinstance(path_value, str) and not path_value.strip():
            raise ValueError("'input_path' must not be empty.")
        return Path(path_value)

    def read(self, input_path: str | Path | None = None) -> list[SecurityEvent]:
        """Read all security events from a JSONL file and return SecurityEvent objects."""
        target_path = (
            self._resolve_path(input_path)
            if input_path is not None
            else self.input_path
        )

        if not target_path.exists():
            raise FileNotFoundError(f"Security log file not found: {target_path}")
        if not target_path.is_file():
            raise ValueError(f"Expected a file path, but got: {target_path}")

        events: list[SecurityEvent] = []
        with target_path.open("r", encoding="utf-8") as handle:
            for line_number, raw_line in enumerate(handle, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue

                try:
                    record = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        f"Line {line_number}: Malformed JSON ({exc.msg})."
                    ) from exc

                if not isinstance(record, dict):
                    raise ValueError(
                        f"Line {line_number}: Expected a JSON object, "
                        f"got {type(record).__name__}."
                    )

                try:
                    event = SecurityEvent(**record)
                except (TypeError, ValueError) as exc:
                    raise ValueError(
                        f"Line {line_number}: Invalid security event record ({exc})."
                    ) from exc

                events.append(event)

        return events
