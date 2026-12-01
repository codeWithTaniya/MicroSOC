"""JSON Lines (JSONL) writer for synthetic MicroSOC security events."""

from collections.abc import Sequence
import json
from pathlib import Path

from config.settings import RAW_DATA_DIR
from src.generator.schema import SecurityEvent

DEFAULT_OUTPUT_PATH = RAW_DATA_DIR / "security_events.jsonl"


class JSONLWriter:
    """Write SecurityEvent objects to a UTF-8 JSON Lines (.jsonl) file."""

    def __init__(self, output_path: str | Path = DEFAULT_OUTPUT_PATH) -> None:
        """Initialize the writer with a configurable output file path."""
        self.output_path = self._resolve_path(output_path)

    @staticmethod
    def _resolve_path(path_value: str | Path) -> Path:
        """Validate and convert a path input into a Path object."""
        if isinstance(path_value, str) and not path_value.strip():
            raise ValueError("'output_path' must not be empty.")
        return Path(path_value)

    def write(
        self,
        events: Sequence[SecurityEvent],
        output_path: str | Path | None = None,
    ) -> Path:
        """Serialize SecurityEvent objects as one JSON object per line."""
        target_path = (
            self._resolve_path(output_path)
            if output_path is not None
            else self.output_path
        )

        # Validate all items before creating or modifying the output file
        serialized_lines: list[str] = []
        for event in events:
            if not isinstance(event, SecurityEvent):
                raise TypeError(
                    f"Expected SecurityEvent instance, got {type(event).__name__}."
                )
            serialized_lines.append(json.dumps(event.to_dict(), ensure_ascii=False))

        target_path.parent.mkdir(parents=True, exist_ok=True)
        with target_path.open("w", encoding="utf-8") as handle:
            for line in serialized_lines:
                handle.write(f"{line}\n")

        return target_path
