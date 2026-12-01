"""Security event schema for synthetic log generation in MicroSOC."""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Literal

EventType = Literal["login", "network", "file"]
SeverityLevel = Literal["low", "medium", "high", "critical"]

VALID_EVENT_TYPES: tuple[EventType, ...] = ("login", "network", "file")
VALID_SEVERITIES: tuple[SeverityLevel, ...] = ("low", "medium", "high", "critical")


def _validate_required_text(value: Any, field_name: str) -> None:
    """Ensure a required string field is a non-empty string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"'{field_name}' must be a non-empty string.")


def _validate_optional_text(value: Any, field_name: str) -> None:
    """Ensure an optional string field is either None or a non-empty string."""
    if value is not None and (not isinstance(value, str) or not value.strip()):
        raise ValueError(f"'{field_name}' must be None or a non-empty string.")


@dataclass
class SecurityEvent:
    """Structured representation of a simulated MicroSOC security event."""

    event_id: str
    timestamp: str
    event_type: EventType
    source_ip: str | None
    username: str | None
    severity: SeverityLevel
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Validate required fields, allowed categories, and timezone-aware timestamp."""
        _validate_required_text(self.event_id, "event_id")
        _validate_required_text(self.timestamp, "timestamp")
        _validate_required_text(self.event_type, "event_type")
        _validate_required_text(self.severity, "severity")
        _validate_optional_text(self.source_ip, "source_ip")
        _validate_optional_text(self.username, "username")

        if self.event_type not in VALID_EVENT_TYPES:
            raise ValueError(
                f"Invalid event_type {self.event_type!r}. "
                f"Expected one of: {', '.join(VALID_EVENT_TYPES)}."
            )

        if self.severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity {self.severity!r}. "
                f"Expected one of: {', '.join(VALID_SEVERITIES)}."
            )

        try:
            parsed_timestamp = datetime.fromisoformat(self.timestamp)
        except ValueError as exc:
            raise ValueError(
                f"Invalid ISO-8601 timestamp {self.timestamp!r}."
            ) from exc

        if parsed_timestamp.tzinfo is None or parsed_timestamp.utcoffset() is None:
            raise ValueError(
                f"Timestamp {self.timestamp!r} must include timezone information "
                "(for example, 'Z' or '+00:00')."
            )

        if not isinstance(self.details, dict):
            raise ValueError("'details' must be a dictionary.")

    def to_dict(self) -> dict[str, Any]:
        """Convert the event into a JSON-serializable dictionary."""
        return asdict(self)
