"""Modular feature extraction for MicroSOC security events."""

from collections.abc import Sequence
from datetime import datetime
from typing import Any

from src.generator.schema import SecurityEvent

SEVERITY_SCORES: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SENSITIVE_FILE_PATHS: frozenset[str] = frozenset(
    {
        "/etc/passwd",
        "/var/log/auth.log",
    }
)

FEATURE_NAMES: tuple[str, ...] = (
    "event_id",
    "timestamp",
    "hour_of_day",
    "event_type",
    "source_ip",
    "username",
    "severity",
    "severity_score",
    "has_source_ip",
    "has_username",
    "is_login_event",
    "is_network_event",
    "is_file_event",
    "is_login_success",
    "is_login_failed",
    "is_password_auth",
    "destination_port",
    "bytes_transferred",
    "is_high_volume_network",
    "is_tcp",
    "is_udp",
    "has_destination_ip",
    "is_file_modify_or_delete",
    "is_sensitive_file",
)


def _safe_int(value: Any, default: int = 0) -> int:
    """Convert a value to int safely, returning default for invalid or bool values."""
    if isinstance(value, bool) or value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _extract_login_features(details: dict[str, Any], is_login: bool) -> dict[str, int]:
    """Extract login-specific indicator features."""
    if not is_login:
        return {
            "is_login_success": 0,
            "is_login_failed": 0,
            "is_password_auth": 0,
        }

    status = str(details.get("status", "")).strip().lower()
    auth_method = str(details.get("auth_method", "")).strip().lower()
    return {
        "is_login_success": int(status == "success"),
        "is_login_failed": int(status == "failed"),
        "is_password_auth": int(auth_method == "password"),
    }


def _extract_network_features(
    details: dict[str, Any], is_network: bool
) -> dict[str, int]:
    """Extract network-specific numeric and indicator features."""
    if not is_network:
        return {
            "destination_port": 0,
            "bytes_transferred": 0,
            "is_high_volume_network": 0,
            "is_tcp": 0,
            "is_udp": 0,
            "has_destination_ip": 0,
        }

    destination_port = _safe_int(details.get("destination_port"), default=0)
    bytes_transferred = _safe_int(details.get("bytes_transferred"), default=0)
    protocol = str(details.get("protocol", "")).strip().upper()
    dest_ip = details.get("destination_ip")
    has_dest_ip = isinstance(dest_ip, str) and bool(dest_ip.strip())

    return {
        "destination_port": destination_port,
        "bytes_transferred": bytes_transferred,
        "is_high_volume_network": int(bytes_transferred > 50000),
        "is_tcp": int(protocol == "TCP"),
        "is_udp": int(protocol == "UDP"),
        "has_destination_ip": int(has_dest_ip),
    }


def _extract_file_features(details: dict[str, Any], is_file: bool) -> dict[str, int]:
    """Extract file-specific indicator features."""
    if not is_file:
        return {
            "is_file_modify_or_delete": 0,
            "is_sensitive_file": 0,
        }

    action = str(details.get("action", "")).strip().lower()
    file_path = str(details.get("file_path", "")).strip()
    is_sensitive = file_path in SENSITIVE_FILE_PATHS or file_path.startswith("/etc/")

    return {
        "is_file_modify_or_delete": int(action in ("modify", "delete")),
        "is_sensitive_file": int(is_sensitive),
    }


class FeatureExtractor:
    """Extract deterministic, structured features from SecurityEvent objects."""

    feature_names: tuple[str, ...] = FEATURE_NAMES

    def extract_event_features(self, event: SecurityEvent) -> dict[str, Any]:
        """Extract a flat feature dictionary from a single SecurityEvent."""
        if not isinstance(event, SecurityEvent):
            raise TypeError(
                f"Expected SecurityEvent instance, got {type(event).__name__}."
            )

        parsed_time = datetime.fromisoformat(event.timestamp)
        details = event.details

        is_login = event.event_type == "login"
        is_network = event.event_type == "network"
        is_file = event.event_type == "file"

        features: dict[str, Any] = {
            "event_id": event.event_id,
            "timestamp": event.timestamp,
            "hour_of_day": parsed_time.hour,
            "event_type": event.event_type,
            "source_ip": event.source_ip,
            "username": event.username,
            "severity": event.severity,
            "severity_score": SEVERITY_SCORES[event.severity],
            "has_source_ip": int(event.source_ip is not None),
            "has_username": int(event.username is not None),
            "is_login_event": int(is_login),
            "is_network_event": int(is_network),
            "is_file_event": int(is_file),
        }
        features.update(_extract_login_features(details, is_login))
        features.update(_extract_network_features(details, is_network))
        features.update(_extract_file_features(details, is_file))

        return features

    def extract_features(
        self, events: Sequence[SecurityEvent]
    ) -> list[dict[str, Any]]:
        """Extract feature dictionaries for a sequence of SecurityEvent objects."""
        return [self.extract_event_features(event) for event in events]
