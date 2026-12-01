"""Controlled, simulation-only tool functions exposed via the MicroSOC MCP server."""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from config.settings import PROCESSED_DATA_DIR, RAW_DATA_DIR
from src.agents.graph import load_alerts_jsonl, start_investigation
from src.generator.schema import VALID_SEVERITIES
from src.ingestion.reader import JSONLReader
from src.utils.logger import get_logger

_LOGGER = get_logger("microsoc.mcp_tools")

DEFAULT_ALERTS_PATH = PROCESSED_DATA_DIR / "alerts.jsonl"
DEFAULT_EVENTS_PATH = RAW_DATA_DIR / "security_events.jsonl"
DEFAULT_REPORT_PATH = PROCESSED_DATA_DIR / "investigation_report.json"
DEFAULT_SIMULATED_RESPONSES_PATH = PROCESSED_DATA_DIR / "simulated_responses.jsonl"

ALLOWED_SIMULATED_ACTIONS: tuple[str, ...] = (
    "simulate_block_ip",
    "simulate_rate_limit_ip",
    "simulate_lock_or_review_account",
    "flag_for_analyst_review",
    "monitor_only",
)


def _validate_limit(limit: int) -> int:
    """Validate that limit is a positive integer."""
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("'limit' must be a positive integer.")
    return limit


def get_alerts(
    limit: int = 20,
    severity: str | None = None,
    alerts_path: str | Path = DEFAULT_ALERTS_PATH,
) -> dict[str, Any]:
    """Read alerts from alerts.jsonl with optional severity filtering."""
    validated_limit = _validate_limit(limit)

    normalized_severity: str | None = None
    if severity is not None:
        if not isinstance(severity, str) or not severity.strip():
            raise ValueError("'severity' must be a non-empty string when provided.")
        normalized_severity = severity.strip().lower()
        if normalized_severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity {severity!r}. "
                f"Expected one of: {', '.join(VALID_SEVERITIES)}."
            )

    target_path = Path(alerts_path)
    if not target_path.exists():
        return {
            "status": "missing_file",
            "count": 0,
            "total_matching": 0,
            "alerts": [],
            "error": f"Alerts file not found: {target_path}",
        }

    alerts = load_alerts_jsonl(target_path)
    if normalized_severity is not None:
        filtered = [
            alert
            for alert in alerts
            if str(alert.get("severity", "")).strip().lower() == normalized_severity
        ]
    else:
        filtered = alerts

    selected = filtered[:validated_limit]
    return {
        "status": "ok",
        "count": len(selected),
        "total_matching": len(filtered),
        "alerts": selected,
    }


def get_event_details(
    event_id: str | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    limit: int = 20,
    events_path: str | Path = DEFAULT_EVENTS_PATH,
) -> dict[str, Any]:
    """Retrieve matching SecurityEvent records by event_id, source_ip, or username."""
    validated_limit = _validate_limit(limit)

    clean_event_id = event_id.strip() if isinstance(event_id, str) and event_id.strip() else None
    clean_source_ip = source_ip.strip() if isinstance(source_ip, str) and source_ip.strip() else None
    clean_username = username.strip() if isinstance(username, str) and username.strip() else None

    if not any((clean_event_id, clean_source_ip, clean_username)):
        raise ValueError(
            "Provide at least one filter: 'event_id', 'source_ip', or 'username'."
        )

    target_path = Path(events_path)
    if not target_path.exists():
        return {
            "status": "missing_file",
            "count": 0,
            "total_matching": 0,
            "events": [],
            "error": f"Security events file not found: {target_path}",
        }

    events = JSONLReader(target_path).read()
    matches: list[dict[str, Any]] = []
    for event in events:
        if clean_event_id is not None and event.event_id != clean_event_id:
            continue
        if clean_source_ip is not None and event.source_ip != clean_source_ip:
            continue
        if clean_username is not None and event.username != clean_username:
            continue
        matches.append(event.to_dict())

    selected = matches[:validated_limit]
    return {
        "status": "ok",
        "count": len(selected),
        "total_matching": len(matches),
        "events": selected,
    }


def get_investigation_report(
    alerts_path: str | Path = DEFAULT_ALERTS_PATH,
    events_path: str | Path = DEFAULT_EVENTS_PATH,
    report_path: str | Path = DEFAULT_REPORT_PATH,
) -> dict[str, Any]:
    """Retrieve the latest saved investigation report or inspect workflow status."""
    saved_report_path = Path(report_path)
    if saved_report_path.exists():
        if not saved_report_path.is_file():
            raise ValueError(f"Expected a file for report_path, got: {saved_report_path}")
        try:
            report_data = json.loads(saved_report_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Corrupted investigation report JSON at {saved_report_path}: {exc.msg}"
            ) from exc
        if not isinstance(report_data, dict):
            raise ValueError("Investigation report JSON must be an object.")
        return {
            "status": "ok",
            "source": "saved_report",
            "report": report_data,
        }

    try:
        _, workflow_state = start_investigation(
            alerts_path=alerts_path,
            events_path=events_path,
            thread_id="microsoc-mcp-report-check",
        )
    except FileNotFoundError as exc:
        return {
            "status": "missing_file",
            "source": "workflow",
            "report": None,
            "error": str(exc),
        }

    if "__interrupt__" in workflow_state:
        interrupt_items = workflow_state["__interrupt__"]
        interrupt_value = interrupt_items[0].value if interrupt_items else {}
        return {
            "status": "awaiting_human_approval",
            "source": "workflow",
            "report": None,
            "pending_approval": interrupt_value,
        }

    final_report = workflow_state.get("final_report")
    if not final_report:
        return {
            "status": "not_available",
            "source": "workflow",
            "report": None,
        }

    return {
        "status": "ok",
        "source": "workflow",
        "report": final_report,
    }


def record_simulated_response(
    action: str,
    target_ip: str | None = None,
    target_user: str | None = None,
    approved: bool = False,
    reviewer: str = "human_analyst",
    notes: str = "",
    output_path: str | Path = DEFAULT_SIMULATED_RESPONSES_PATH,
) -> dict[str, Any]:
    """Validate approval + action allowlist and append a simulated response entry."""
    if not isinstance(action, str) or not action.strip():
        return {
            "status": "rejected",
            "recorded": False,
            "reason": "'action' must be a non-empty string.",
        }

    clean_action = action.strip()
    if clean_action not in ALLOWED_SIMULATED_ACTIONS:
        _LOGGER.warning("Rejected disallowed MCP action '%s'.", clean_action)
        return {
            "status": "rejected",
            "recorded": False,
            "reason": (
                f"Action '{clean_action}' is not in ALLOWED_SIMULATED_ACTIONS: "
                f"{', '.join(ALLOWED_SIMULATED_ACTIONS)}."
            ),
        }

    if approved is not True:
        _LOGGER.warning(
            "Rejected unapproved simulated response for action '%s'.", clean_action
        )
        return {
            "status": "rejected",
            "recorded": False,
            "reason": "Human approval (approved=True) is required before recording a simulated response.",
        }

    target_path = Path(output_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": clean_action,
        "target": {
            "source_ip": target_ip.strip() if isinstance(target_ip, str) and target_ip.strip() else None,
            "username": target_user.strip() if isinstance(target_user, str) and target_user.strip() else None,
        },
        "approved": True,
        "reviewer": str(reviewer).strip() if reviewer else "human_analyst",
        "notes": str(notes).strip() if notes else "",
        "simulated": True,
    }

    with target_path.open("a", encoding="utf-8") as handle:
        handle.write(f"{json.dumps(entry, ensure_ascii=False)}\n")

    _LOGGER.info(
        "Recorded approved simulated action '%s' to %s", clean_action, target_path
    )
    return {
        "status": "recorded",
        "recorded": True,
        "output_path": str(target_path),
        "record": entry,
    }
