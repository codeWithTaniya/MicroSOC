"""Investigation Agent node for correlating alerts with raw security events."""

from collections import Counter
from typing import Any

from src.agents.state import InvestigationState, extract_alert_identifiers
from src.mcp_tools.client import MicroSOCMCPClient
from src.utils.logger import get_logger

_LOGGER = get_logger("microsoc.agents.investigator")

_SENSITIVE_PATHS: frozenset[str] = frozenset({"/etc/passwd", "/var/log/auth.log"})
_SUSPICIOUS_PORTS: frozenset[int] = frozenset({23, 445, 3389})


def _match_reasons(
    event: dict[str, Any],
    target_event_ids: set[str],
    target_source_ips: set[str],
    target_usernames: set[str],
) -> list[str]:
    """Return observed correlation keys connecting an event to the selected alert."""
    reasons: list[str] = []
    if event.get("event_id") in target_event_ids:
        reasons.append("event_id")
    if event.get("source_ip") in target_source_ips:
        reasons.append("source_ip")
    if event.get("username") in target_usernames:
        reasons.append("username")
    return reasons


def _detect_observed_patterns(evidence: list[dict[str, Any]]) -> list[str]:
    """Identify factual suspicious patterns present in matched evidence events."""
    patterns: list[str] = []

    failed_logins = [
        ev
        for ev in evidence
        if ev.get("event_type") == "login"
        and isinstance(ev.get("details"), dict)
        and ev["details"].get("status") == "failed"
    ]
    if failed_logins:
        patterns.append(f"Observed {len(failed_logins)} failed login attempt(s).")

    high_volume_network = [
        ev
        for ev in evidence
        if ev.get("event_type") == "network"
        and isinstance(ev.get("details"), dict)
        and isinstance(ev["details"].get("bytes_transferred"), (int, float))
        and ev["details"]["bytes_transferred"] > 50000
    ]
    if high_volume_network:
        patterns.append(
            f"Observed {len(high_volume_network)} high-volume network transfer(s) (> 50000 bytes)."
        )

    suspicious_port_events = [
        ev
        for ev in evidence
        if ev.get("event_type") == "network"
        and isinstance(ev.get("details"), dict)
        and ev["details"].get("destination_port") in _SUSPICIOUS_PORTS
    ]
    if suspicious_port_events:
        ports = sorted(
            {ev["details"]["destination_port"] for ev in suspicious_port_events}
        )
        patterns.append(f"Observed traffic to sensitive port(s): {ports}.")

    sensitive_file_changes = [
        ev
        for ev in evidence
        if ev.get("event_type") == "file"
        and isinstance(ev.get("details"), dict)
        and str(ev["details"].get("action", "")).lower() in ("write", "modify", "delete")
        and (
            str(ev["details"].get("file_path", "")) in _SENSITIVE_PATHS
            or str(ev["details"].get("file_path", "")).startswith("/etc/")
        )
    ]
    if sensitive_file_changes:
        patterns.append(
            f"Observed {len(sensitive_file_changes)} modification/deletion event(s) on sensitive file(s)."
        )

    return patterns


def _fetch_events_via_mcp(
    identifiers: dict[str, list[str]],
    mcp_context: dict[str, Any],
) -> list[dict[str, Any]]:
    """Fetch matching raw events via the MCP get_event_details tool."""
    client = MicroSOCMCPClient()
    collected: dict[str, dict[str, Any]] = {}

    queries: list[dict[str, Any]] = []
    for ip in identifiers["source_ips"]:
        queries.append({"source_ip": ip, "limit": 50})
    for user in identifiers["usernames"]:
        queries.append({"username": user, "limit": 50})
    if not queries:
        for eid in identifiers["event_ids"][:10]:
            queries.append({"event_id": eid, "limit": 10})

    last_status = "skipped"
    for query in queries:
        res = client.get_event_details(**query)
        last_status = str(res.get("status", "unknown"))
        if last_status == "ok":
            for ev in res.get("events", []):
                eid = ev.get("event_id")
                if eid:
                    collected[str(eid)] = ev
        elif res.get("error"):
            mcp_context["get_event_details"] = {
                "status": last_status,
                "error": res["error"],
            }
            _LOGGER.warning("MCP get_event_details failed: %s", res["error"])
            return list(collected.values())

    mcp_context["get_event_details"] = {
        "status": last_status,
        "fetched_count": len(collected),
    }
    return list(collected.values())


def investigation_node(state: InvestigationState) -> dict[str, Any]:
    """Correlate the selected alert against raw events and gather factual evidence."""
    events = list(state.get("events", []))
    selected_alert = state.get("selected_alert")
    completed = [*state.get("completed_steps", []), "investigate"]
    mcp_context = dict(state.get("mcp_context", {}))

    if not isinstance(selected_alert, dict):
        summary = f"Investigated {len(events)} event(s) for alert 'none': no alert selected."
        _LOGGER.info(summary)
        return {
            "evidence": [],
            "investigation_findings": {
                "total_events_reviewed": len(events),
                "matched_event_count": 0,
                "match_breakdown": {},
                "observed_patterns": [],
                "involved_source_ips": [],
                "involved_usernames": [],
                "timeline_start": None,
                "timeline_end": None,
            },
            "investigation_summary": summary,
            "mcp_context": mcp_context,
            "completed_steps": completed,
        }

    identifiers = extract_alert_identifiers(selected_alert)
    if state.get("use_mcp") and not events:
        events = _fetch_events_via_mcp(identifiers, mcp_context)
    target_event_ids = set(identifiers["event_ids"])
    target_source_ips = set(identifiers["source_ips"])
    target_usernames = set(identifiers["usernames"])

    matched_evidence: list[dict[str, Any]] = []
    match_counter: Counter[str] = Counter()

    for event in events:
        if not isinstance(event, dict):
            continue
        reasons = _match_reasons(
            event,
            target_event_ids=target_event_ids,
            target_source_ips=target_source_ips,
            target_usernames=target_usernames,
        )
        if not reasons:
            continue

        for reason in reasons:
            match_counter[reason] += 1

        matched_evidence.append(
            {
                "event_id": event.get("event_id"),
                "timestamp": event.get("timestamp", ""),
                "event_type": event.get("event_type"),
                "source_ip": event.get("source_ip"),
                "username": event.get("username"),
                "severity": event.get("severity"),
                "details": dict(event.get("details", {}))
                if isinstance(event.get("details"), dict)
                else {},
                "match_reasons": reasons,
            }
        )

    matched_evidence.sort(
        key=lambda ev: (str(ev.get("timestamp", "")), str(ev.get("event_id", "")))
    )

    observed_patterns = _detect_observed_patterns(matched_evidence)
    involved_ips = sorted(
        {str(ev["source_ip"]) for ev in matched_evidence if ev.get("source_ip")}
    )
    involved_users = sorted(
        {str(ev["username"]) for ev in matched_evidence if ev.get("username")}
    )
    timeline_start = matched_evidence[0]["timestamp"] if matched_evidence else None
    timeline_end = matched_evidence[-1]["timestamp"] if matched_evidence else None

    alert_label = selected_alert.get("rule_id", "unknown")
    summary = (
        f"Investigated {len(events)} event(s) for alert '{alert_label}': "
        f"found {len(matched_evidence)} correlated event(s)."
    )
    _LOGGER.info(summary)

    return {
        "events": events,
        "evidence": matched_evidence,
        "investigation_findings": {
            "total_events_reviewed": len(events),
            "matched_event_count": len(matched_evidence),
            "match_breakdown": dict(match_counter),
            "observed_patterns": observed_patterns,
            "involved_source_ips": involved_ips,
            "involved_usernames": involved_users,
            "timeline_start": timeline_start,
            "timeline_end": timeline_end,
        },
        "investigation_summary": summary,
        "mcp_context": mcp_context,
        "completed_steps": completed,
    }
