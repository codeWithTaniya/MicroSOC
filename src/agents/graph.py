"""LangGraph workflow builder, checkpointing, and data loader for MicroSOC."""

import json
from pathlib import Path
from typing import Any

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command

from config.settings import PROCESSED_DATA_DIR, RAW_DATA_DIR
from src.agents.nodes.analyst import threat_analysis_node
from src.agents.nodes.approval import human_approval_node
from src.agents.nodes.investigator import investigation_node
from src.agents.nodes.response import simulated_response_node
from src.agents.nodes.supervisor import route_from_supervisor, supervisor_node
from src.agents.nodes.triage import triage_node
from src.agents.state import InvestigationState, create_initial_state
from src.ingestion.reader import JSONLReader
from src.mcp_tools.client import MicroSOCMCPClient

DEFAULT_ALERTS_PATH = PROCESSED_DATA_DIR / "alerts.jsonl"
DEFAULT_EVENTS_PATH = RAW_DATA_DIR / "security_events.jsonl"
DEFAULT_THREAD_ID = "microsoc-investigation-1"


def load_alerts_jsonl(alerts_path: str | Path = DEFAULT_ALERTS_PATH) -> list[dict[str, Any]]:
    """Load JSONL alert dictionaries from disk with line-level validation."""
    target_path = Path(alerts_path)
    if not target_path.exists():
        raise FileNotFoundError(f"Alerts file not found: {target_path}")
    if not target_path.is_file():
        raise ValueError(f"Expected an alerts file path, got: {target_path}")

    alerts: list[dict[str, Any]] = []
    with target_path.open("r", encoding="utf-8") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Alerts line {line_number}: Malformed JSON ({exc.msg})."
                ) from exc
            if not isinstance(record, dict):
                raise ValueError(
                    f"Alerts line {line_number}: Expected JSON object, got {type(record).__name__}."
                )
            alerts.append(record)

    return alerts


def load_alerts_and_events(
    alerts_path: str | Path = DEFAULT_ALERTS_PATH,
    events_path: str | Path = DEFAULT_EVENTS_PATH,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load combined alerts and raw security events as dictionaries."""
    alerts = load_alerts_jsonl(alerts_path)
    raw_events = JSONLReader(events_path).read()
    events = [event.to_dict() for event in raw_events]
    return alerts, events


def build_investigation_graph(checkpointer: Any | None = None) -> Any:
    """Build and compile the multi-agent LangGraph StateGraph with checkpointing."""
    workflow = StateGraph(InvestigationState)

    workflow.add_node("supervisor", supervisor_node)
    workflow.add_node("triage", triage_node)
    workflow.add_node("investigate", investigation_node)
    workflow.add_node("analyze", threat_analysis_node)
    workflow.add_node("approval", human_approval_node)
    workflow.add_node("response", simulated_response_node)

    workflow.add_edge(START, "supervisor")
    workflow.add_conditional_edges(
        "supervisor",
        route_from_supervisor,
        {
            "triage": "triage",
            "investigate": "investigate",
            "analyze": "analyze",
            "approval": "approval",
            "response": "response",
            "finish": END,
        },
    )
    workflow.add_edge("triage", "supervisor")
    workflow.add_edge("investigate", "supervisor")
    workflow.add_edge("analyze", "supervisor")
    workflow.add_edge("approval", "supervisor")
    workflow.add_edge("response", "supervisor")

    active_checkpointer = checkpointer if checkpointer is not None else MemorySaver()
    return workflow.compile(checkpointer=active_checkpointer)


def _thread_config(thread_id: str) -> dict[str, Any]:
    """Validate thread_id and build a LangGraph configurable dict."""
    if not isinstance(thread_id, str) or not thread_id.strip():
        raise ValueError("'thread_id' must be a non-empty string.")
    return {"configurable": {"thread_id": thread_id}}


def start_investigation(
    alerts_path: str | Path | None = DEFAULT_ALERTS_PATH,
    events_path: str | Path | None = DEFAULT_EVENTS_PATH,
    thread_id: str = DEFAULT_THREAD_ID,
    graph: Any | None = None,
    use_mcp: bool = False,
) -> tuple[Any, dict[str, Any]]:
    """Start a checkpointed investigation, pausing if human approval is needed."""
    if use_mcp and alerts_path == DEFAULT_ALERTS_PATH and events_path == DEFAULT_EVENTS_PATH:
        alerts, events = [], []
    else:
        resolved_alerts = alerts_path if alerts_path is not None else DEFAULT_ALERTS_PATH
        resolved_events = events_path if events_path is not None else DEFAULT_EVENTS_PATH
        alerts, events = load_alerts_and_events(
            alerts_path=resolved_alerts,
            events_path=resolved_events,
        )

    initial_state = create_initial_state(
        alerts=alerts,
        events=events,
        use_mcp=use_mcp,
    )
    compiled_graph = graph if graph is not None else build_investigation_graph()
    result = compiled_graph.invoke(initial_state, config=_thread_config(thread_id))
    return compiled_graph, result


def resume_investigation(
    graph: Any,
    thread_id: str,
    approved: bool,
    reviewer: str = "human_analyst",
    comment: str = "",
) -> dict[str, Any]:
    """Resume a paused investigation at the human approval gate using thread_id."""
    resume_payload = {
        "approved": bool(approved),
        "reviewer": reviewer,
        "comment": comment,
    }
    return graph.invoke(
        Command(resume=resume_payload),
        config=_thread_config(thread_id),
    )


def run_investigation_workflow(
    alerts_path: str | Path | None = DEFAULT_ALERTS_PATH,
    events_path: str | Path | None = DEFAULT_EVENTS_PATH,
    thread_id: str = DEFAULT_THREAD_ID,
    approved: bool | None = None,
    use_mcp: bool = False,
) -> dict[str, Any]:
    """Run the investigation workflow and optionally supply an approval decision."""
    graph, result = start_investigation(
        alerts_path=alerts_path,
        events_path=events_path,
        thread_id=thread_id,
        use_mcp=use_mcp,
    )
    if "__interrupt__" in result and approved is not None:
        return resume_investigation(
            graph=graph,
            thread_id=thread_id,
            approved=approved,
        )
    return result


def fetch_investigation_report_via_mcp(
    client: MicroSOCMCPClient | None = None,
) -> dict[str, Any]:
    """Retrieve the latest investigation report through the local MCP server."""
    active_client = client or MicroSOCMCPClient()
    return active_client.get_investigation_report()
