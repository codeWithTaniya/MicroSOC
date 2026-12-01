"""Supervisor node that coordinates state transitions in the investigation graph."""

from typing import Any

from src.agents.state import InvestigationState
from src.utils.logger import get_logger

_LOGGER = get_logger("microsoc.agents.supervisor")
_WORKFLOW_STEPS: tuple[str, ...] = (
    "triage",
    "investigate",
    "analyze",
    "approval",
    "response",
)


def supervisor_node(state: InvestigationState) -> dict[str, Any]:
    """Choose the next workflow step based on completed stages."""
    completed = state.get("completed_steps", [])

    for step in _WORKFLOW_STEPS:
        if step not in completed:
            _LOGGER.info("Supervisor routing to next step: %s", step)
            return {"next_step": step, "status": "in_progress"}

    _LOGGER.info("Supervisor completed all workflow stages.")
    return {"next_step": "finish", "status": "completed"}


def route_from_supervisor(state: InvestigationState) -> str:
    """Return the conditional edge key selected by the supervisor node."""
    return state.get("next_step", "finish")
