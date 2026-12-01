"""Local stdio MCP server exposing controlled MicroSOC security tools."""

from typing import Any

from mcp.server.mcpserver import MCPServer

from src.mcp_tools import tools

# In mcp 2.x, FastMCP was renamed to MCPServer with the same @server.tool() API.
mcp = MCPServer(
    name="MicroSOC",
    instructions=(
        "Safe, simulation-only MicroSOC tools for reading alerts, inspecting "
        "synthetic events, retrieving investigation reports, and logging "
        "analyst-approved simulated responses."
    ),
)


@mcp.tool()
def get_alerts(limit: int = 20, severity: str | None = None) -> dict[str, Any]:
    """Read alerts from data/processed/alerts.jsonl with optional severity filtering."""
    return tools.get_alerts(limit=limit, severity=severity)


@mcp.tool()
def get_event_details(
    event_id: str | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    """Retrieve matching synthetic security events by event_id, source_ip, or username."""
    return tools.get_event_details(
        event_id=event_id,
        source_ip=source_ip,
        username=username,
        limit=limit,
    )


@mcp.tool()
def get_investigation_report() -> dict[str, Any]:
    """Retrieve the latest saved investigation report or workflow status."""
    return tools.get_investigation_report()


@mcp.tool()
def record_simulated_response(
    action: str,
    target_ip: str | None = None,
    target_user: str | None = None,
    approved: bool = False,
    reviewer: str = "human_analyst",
    notes: str = "",
) -> dict[str, Any]:
    """Record an analyst-approved, allowlisted simulated response action."""
    return tools.record_simulated_response(
        action=action,
        target_ip=target_ip,
        target_user=target_user,
        approved=approved,
        reviewer=reviewer,
        notes=notes,
    )


def main() -> None:
    """Start the MicroSOC MCP server using stdio transport."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
