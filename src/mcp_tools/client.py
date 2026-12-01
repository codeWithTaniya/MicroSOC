"""Official MCP stdio client for calling MicroSOC MCP server tools."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import sys
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from config.settings import PROJECT_ROOT
from src.utils.logger import get_logger

_LOGGER = get_logger("microsoc.mcp_client")


def _extract_error_text(exc: BaseException) -> str:
    """Extract a concise error message from regular exceptions or ExceptionGroups."""
    if hasattr(exc, "exceptions") and getattr(exc, "exceptions"):
        nested = "; ".join(_extract_error_text(sub) for sub in exc.exceptions)
        return f"{exc}: {nested}"
    return str(exc)


class MicroSOCMCPClient:
    """Synchronous wrapper around the official MCP SDK stdio client."""

    def __init__(
        self,
        server_params: StdioServerParameters | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        """Configure stdio connection parameters for the local MicroSOC MCP server."""
        self.server_params = server_params or StdioServerParameters(
            command=sys.executable,
            args=["-m", "src.mcp_tools.server"],
            cwd=str(PROJECT_ROOT),
        )
        self.timeout_seconds = timeout_seconds

    async def _call_tool_async(
        self, tool_name: str, arguments: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Connect over stdio, initialize a ClientSession, and call one MCP tool."""
        async with stdio_client(self.server_params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                result = await session.call_tool(tool_name, arguments or {})
                return self._parse_call_result(tool_name, result)

    @staticmethod
    def _parse_call_result(tool_name: str, result: Any) -> dict[str, Any]:
        """Convert an MCP CallToolResult into a plain dictionary."""
        content_items = getattr(result, "content", None) or []
        text_parts = [
            str(getattr(item, "text", ""))
            for item in content_items
            if getattr(item, "text", None) is not None
        ]
        combined_text = "\n".join(part for part in text_parts if part).strip()

        if getattr(result, "is_error", False):
            return {
                "status": "mcp_error",
                "tool": tool_name,
                "error": combined_text or f"MCP tool '{tool_name}' returned an error.",
            }

        structured = getattr(result, "structured_content", None)
        if isinstance(structured, dict):
            return structured

        if combined_text:
            try:
                parsed = json.loads(combined_text)
                if isinstance(parsed, dict):
                    return parsed
                return {"status": "ok", "data": parsed}
            except json.JSONDecodeError:
                return {"status": "ok", "raw_text": combined_text}

        return {"status": "ok"}

    def _run_coro(self, coro: Any) -> dict[str, Any]:
        """Run an async MCP operation safely from synchronous code."""
        try:
            asyncio.get_running_loop()
            in_running_loop = True
        except RuntimeError:
            in_running_loop = False

        if not in_running_loop:
            return asyncio.run(asyncio.wait_for(coro, timeout=self.timeout_seconds))

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                lambda: asyncio.run(asyncio.wait_for(coro, timeout=self.timeout_seconds))
            )
            return future.result(timeout=self.timeout_seconds + 2.0)

    def call_tool(
        self, tool_name: str, arguments: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Call a MicroSOC MCP tool over stdio, handling connection failures safely."""
        try:
            return self._run_coro(self._call_tool_async(tool_name, arguments))
        except Exception as exc:
            message = _extract_error_text(exc)
            _LOGGER.error("MCP tool '%s' call failed: %s", tool_name, message)
            return {
                "status": "mcp_error",
                "tool": tool_name,
                "recorded": False,
                "error": message,
            }

    def get_alerts(
        self, limit: int = 20, severity: str | None = None
    ) -> dict[str, Any]:
        """Call the get_alerts MCP tool."""
        args: dict[str, Any] = {"limit": limit}
        if severity is not None:
            args["severity"] = severity
        return self.call_tool("get_alerts", args)

    def get_event_details(
        self,
        event_id: str | None = None,
        source_ip: str | None = None,
        username: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Call the get_event_details MCP tool."""
        args: dict[str, Any] = {"limit": limit}
        if event_id is not None:
            args["event_id"] = event_id
        if source_ip is not None:
            args["source_ip"] = source_ip
        if username is not None:
            args["username"] = username
        return self.call_tool("get_event_details", args)

    def get_investigation_report(self) -> dict[str, Any]:
        """Call the get_investigation_report MCP tool."""
        return self.call_tool("get_investigation_report", {})

    def record_simulated_response(
        self,
        action: str,
        target_ip: str | None = None,
        target_user: str | None = None,
        approved: bool = False,
        reviewer: str = "human_analyst",
        notes: str = "",
    ) -> dict[str, Any]:
        """Call the record_simulated_response MCP tool."""
        return self.call_tool(
            "record_simulated_response",
            {
                "action": action,
                "target_ip": target_ip,
                "target_user": target_user,
                "approved": approved,
                "reviewer": reviewer,
                "notes": notes,
            },
        )
