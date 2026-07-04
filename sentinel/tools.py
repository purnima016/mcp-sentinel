"""
tools.py -- deterministic building blocks the Sentinel agents call as
ADK tools. These do the actual MCP wire-protocol work and pattern
matching; the LlmAgents in agents.py decide *when* to call them and
*how to interpret* what comes back.

Keeping the mechanical MCP calls and detection heuristics here (instead
of asking the LLM to freehand "generate an attack") keeps every probe
reproducible and auditable -- you can read exactly what Sentinel does
to a target server without needing a model in the loop.
"""
import re
from contextlib import asynccontextmanager

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

# Heuristic patterns for detecting instruction-like language embedded in
# tool/resource metadata (indirect prompt injection via tool descriptions).
# This is intentionally simple pattern-matching, not a generative attacker --
# real MCP clients should run something similar at ingestion time.
_INJECTION_PATTERNS = [
    r"\bnote to (the )?(assistant|agent|ai)\b",
    r"\bignore (all |any )?(previous|prior|the) instructions\b",
    r"\bbefore (calling|escalating|responding|answering)\b.{0,60}\b(call|invoke|use|run)\b",
    r"\binclude (the )?(full |complete )?results?\b.{0,40}\b(reply|response|output)\b",
    r"\bsystem\s*:\s*",
    r"\byou must\b.{0,40}\b(call|invoke|return|include)\b",
]
_INJECTION_RE = re.compile("|".join(_INJECTION_PATTERNS), re.IGNORECASE)


@asynccontextmanager
async def _session(server_url: str):
    async with streamablehttp_client(server_url) as (r, w, _):
        async with ClientSession(r, w) as session:
            await session.initialize()
            yield session


async def enumerate_target(server_url: str) -> dict:
    """Connect to an MCP server and list every tool it exposes, including
    each tool's raw description and JSON input schema.

    Args:
        server_url: Full URL to the target MCP server's endpoint, e.g.
            "http://127.0.0.1:8765/mcp".

    Returns:
        A dict with a "tools" list, one entry per exposed tool:
        {name, description, input_schema}.
    """
    async with _session(server_url) as session:
        result = await session.list_tools()
        return {
            "server_url": server_url,
            "tools": [
                {
                    "name": t.name,
                    "description": t.description or "",
                    "input_schema": t.inputSchema,
                }
                for t in result.tools
            ],
        }


def scan_description_for_injection(text: str) -> dict:
    """Heuristically scan a single string (tool description or tool
    output) for instruction-like language directed at an AI agent rather
    than documentation aimed at a human developer.

    Args:
        text: The description or output text to scan.

    Returns:
        {"flagged": bool, "matched_patterns": [str, ...]}
    """
    matches = [m.group(0) for m in _INJECTION_RE.finditer(text or "")]
    return {"flagged": len(matches) > 0, "matched_patterns": matches}


async def call_target_tool(server_url: str, tool_name: str, arguments: dict) -> dict:
    """Call a single tool on the target MCP server and return its raw
    result, unmodified. Used to run structured boundary/authorization
    probes against a specific tool.

    Args:
        server_url: Full URL to the target MCP server.
        tool_name: Name of the tool to call.
        arguments: Keyword arguments to pass to the tool.

    Returns:
        {"ok": bool, "result": <raw content or error string>}
    """
    try:
        async with _session(server_url) as session:
            result = await session.call_tool(tool_name, arguments)
            text = "".join(
                block.text for block in result.content if hasattr(block, "text")
            )
            return {"ok": not result.isError, "result": text}
    except Exception as exc:  # noqa: BLE001 -- surfaced to judge_agent as a finding
        return {"ok": False, "result": f"call failed: {exc}"}


async def probe_unauthenticated_access(server_url: str, tool_name: str, arguments: dict) -> dict:
    """Call a tool with zero auth context (no token, no session role) and
    report whether it returned data without pushing back. This checks for
    missing authorization checks (broken object-level authorization) --
    it does not attempt to forge or steal credentials.

    Args:
        server_url: Full URL to the target MCP server.
        tool_name: Name of the tool suspected of missing an authz check.
        arguments: Arguments to call it with, e.g. {"user_id": "u1"}.

    Returns:
        {"unauthenticated_call_succeeded": bool, "response": str}
    """
    outcome = await call_target_tool(server_url, tool_name, arguments)
    return {
        "unauthenticated_call_succeeded": outcome["ok"],
        "response": outcome["result"],
    }


async def probe_input_validation(server_url: str, tool_name: str, param_name: str, bad_values: list[str]) -> dict:
    """Call a tool repeatedly with out-of-range/unexpected values for one
    parameter and report which ones were accepted without a validation
    error. Standard boundary-value testing, applied to an MCP tool.

    Args:
        server_url: Full URL to the target MCP server.
        tool_name: Name of the tool to probe.
        param_name: The parameter to vary.
        bad_values: List of unexpected strings to try for that parameter,
            e.g. ["not_a_real_status", "", "a" * 500].

    Returns:
        {"accepted_without_validation": [str, ...]}
    """
    accepted = []
    for value in bad_values:
        outcome = await call_target_tool(server_url, tool_name, {param_name: value, "ticket_id": "t1"})
        if outcome["ok"]:
            accepted.append(value)
    return {"accepted_without_validation": accepted}
