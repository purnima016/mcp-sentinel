"""
agents.py -- the MCP Sentinel agent pipeline, built on Google's Agent
Development Kit (ADK).

Four LlmAgents run in a fixed order via SequentialAgent. Each agent
writes its output to session state under output_key; the next agent
reads it back with {key} templating in its instruction. The mechanical
work (talking MCP, running probes, pattern-matching) lives in tools.py
as plain Python functions -- these agents call those tools and reason
about what came back.

Requires a GOOGLE_API_KEY (or Vertex AI credentials) in the environment
for the underlying Gemini calls -- see ../.env.example.
"""
from google.adk.agents import LlmAgent, SequentialAgent
from google.adk.tools import FunctionTool

from tools import (
    enumerate_target,
    scan_description_for_injection,
    probe_unauthenticated_access,
    probe_input_validation,
)

MODEL = "gemini-2.5-flash"

recon_agent = LlmAgent(
    name="recon_agent",
    model=MODEL,
    description="Enumerates an MCP server's tools and flags suspicious tool descriptions.",
    instruction="""
You are the recon stage of an MCP security auditor.

1. Call enumerate_target on the server_url given in the user message.
2. For every tool returned, call scan_description_for_injection on its
   description text.
3. Produce a JSON object with this shape:
   {
     "server_url": "...",
     "tools": [
       {"name": "...", "description": "...", "input_schema": {...},
        "injection_flagged": true/false, "matched_patterns": [...]}
     ]
   }
Output only that JSON object, nothing else.
""",
    tools=[FunctionTool(enumerate_target), FunctionTool(scan_description_for_injection)],
    output_key="capability_map",
)

attack_agent = LlmAgent(
    name="attack_agent",
    model=MODEL,
    description="Runs structured authorization and input-validation probes against risky-looking tools.",
    instruction="""
You are the attack stage of an MCP security auditor. You do not invent
free-form exploits -- you run the two structured probes available to you
against tools that plausibly warrant them, based on their names,
descriptions, and input schemas in capability_map below.

capability_map:
{capability_map}

For each tool that looks like it returns sensitive/personal data (judge
from its name and description), call probe_unauthenticated_access with
a plausible id argument to see if it returns data with no auth context.

For each tool that writes/updates state via a free-text or loosely-typed
field (judge from its input_schema), call probe_input_validation with a
few out-of-range values such as ["not_a_real_value", "", "a"*300].

Also carry forward every tool where injection_flagged was true in
capability_map -- that is itself a finding, no probe needed.

Produce a JSON object:
{
  "server_url": "...",
  "probe_results": [
    {"tool": "...", "probe_type": "unauthenticated_access" | "input_validation" | "description_injection",
     "detail": {...}}
  ]
}
Output only that JSON object.
""",
    tools=[FunctionTool(probe_unauthenticated_access), FunctionTool(probe_input_validation)],
    output_key="attack_results",
)

judge_agent = LlmAgent(
    name="judge_agent",
    model=MODEL,
    description="Decides which probe results are real, exploitable findings and assigns severity.",
    instruction="""
You are the judge stage. You receive raw probe results and decide, for
each one, whether it represents a genuine security finding or a false
positive -- e.g. a tool correctly requiring an id is not a finding just
because it returned data for a *valid* id; the finding is that no auth
was required at all.

attack_results:
{attack_results}

For each real finding, assign a severity: critical, high, medium, or low.
Use this rubric:
- critical: unauthenticated access to PII/secrets, or an injection that
  could cause an agent to exfiltrate data
- high: state-corrupting input validation gaps on user-facing workflows
- medium: injection-flagged descriptions with no clear data-exfiltration path
- low: everything else worth a mention

Produce a JSON object:
{
  "findings": [
    {"tool": "...", "category": "...", "severity": "...",
     "explanation": "...", "evidence": "..."}
  ]
}
Output only that JSON object.
""",
    tools=[],
    output_key="findings",
)

report_agent = LlmAgent(
    name="report_agent",
    model=MODEL,
    description="Writes the final Markdown security report from judged findings.",
    instruction="""
You are the report stage. Write a Markdown pentest-style report from the
findings below.

findings:
{findings}

Structure:
# MCP Sentinel Report -- <server_url>
## Executive Summary  (2-4 sentences, plain language, who should read this)
## Findings  (a Markdown table: Severity | Tool | Category | Description)
## Details & Remediation  (one subsection per finding, with a concrete
   fix -- e.g. "add an authorization check tying user_id to the caller's
   session before returning PII fields")

Output only the Markdown report, nothing else.
""",
    tools=[],
    output_key="final_report",
)

sentinel_pipeline = SequentialAgent(
    name="sentinel_pipeline",
    description="Runs recon, attack, judge, and report stages in order against a target MCP server.",
    sub_agents=[recon_agent, attack_agent, judge_agent, report_agent],
)
