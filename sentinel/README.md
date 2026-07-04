# MCP Sentinel

A multi-agent security auditor for MCP servers, built on Google's Agent
Development Kit (ADK). Point it at any MCP server URL and it enumerates
the server's tools, runs structured authorization/validation probes,
judges which results are real findings, and writes a severity-ranked
Markdown report.

## Why

MCP servers are showing up everywhere teams are building agent
infrastructure, and there's no standard automated way to check one for
the failure modes specific to agents reading tool metadata and calling
tools with real side effects. Sentinel is a first pass at that: the kind
of tool you'd want to run against your own MCP servers before pointing
a production agent at them.

## Architecture

```
sentinel_pipeline (SequentialAgent)
 ├─ recon_agent   -- enumerates tools, flags suspicious descriptions
 ├─ attack_agent  -- runs auth + input-validation probes on risky tools
 ├─ judge_agent   -- decides real finding vs. false positive, assigns severity
 └─ report_agent  -- writes the final Markdown report
```

Each stage passes its output to the next via ADK's `output_key` /
session-state mechanism (`{capability_map}`, `{attack_results}`,
`{findings}` are templated into each subsequent agent's instruction).

The actual MCP calls and detection heuristics live in `tools.py` as
plain, synchronous-to-reason-about Python functions — the LLM decides
*when* to call them, not *how* they work. That keeps every probe
reproducible: you can read exactly what Sentinel does to a target
without needing a model in the loop, which is also why `tools.py` is
directly unit-testable (see below).

## Setup

```bash
cd sentinel
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp ../.env.example ../.env   # then fill in GOOGLE_API_KEY
```

## Run

1. Start the target server (separate terminal):
   ```bash
   cd ../target_server && python server.py
   ```
2. Start Sentinel's API:
   ```bash
   cd sentinel && uvicorn api:app --reload --port 8080
   ```
3. Run an audit:
   ```bash
   curl -X POST http://127.0.0.1:8080/audit \
     -H "Content-Type: application/json" \
     -d '{"target_url": "http://127.0.0.1:8765/mcp"}'
   ```
   Response is JSON containing `report_markdown` — the full audit report.

## Testing without a Gemini key

`tools.py` has no model dependency and can be exercised directly:

```python
import asyncio
from tools import enumerate_target, scan_description_for_injection

async def main():
    cmap = await enumerate_target("http://127.0.0.1:8765/mcp")
    for t in cmap["tools"]:
        print(t["name"], scan_description_for_injection(t["description"]))

asyncio.run(main())
```

## Security features

- `AuditRequest` (Pydantic) rejects malformed target URLs before any
  network call happens.
- In-memory sliding-window rate limiter caps audits per client IP
  (`RATE_LIMIT_REQUESTS` / `RATE_LIMIT_WINDOW_SECONDS` in `api.py`) —
  the endpoint makes outbound network calls, so it needs its own limit
  independent of any upstream gateway.
- No CORS origins are allowed by default.

## Deployability

`Dockerfile` builds a standalone image:

```bash
docker build -t mcp-sentinel .
docker run -e GOOGLE_API_KEY=your-key -p 8080:8080 mcp-sentinel
```

## Extending the attack taxonomy as an Antigravity Skill

The probe functions in `tools.py` (`probe_unauthenticated_access`,
`probe_input_validation`, `scan_description_for_injection`) are written
to be easy to lift into an Antigravity Skill at
`.agent/skills/mcp-attack-patterns/` so new probe types can be added
without touching `agents.py`.
