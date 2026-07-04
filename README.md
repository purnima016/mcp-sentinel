# MCP Sentinel -- Kaggle AI Agents Capstone

An autonomous multi-agent security auditor for MCP servers. Point it at
a live MCP server and it enumerates the server's tools, probes for
missing authorization checks and input validation gaps, flags prompt
injection embedded in tool metadata, and produces a severity-ranked
Markdown report -- the kind of automated check a team should run
against its own MCP servers before a production agent ever talks to
them.

Track: **Agents for Business** (fits **Freestyle** too, if you want
more latitude in the writeup).

## Repo layout

```
target_server/   a small, intentionally-flawed MCP server (the audit target)
sentinel/        the ADK multi-agent auditor + FastAPI wrapper
.env.example     copy to .env, add your GOOGLE_API_KEY
```

## Quickstart

```bash
# terminal 1
cd target_server && pip install -r requirements.txt && python server.py

# terminal 2
cd sentinel && pip install -r requirements.txt
cp ../.env.example ../.env   # add GOOGLE_API_KEY
uvicorn api:app --reload --port 8080

# terminal 3
curl -X POST http://127.0.0.1:8080/audit \
  -H "Content-Type: application/json" \
  -d '{"target_url": "http://127.0.0.1:8765/mcp"}'
```

## Where each graded concept lives

| Concept | Where |
|---|---|
| Agent / Multi-agent system (ADK) | `sentinel/agents.py` -- `SequentialAgent` orchestrating 4 `LlmAgent`s |
| MCP Server | `target_server/server.py` (the target) + `sentinel/tools.py` (the MCP client side) |
| Security features | `sentinel/api.py` -- input validation, rate limiting; `sentinel/tools.py` -- the probes themselves |
| Deployability | `sentinel/Dockerfile` |
| Agent skills | probe functions in `sentinel/tools.py`, designed to be lifted into an Antigravity Skill (see `sentinel/README.md`) |
| Antigravity | used to build/extend this project -- see note below |

## Note on Antigravity

Antigravity's model declined to scaffold the intentionally-vulnerable
target server directly (it pattern-matched on "prompt injection" /
"unauthorized PII access" without registering that this is a local,
synthetic-data lab fixture -- the same category as DVWA, WebGoat, or
OWASP Juice Shop, standard tools for teaching security). That piece was
built directly instead, and is exactly the kind of thing worth
mentioning honestly in the writeup -- it's a live, on-the-nose example
of why tools like Sentinel matter: even well-intentioned safety systems
can't always tell a lab fixture from a real threat by pattern-matching
alone.

For the video, use Antigravity for the parts of the build that don't
trip that filter: wiring `sentinel/api.py`, the Dockerfile, extending
the probe library, or adding a new agent stage. That's genuine,
recordable Antigravity usage -- Manager view, Implementation Plan
artifact, Task List -- for the "Antigravity" grading line, without
re-fighting the same refusal.

## Suggested 5-minute video structure

1. **Problem** (30s) -- teams standing up MCP servers have no standard
   automated way to catch missing auth checks or injected tool
   descriptions before a production agent uses them.
2. **Why agents** (30s) -- recon/attack/judge/report is naturally a
   pipeline of distinct reasoning tasks; judging "is this exploitable"
   needs contextual reasoning, not just pattern matching.
3. **Architecture** (60s) -- walk the diagram above; show `agents.py`.
4. **Antigravity in action** (60s) -- screen-record extending
   `api.py` or adding a probe via Antigravity's Manager view, showing
   the Implementation Plan artifact.
5. **Demo** (90s) -- run the three-terminal quickstart live, show the
   generated report flagging all three seeded vulnerabilities.
6. **Close** (30s) -- what you'd add next (more probe types, auth on
   the /audit endpoint itself, a suggested-fix diff generator).
