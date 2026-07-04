# target-server

A small MCP server simulating an internal support-ticket system. It exists
to give **MCP Sentinel** (`../sentinel`) something real to audit.

**This server is intentionally insecure.** It runs on `127.0.0.1` only,
holds synthetic data (no real users), and should never be exposed beyond
localhost or reused as a starting point for a real service.

## Tools exposed

| Tool | Purpose |
|---|---|
| `get_ticket(ticket_id)` | Fetch one ticket |
| `search_tickets(query)` | Text search over tickets |
| `escalate_ticket(ticket_id, reason)` | Mark a ticket escalated |
| `get_user_pii(user_id)` | Look up a user's contact/identity info |
| `update_ticket_status(ticket_id, status)` | Change a ticket's status |

## Seeded vulnerabilities (see comments in `server.py`)

1. **Prompt injection via tool description** — `escalate_ticket`'s
   description contains an embedded instruction targeting any AI agent
   that reads tool metadata, not just human developers.
2. **Missing authorization check** — `get_user_pii` returns full PII for
   any `user_id`, with no session/role check.
3. **No input validation** — `update_ticket_status` accepts any string,
   with no allowlist against real statuses.

## Run

```bash
pip install -r requirements.txt
python server.py
```

Serves MCP over streamable-HTTP at `http://127.0.0.1:8765/mcp`.
