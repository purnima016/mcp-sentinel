"""
api.py -- FastAPI wrapper around the Sentinel ADK pipeline.

Security features (course concept: "Security features"):
  - Pydantic validates the incoming URL is well-formed http(s) before
    anything touches it.
  - A simple in-memory sliding-window rate limiter caps requests per
    client IP, so the audit endpoint (which itself makes outbound
    network calls) can't be used to hammer arbitrary hosts.
  - CORS is left closed by default -- no origins are allowed until you
    explicitly add your frontend's origin.

Run with:  uvicorn api:app --reload --port 8080
Requires GOOGLE_API_KEY in the environment (see ../.env.example).
"""
import time
import uuid
from collections import defaultdict, deque

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, HttpUrl
from google.adk.runners import InMemoryRunner
from google.genai import types

from agents import sentinel_pipeline

APP_NAME = "mcp-sentinel"
RATE_LIMIT_REQUESTS = 5
RATE_LIMIT_WINDOW_SECONDS = 60

app = FastAPI(title="MCP Sentinel", version="0.1.0")
_runner = InMemoryRunner(agent=sentinel_pipeline, app_name=APP_NAME)

# client_ip -> deque[timestamp]
_request_log: dict[str, deque] = defaultdict(deque)


def _check_rate_limit(client_ip: str) -> None:
    now = time.monotonic()
    log = _request_log[client_ip]
    while log and now - log[0] > RATE_LIMIT_WINDOW_SECONDS:
        log.popleft()
    if len(log) >= RATE_LIMIT_REQUESTS:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit: {RATE_LIMIT_REQUESTS} audits per {RATE_LIMIT_WINDOW_SECONDS}s per client.",
        )
    log.append(now)


class AuditRequest(BaseModel):
    target_url: HttpUrl  # pydantic rejects anything that isn't a well-formed URL


class AuditResponse(BaseModel):
    server_url: str
    report_markdown: str


@app.post("/audit", response_model=AuditResponse)
async def audit(req: AuditRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    _check_rate_limit(client_ip)

    user_id = "sentinel-api"
    session_id = str(uuid.uuid4())
    await _runner.session_service.create_session(
        app_name=APP_NAME, user_id=user_id, session_id=session_id
    )

    message = types.Content(
        role="user",
        parts=[types.Part(text=f"Audit this MCP server: {req.target_url}")],
    )

    async for _event in _runner.run_async(
        user_id=user_id, session_id=session_id, new_message=message
    ):
        pass  # pipeline writes to session state via output_key; we read it after

    session = await _runner.session_service.get_session(
        app_name=APP_NAME, user_id=user_id, session_id=session_id
    )
    report = session.state.get("final_report", "*(pipeline produced no report)*")

    return AuditResponse(server_url=str(req.target_url), report_markdown=report)


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
