"""Authenticated private-network FastAPI interface."""

import os
import secrets
import threading
import uuid
from collections import deque
from collections.abc import Mapping, Sequence
from time import monotonic
from typing import Annotated, Any

from framework.orchestrator import Orchestrator, TaskStore, UnknownAgent


class SlidingWindowRateLimiter:
    """In-memory request limiter for the single-process v1 API deployment."""

    def __init__(self, maximum_requests: int = 60, window_seconds: int = 60, maximum_clients: int = 10_000) -> None:
        if maximum_requests < 1 or window_seconds < 1 or maximum_clients < 1:
            raise ValueError("rate-limit values and client limit must be positive")
        self.maximum_requests = maximum_requests
        self.window_seconds = window_seconds
        self.maximum_clients = maximum_clients
        self._requests: dict[str, deque[float]] = {}
        self._next_cleanup = 0.0
        self._lock = threading.Lock()

    def allow(self, client: str) -> bool:
        now = monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if now >= self._next_cleanup:
                stale_clients = []
                for address, timestamps in self._requests.items():
                    while timestamps and timestamps[0] <= cutoff:
                        timestamps.popleft()
                    if not timestamps:
                        stale_clients.append(address)
                for address in stale_clients:
                    del self._requests[address]
                self._next_cleanup = now + self.window_seconds
            requests = self._requests.get(client)
            if requests is None:
                if len(self._requests) >= self.maximum_clients:
                    return False
                requests = self._requests[client] = deque()
            while requests and requests[0] <= cutoff:
                requests.popleft()
            if len(requests) >= self.maximum_requests:
                return False
            requests.append(now)
            return True


def create_app(
    orchestrator: Orchestrator,
    task_store: TaskStore,
    expected_token: str | None = None,
    rate_limit: bool = False,
    pipelines: Mapping[str, Sequence[str]] | None = None,
):
    """Create an API that requires an environment-supplied static token in v1."""
    try:
        from fastapi import FastAPI, Header, HTTPException, Request
        from pydantic import BaseModel, Field
        from starlette.responses import JSONResponse
    except ImportError as exc:
        raise RuntimeError("API support requires `pip install .`") from exc

    token = expected_token or os.environ.get("CYBER_AGENT_TOKEN")
    if not token:
        raise RuntimeError("CYBER_AGENT_TOKEN must be set; tokens are never stored in source or config")

    class TaskRequest(BaseModel):
        task: str = Field(min_length=1, max_length=100_000)
        agent: str | None = None
        pipeline: str | None = None

    app = FastAPI(title="Cyber-Agent Framework", version="0.1.0")
    limiter = SlidingWindowRateLimiter() if rate_limit else None
    configured_pipelines = {name: tuple(stages) for name, stages in (pipelines or {}).items()}

    if limiter:
        @app.middleware("http")
        async def apply_rate_limit(request: Request, call_next):
            client = request.client.host if request.client else "unknown"
            if not limiter.allow(client):
                return JSONResponse(status_code=429, content={"detail": "rate limit exceeded"})
            return await call_next(request)

    def verify_token(x_token: Annotated[str | None, Header()] = None) -> None:
        if x_token is None or not secrets.compare_digest(x_token, token):
            raise HTTPException(status_code=401, detail="invalid token")

    @app.post("/task")
    def submit_task(request: TaskRequest, x_token: Annotated[str | None, Header()] = None) -> dict[str, Any]:
        verify_token(x_token)
        task_id = str(uuid.uuid4())
        task_store.create(task_id)
        task_store.update(task_id, "running")
        try:
            if request.agent and request.pipeline:
                raise HTTPException(status_code=422, detail="agent and pipeline cannot be requested together")
            if request.pipeline:
                stages = configured_pipelines.get(request.pipeline)
                if stages is None:
                    raise HTTPException(status_code=404, detail="unknown pipeline")
                steps = orchestrator.pipeline(request.task, stages, task_id)
                result = {**steps[-1], "pipeline": request.pipeline, "steps": steps}
            else:
                result = orchestrator.dispatch(request.task, request.agent, task_id) if request.agent else orchestrator.dispatch_auto(request.task, task_id)
        except UnknownAgent:
            task_store.update(task_id, "error", {"status": "error", "error": "unknown_agent"})
            raise HTTPException(status_code=404, detail="unknown agent") from None
        except HTTPException:
            task_store.update(task_id, "error", {"status": "error", "error": "invalid_request"})
            raise
        except Exception as exc:
            if orchestrator.logger:
                orchestrator.logger.log(
                    "api",
                    "error",
                    {"error_type": type(exc).__name__, "detail": str(exc)},
                    task_id=task_id,
                )
            result = {"status": "error", "response": "", "error": "internal processing error"}
        task_store.update(task_id, "completed" if result["status"] != "error" else "error", result)
        return {"task_id": task_id, **result}

    @app.get("/task/{task_id}/status")
    def task_status(task_id: str, x_token: Annotated[str | None, Header()] = None) -> dict[str, Any]:
        verify_token(x_token)
        try:
            record = task_store.get(task_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="task not found") from None
        return {key: record[key] for key in ("task_id", "created_at", "updated_at", "status")}

    @app.get("/task/{task_id}")
    def task_result(task_id: str, x_token: Annotated[str | None, Header()] = None) -> dict[str, Any]:
        verify_token(x_token)
        try:
            return task_store.get(task_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="task not found") from None

    @app.get("/status")
    def status(x_token: Annotated[str | None, Header()] = None) -> dict[str, Any]:
        verify_token(x_token)
        try:
            loaded_models = orchestrator._router_model.loaded_models() if orchestrator._router_model else []
        except Exception as exc:
            loaded_models = [{"status": "unavailable", "detail": str(exc)}]
        return {
            "loaded_models": loaded_models,
            "agents": sorted(orchestrator.agents),
            "pipelines": sorted(configured_pipelines),
        }

    return app
