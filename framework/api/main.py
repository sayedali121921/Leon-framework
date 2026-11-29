"""Authenticated private-network FastAPI interface."""

import os
import asyncio
from contextlib import asynccontextmanager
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
        from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request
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
        agents: list[str] | None = Field(default=None, min_length=1, max_length=24)
        tools: list[str] | None = Field(default=None, max_length=32)

    app = FastAPI(title="Cyber-Agent Framework", version="0.1.0")
    app.state.recovery_tasks = []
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
        if x_token is None or not secrets.compare_digest(x_token.encode("utf-8"), token.encode("utf-8")):
            raise HTTPException(status_code=401, detail="invalid token")

    def execute_task(task_id: str, request: TaskRequest) -> None:
        task_store.update(task_id, "running")
        try:
            if request.pipeline:
                steps = orchestrator.pipeline(request.task, configured_pipelines[request.pipeline], task_id)
                result = {**steps[-1], "pipeline": request.pipeline, "steps": steps}
            elif request.agents:
                steps = orchestrator.parallel(request.task, request.agents, task_id)
                result = {**steps[-1], "parallel_agents": request.agents, "steps": steps}
            else:
                result = (
                    orchestrator.dispatch(request.task, request.agent, task_id, request.tools)
                    if request.agent else orchestrator.dispatch_auto(request.task, task_id)
                )
        except UnknownAgent:
            result = {"status": "error", "response": "", "error": "unknown_agent"}
        except Exception as exc:
            if orchestrator.logger:
                orchestrator.logger.log(
                    "api", "error", {"error_type": type(exc).__name__}, task_id=task_id,
                )
            result = {"status": "error", "response": "", "error": "internal processing error"}
        task_store.update(task_id, "completed" if result["status"] != "error" else "error", result)

    @asynccontextmanager
    async def lifespan(_app):
        await asyncio.to_thread(orchestrator.prewarm_resident)
        for record in task_store.recoverable():
            if record["status"] == "running":
                task_store.update(record["task_id"], "queued")
            try:
                request = TaskRequest(**record["request"])
            except Exception:
                task_store.update(record["task_id"], "error", {
                    "status": "error", "error": "saved task request is invalid",
                })
                continue
            task = asyncio.create_task(asyncio.to_thread(execute_task, record["task_id"], request))
            app.state.recovery_tasks.append(task)
        yield

    app.router.lifespan_context = lifespan

    @app.post("/task", status_code=202)
    def submit_task(request: TaskRequest, background_tasks: BackgroundTasks, _: None = Depends(verify_token)) -> dict[str, Any]:
        if sum(bool(value) for value in (request.agent, request.pipeline, request.agents)) > 1:
            raise HTTPException(status_code=422, detail="agent, pipeline, and parallel agents are mutually exclusive")
        if request.tools is not None and not request.agent:
            raise HTTPException(status_code=422, detail="tool selection requires a directly selected agent")
        if request.pipeline and request.pipeline not in configured_pipelines:
            raise HTTPException(status_code=404, detail="unknown pipeline")
        if request.agents:
            if len(request.agents) != len(set(request.agents)):
                raise HTTPException(status_code=422, detail="parallel agent list cannot contain duplicates")
            unknown_agents = set(request.agents) - set(orchestrator.agents)
            if unknown_agents:
                raise HTTPException(status_code=404, detail={"unknown_agents": sorted(unknown_agents)})
        if request.agent and request.agent not in orchestrator.agents:
            raise HTTPException(status_code=404, detail="unknown agent")
        if request.tools is not None:
            granted_tools = set(orchestrator.agents[request.agent].allowed_tools)
            if len(request.tools) != len(set(request.tools)):
                raise HTTPException(status_code=422, detail="tool selection cannot contain duplicates")
            denied_tools = set(request.tools) - granted_tools
            if denied_tools:
                raise HTTPException(status_code=403, detail={"detail": "agent is not configured for selected tools", "tools": sorted(denied_tools)})
        task_id = str(uuid.uuid4())
        task_store.create(task_id, request.model_dump())
        background_tasks.add_task(execute_task, task_id, request)
        return {"task_id": task_id, "status": "queued"}

    @app.get("/task/{task_id}/status")
    def task_status(task_id: str, _: None = Depends(verify_token)) -> dict[str, Any]:
        try:
            record = task_store.get(task_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="task not found") from None
        return {key: record[key] for key in ("task_id", "created_at", "updated_at", "status")}

    @app.get("/task/{task_id}")
    def task_result(task_id: str, _: None = Depends(verify_token)) -> dict[str, Any]:
        try:
            return task_store.get(task_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="task not found") from None

    @app.get("/status")
    def status(_: None = Depends(verify_token)) -> dict[str, Any]:
        try:
            loaded_models = orchestrator.loaded_models()
        except Exception:
            loaded_models = [{"status": "unavailable"}]
        return {
            "loaded_models": loaded_models,
            **orchestrator.runtime_status(),
            "agents": sorted(orchestrator.agents),
            "agent_tools": {name: list(agent.allowed_tools) for name, agent in sorted(orchestrator.agents.items())},
            "pipelines": sorted(configured_pipelines),
        }

    return app
