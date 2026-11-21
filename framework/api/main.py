"""Authenticated private-network FastAPI interface."""

from __future__ import annotations

import os
import secrets
import uuid
from typing import Annotated, Any

from framework.orchestrator import Orchestrator, TaskStore, UnknownAgent


def create_app(orchestrator: Orchestrator, task_store: TaskStore, expected_token: str | None = None):
    """Create an API that requires an environment-supplied static token in v1."""
    try:
        from fastapi import FastAPI, Header, HTTPException
        from pydantic import BaseModel, Field
    except ImportError as exc:
        raise RuntimeError("API support requires `pip install .`") from exc

    token = expected_token or os.environ.get("CYBER_AGENT_TOKEN")
    if not token:
        raise RuntimeError("CYBER_AGENT_TOKEN must be set; tokens are never stored in source or config")

    class TaskRequest(BaseModel):
        task: str = Field(min_length=1, max_length=100_000)
        agent: str | None = None

    app = FastAPI(title="Cyber-Agent Framework", version="0.1.0")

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
            result = orchestrator.dispatch(request.task, request.agent, task_id) if request.agent else orchestrator.dispatch_auto(request.task, task_id)
        except UnknownAgent:
            task_store.update(task_id, "error", {"status": "error", "error": "unknown_agent"})
            raise HTTPException(status_code=404, detail="unknown agent") from None
        except Exception as exc:
            result = {"status": "error", "response": "", "error": str(exc)}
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
        return {"loaded_models": loaded_models, "agents": sorted(orchestrator.agents)}

    return app

