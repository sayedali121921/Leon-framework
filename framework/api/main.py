"""Authenticated FastAPI interface shared by all operator clients."""

import asyncio
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import UTC, datetime
import os
from pathlib import Path
import secrets
import sys
import threading
import uuid
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from time import monotonic
from typing import Any, Literal

from framework.api.approval import ApprovalGate, ApprovalUnavailable, TaskInterrupted, TaskRejected
from framework.api.task_outcomes import classify_task_outcome
from framework.orchestrator import Orchestrator, TaskStore, UnknownAgent
from framework.orchestrator.investigation import (
    create_investigation_plan,
    finalize_investigation_report,
)
from framework.orchestrator.verifier import DeterministicVerifier
from framework.tools.scope import (
    TargetScope, TargetScopeError, current_task_target_scope,
    load_target_scope, task_target_scope,
)

MAX_PENDING_STREAM_TICKETS = 10_000
MAX_TASK_REQUEST_BODY_BYTES = 1_048_576


def _validate_live_tools_platform(platform_name: str) -> str:
    if platform_name in {"nt", "win32"}:
        return "windows"
    if platform_name.startswith("linux"):
        return "linux"
    raise RuntimeError(
        "registered live tools require Windows with Kali WSL or a native Linux sandbox"
    )


class SlidingWindowRateLimiter:
    """In-memory request limiter for the single-process API deployment."""

    def __init__(self, maximum_requests: int = 60, window_seconds: int = 60, maximum_clients: int = 10_000) -> None:
        if maximum_requests < 1 or window_seconds < 1 or maximum_clients < 1:
            raise ValueError("rate-limit values and client limit must be positive")
        self.maximum_requests = maximum_requests
        self.window_seconds = window_seconds
        self.maximum_clients = maximum_clients
        self._requests: dict[str, deque[float]] = {}
        self._next_cleanup = 0.0
        self._lock = threading.Lock()

    def allow_request(self, client: str) -> bool:
        now = monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if now >= self._next_cleanup:
                stale = []
                for address, timestamps in self._requests.items():
                    while timestamps and timestamps[0] <= cutoff:
                        timestamps.popleft()
                    if not timestamps:
                        stale.append(address)
                for address in stale:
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


def _validate_target_scope(target: str) -> str:
    value = target.strip()
    if not value or len(value) > 2048:
        raise ValueError("target/scope is required and must be at most 2048 characters")
    if "*" in value or value.casefold() in {"all", "any", "anywhere", "0.0.0.0", "0.0.0.0/0", "::", "::/0"}:
        raise ValueError("wildcard or unrestricted target scopes are not allowed")
    return value


def format_task_activity_message(event: Mapping[str, Any]) -> str:
    detail = event.get("detail") if isinstance(event.get("detail"), Mapping) else {}
    explicit = detail.get("message")
    if isinstance(explicit, str) and explicit:
        return explicit
    event_type = detail.get("event")
    messages = {
        "task_queued": "Task queued.",
        "task_started": "Task started.",
        "task_completed": "Task finished.",
        "agent_started": f"{str(detail.get('agent') or 'Agent').replace('_', ' ').title()} started working.",
        "agent_completed": f"{str(detail.get('agent') or 'Agent').replace('_', ' ').title()} finished ({event.get('status', 'unknown')}).",
        "model_call_started": f"{str(detail.get('agent') or 'Agent').replace('_', ' ').title()} is analyzing the current evidence with {detail.get('model') or 'the configured model'}.",
        "model_call": f"{str(detail.get('agent') or 'Agent').replace('_', ' ').title()} finished a model response in {float(event.get('latency_ms') or 0) / 1000:.1f}s.",
        "tool_started": f"Running {str(detail.get('tool') or 'analysis tool')}.",
        "tool_completed": f"{str(detail.get('tool') or 'Analysis tool')} finished in {float(event.get('latency_ms') or 0) / 1000:.1f}s.",
        "approval_required": "This task is waiting for your approval.",
        "approval_granted": "Approval received. The task is continuing.",
        "approval_rejected": "The approval request was rejected.",
    }
    if event_type in messages:
        return messages[event_type]
    component = str(event.get("component", "activity"))
    if component.startswith("agent:"):
        return f"{component.split(':', 1)[1].replace('_', ' ').title()} is working."
    if component.startswith("router"):
        return "Selecting the best agent for this task."
    if component.startswith("tool") or "tool" in str(detail.get("event", "")):
        if event.get("status") == "error":
            tool_name = component.split(":", 1)[1] if ":" in component else "tool"
            tool_result = detail.get("result") if isinstance(detail.get("result"), Mapping) else {}
            if tool_result.get("execution_status") == "failed":
                diagnostic = str(tool_result.get("diagnostic") or "").strip()
                suffix = f": {diagnostic[:180]}" if diagnostic else ""
                return f"{tool_name.title()} did not run successfully{suffix}. The agent can continue with another tool."
            return f"{tool_name.title()} failed. Open Advanced details for the reason."
        return "A permitted analysis tool is running."
    if event.get("status") == "error":
        return "An analysis step could not be completed."
    return "Task activity recorded."


def create_app(
    orchestrator: Orchestrator,
    task_store: TaskStore,
    expected_token: str | None = None,
    rate_limit: bool = False,
    pipelines: Mapping[str, Sequence[str]] | None = None,
    task_runner: Callable[[dict[str, Any], str, Callable[..., None]], dict[str, Any]] | None = None,
    verification_scope: TargetScope | None = None,
    max_concurrent_tasks: int = 1,
    max_queued_tasks: int = 4,
):
    """Create the shared authenticated API; task_runner supports service adapters and test stubs."""
    try:
        from fastapi import Depends, FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
        from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
        from starlette.responses import FileResponse, JSONResponse
    except ImportError as exc:
        raise RuntimeError("API support requires `pip install .`") from exc

    token = expected_token or os.environ.get("CYBER_AGENT_TOKEN")
    if not token:
        raise RuntimeError("CYBER_AGENT_TOKEN must be set; tokens are never stored in source or config")
    if not 1 <= max_concurrent_tasks <= 16 or not 1 <= max_queued_tasks <= 256:
        raise ValueError("task capacity must allow 1-16 workers and 1-256 queued tasks")

    class VerificationRequest(BaseModel):
        model_config = ConfigDict(extra="forbid")
        check: Literal["port_open", "file_exists", "http_status", "flag_format"]
        parameters: dict[str, Any]

        @model_validator(mode="after")
        def validate_check_parameters(self):
            required = {
                "port_open": {"host", "port"},
                "file_exists": {"path"},
                "http_status": {"url", "expected_status"},
                "flag_format": {"value", "pattern"},
            }[self.check]
            optional = {"port_open": {"timeout"}, "http_status": {"timeout"}}.get(self.check, set())
            if not required <= self.parameters.keys() or self.parameters.keys() - required - optional:
                raise ValueError(f"verification parameters do not match {self.check!r}")
            for key in required & {"host", "path", "url", "value", "pattern"}:
                value = self.parameters[key]
                if not isinstance(value, str) or not value or len(value) > 4096:
                    raise ValueError(f"verification parameter {key!r} must be non-empty text")
            if self.check == "port_open":
                port = self.parameters["port"]
                if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                    raise ValueError("port verification requires a valid TCP port")
            if self.check == "http_status":
                status = self.parameters["expected_status"]
                if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
                    raise ValueError("HTTP verification requires a valid response status")
            if "timeout" in self.parameters:
                timeout = self.parameters["timeout"]
                if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 0.1 <= timeout <= 10:
                    raise ValueError("verification timeout must be between 0.1 and 10 seconds")
            return self

    class TaskRequest(BaseModel):
        task: str = Field(min_length=1, max_length=100_000)
        target: str = Field(min_length=1, max_length=2048)
        preset: str | None = None
        safe_mode: bool = True
        planning_mode: Literal["reactive", "adaptive"] = "reactive"
        agent: str | None = None
        pipeline: str | None = None
        agents: list[str] | None = Field(default=None, min_length=1, max_length=24)
        tools: list[str] | None = Field(default=None, max_length=32)
        verifications: list[VerificationRequest] = Field(default_factory=list, max_length=8)

        @field_validator("task")
        @classmethod
        def validate_task(cls, value: str) -> str:
            if not value.strip():
                raise ValueError("task description cannot be empty")
            return value.strip()

        @field_validator("target")
        @classmethod
        def validate_target(cls, value: str) -> str:
            return _validate_target_scope(value)

        @field_validator("preset")
        @classmethod
        def validate_preset(cls, value: str | None) -> str | None:
            if value is not None and value not in {"web", "crypto", "pwn", "forensics"}:
                raise ValueError("preset must be web, crypto, pwn, or forensics")
            return value

    app = FastAPI(title="Project Leon Framework API", version="0.2.0")

    @app.middleware("http")
    async def limit_task_request_body(request: Request, call_next):
        if request.method != "POST" or request.url.path != "/task":
            return await call_next(request)
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > MAX_TASK_REQUEST_BODY_BYTES:
                    return JSONResponse(status_code=413, content={"detail": "request body too large"})
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "invalid content-length"})
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_TASK_REQUEST_BODY_BYTES:
                return JSONResponse(status_code=413, content={"detail": "request body too large"})
            body.extend(chunk)
        request._body = bytes(body)
        return await call_next(request)

    app.state.recovery_tasks = []
    app.state.running_tasks = []
    app.state.max_concurrent_tasks = max_concurrent_tasks
    app.state.max_queued_tasks = max_queued_tasks
    app.state.task_wakeup = asyncio.Event()
    app.state.task_shutdown = asyncio.Event()
    app.state.stream_loop = None
    active_verification_scope = verification_scope or load_target_scope()
    verifier = DeterministicVerifier(
        orchestrator.state,
        active_verification_scope,
        file_roots=(task_store.database_path.parent,),
    )
    app.state.deterministic_verifier = verifier
    limiter = SlidingWindowRateLimiter() if rate_limit else None
    configured_pipelines = {name: tuple(stages) for name, stages in (pipelines or {}).items()}
    fallback_events: deque[dict[str, Any]] = deque(maxlen=10_000)
    event_lock = threading.Lock()
    stream_ticket_lock = threading.Lock()
    stream_tickets: dict[str, float] = {}
    stream_subscribers: set[asyncio.Queue[None]] = set()

    def _notify_stream_subscribers() -> None:
        for subscriber in tuple(stream_subscribers):
            if not subscriber.full():
                subscriber.put_nowait(None)

    def notify_streams() -> None:
        loop = app.state.stream_loop
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(_notify_stream_subscribers)

    def publish(task_id: str, event_type: str, raw: dict[str, Any], message: str | None = None) -> None:
        detail = {"event": event_type, "message": message or format_task_activity_message({"detail": {"event": event_type}}), **raw}
        logger = getattr(orchestrator, "logger", None)
        if logger:
            logger.log("interface", "ok", detail, task_id=task_id)
        else:
            with event_lock:
                fallback_events.append({
                    "timestamp": datetime.now(UTC).isoformat(), "component": "interface", "status": "ok",
                    "detail": detail, "task_id": task_id, "latency_ms": 0,
                    "previous_hash": "", "event_hash": str(uuid.uuid4()),
                })
        notify_streams()

    approval_gate = ApprovalGate(task_store, publish)
    app.state.approval_gate = approval_gate
    app.state.live_tools_enabled = os.environ.get("CYBER_AGENT_ENABLE_LIVE_TOOLS") == "1"
    app.state.live_tool_unavailable = {}
    if app.state.live_tools_enabled:
        live_platform = _validate_live_tools_platform(sys.platform)
        if orchestrator.state is None:
            raise RuntimeError("live tools require a durable orchestrator task-state store")
        if not active_verification_scope.allowed_cidrs:
            raise RuntimeError("live tools require a non-empty target-scope allowlist")
        from framework.tools import (
            LinuxSandboxRunner, LiveToolDispatcher, RegisteredToolExecutor,
            WSLSandboxRunner, discover_tool_registry,
        )

        discovery = discover_tool_registry(platform=live_platform)
        live_registry = discovery.available
        app.state.live_tool_unavailable = discovery.unavailable
        live_sandbox = (
            WSLSandboxRunner() if live_platform == "windows" else LinuxSandboxRunner()
        )
        live_executor = RegisteredToolExecutor(
            live_registry,
            orchestrator.state,
            execution_enabled=True,
            sandbox_runner=live_sandbox,
            target_scope=active_verification_scope,
            approval_gate=approval_gate,
        )
        live_dispatcher = LiveToolDispatcher(
            live_executor,
            live_registry,
            fallback_dispatcher=next(iter(orchestrator.agents.values())).tool_dispatcher if orchestrator.agents else None,
        )
        live_schemas = live_dispatcher.model_tool_registry(live_registry)
        recon = orchestrator.agents.get("recon")
        if recon is None:
            raise RuntimeError("live tools require a configured recon agent")
        recon.allowed_tools = tuple(dict.fromkeys((*recon.allowed_tools, *live_registry)))
        recon.tool_registry.update(live_schemas)
        recon.tool_dispatcher = live_dispatcher
        recon.role_prompt += (
            " Live-task mode is enabled: inspect the stated target using one registered tool call at a time, "
            "read each result before choosing a next action, and stop for human approval when the tool requests it. "
            "If a tool result reports execution_status=failed, treat it as a recoverable execution issue and not as "
            "evidence; do not repeat the same invocation. Continue from successful prior results and try a different "
            "compatible registered tool when one is available. Never invent credentials, flags, or results, and do "
            "not broaden the stated scope."
        )
        ctf_analyst = orchestrator.agents.get("ctf_analyst")
        if ctf_analyst is not None:
            # Challenge tasks are often routed directly to this analyst. Give it
            # only non-invasive discovery tools; exploitation tools stay with the
            # explicitly configured recon workflow and retain their approval gate.
            ctf_recon_registry = {
                name: tool for name, tool in live_registry.items()
                if tool.risk_level == "recon"
            }
            ctf_analyst.allowed_tools = tuple(dict.fromkeys((
                *ctf_analyst.allowed_tools, *ctf_recon_registry,
            )))
            ctf_analyst.tool_registry.update(live_dispatcher.model_tool_registry(ctf_recon_registry))
            ctf_analyst.tool_dispatcher = live_dispatcher
            ctf_analyst.role_prompt += (
                " Live-task mode is enabled for CTF analysis: use only the registered reconnaissance tools "
                "provided in this request to gather evidence inside the stated target scope. Start with the "
                "fixed-scope service scan; use web discovery only after an HTTP service is observed. "
                "Do not attempt credentials or exploitation, and never claim a flag without recorded output."
            )
        if discovery.unavailable:
            unavailable_summary = "; ".join(
                f"{name}: {reason}" for name, reason in sorted(discovery.unavailable.items())
            )
            recon.role_prompt += (
                " Startup tool preflight found unavailable catalog tools: " + unavailable_summary
                + ". Do not call unavailable tools; use another registered compatible tool if possible, "
                "and state when a useful approach was skipped because its prerequisite is missing."
            )
        app.state.live_tool_registry = live_registry

    if limiter:
        @app.middleware("http")
        async def apply_rate_limit(request: Request, call_next):
            client = request.client.host if request.client else "unknown"
            if not limiter.allow_request(client):
                return JSONResponse(status_code=429, content={"detail": "rate limit exceeded"})
            return await call_next(request)

    def verify_token(x_token: str | None = Header(default=None, alias="X-Token")) -> None:
        if x_token is None or not secrets.compare_digest(x_token.encode("utf-8"), token.encode("utf-8")):
            raise HTTPException(status_code=401, detail="invalid token")

    @app.post("/stream-ticket")
    def create_stream_ticket(_: None = Depends(verify_token)) -> dict[str, str]:
        """Issue a short-lived, single-use credential for browser WebSocket auth."""
        now = monotonic()
        ticket = secrets.token_urlsafe(32)
        with stream_ticket_lock:
            expired = [value for value, expires_at in stream_tickets.items() if expires_at <= now]
            for value in expired:
                del stream_tickets[value]
            if len(stream_tickets) >= MAX_PENDING_STREAM_TICKETS:
                raise HTTPException(
                    status_code=429,
                    detail="too many pending WebSocket tickets",
                    headers={"Retry-After": "1"},
                )
            stream_tickets[ticket] = now + 30
        return {"ticket": ticket}

    def default_runner(request: dict[str, Any], task_id: str, checkpoint: Callable[..., None]) -> dict[str, Any]:
        prompt = f"Target/scope: {request['target']}\nPreset: {request.get('preset') or 'general'}\n\nTask: {request['task']}"
        disable_tools = request.get("safe_mode", True)
        if request.get("planning_mode") == "adaptive":
            plan = request.get("_investigation_plan")
            if not isinstance(plan, dict):
                raise ValueError("adaptive task is missing its validated investigation plan")
            return orchestrator.dispatch_planned_task(prompt, plan, task_id, disable_tools)
        if request.get("pipeline"):
            steps = orchestrator.run_pipeline(
                prompt, configured_pipelines[request["pipeline"]], task_id, disable_tools,
                first_agent_tools=request.get("tools"),
            )
            result = {**steps[-1], "pipeline": request["pipeline"], "steps": steps}
            failed_agents = [step.get("agent", "unknown") for step in steps if step.get("status") != "ok"]
            if failed_agents:
                terminal_step = steps[-1]
                result.update({
                    "status": "error",
                    "error": "Pipeline analysis failed for: " + ", ".join(failed_agents),
                    "failure_class": (
                        terminal_step.get("failure_class") or "review_required"
                        if terminal_step.get("review_required") else "pipeline_agent_failure"
                    ),
                    "failed_agents": failed_agents,
                    "review_required": True,
                })
            elif any(step.get("review_required") for step in steps):
                result["review_required"] = True
                result.setdefault("failure_class", "review_required")
            return result
        if request.get("agents"):
            steps = orchestrator.dispatch_parallel(prompt, request["agents"], task_id, disable_tools)
            result = {**steps[-1], "parallel_agents": request["agents"], "steps": steps}
            failed_agents = [
                name for name, step in zip(request["agents"], steps, strict=True)
                if step.get("status") != "ok"
            ]
            if failed_agents:
                result.update({
                    "status": "error",
                    "error": "Parallel analysis failed for: " + ", ".join(failed_agents),
                    "failure_class": "parallel_agent_failure",
                    "failed_agents": failed_agents,
                    "review_required": True,
                })
            elif any(step.get("review_required") for step in steps):
                result["review_required"] = True
            return result
        if request.get("agent"):
            return orchestrator.dispatch_task(prompt, request["agent"], task_id, request.get("tools"), disable_tools)
        return orchestrator.dispatch_routed_task(prompt, task_id, disable_tools)

    runner = task_runner or default_runner

    def execute_task_in_scope(task_id: str, request: TaskRequest) -> None:
        task_store.update(task_id, "running")
        publish(task_id, "task_started", {"target": request.target}, "Task started.")
        request_data = request.model_dump()
        if (
            request_data.get("planning_mode") != "adaptive"
            and request_data.get("preset") == "web"
            and not any(request_data.get(key) for key in ("agent", "pipeline", "agents"))
            and "scan_triage_report" in configured_pipelines
        ):
            request_data["pipeline"] = "scan_triage_report"
        authorized_cidrs = current_task_target_scope(active_verification_scope).allowed_cidrs
        if request_data.get("planning_mode") == "adaptive":
            plan = orchestrator.create_adaptive_plan(
                request_data["task"], request_data["target"], request_data.get("preset"),
                authorized_cidrs, task_id,
            )
            request_data["_investigation_plan"] = plan
        else:
            plan_agents = set(orchestrator.agents)
            if task_runner is not None:
                plan_agents.update(agent for stages in configured_pipelines.values() for agent in stages)
            plan = create_investigation_plan(
                request_data, configured_pipelines, authorized_cidrs,
                available_agents=plan_agents,
            )
        if orchestrator.state:
            orchestrator.state.append_task_state_event(task_id, "investigation_plan_created", plan)

        def record_plan_status(
            status: str, reason: str | None = None, steps: list[dict[str, Any]] | None = None,
        ) -> None:
            if not orchestrator.state:
                return
            orchestrator.state.append_task_state_event(task_id, "investigation_plan_updated", {
                "plan_id": plan["plan_id"], "status": status, "reason": reason,
                "steps": steps or [],
            })

        try:
            result = runner(request_data, task_id, approval_gate.checkpoint)
            adaptive_plan = result.pop("_investigation_plan", None)
            if isinstance(adaptive_plan, dict):
                plan = adaptive_plan
            verification_results = []
            for check in request.verifications:
                try:
                    verified = verifier.verify_claim(
                        check.check,
                        task_id,
                        str(result.get("agent") or "verifier"),
                        str(result.get("response") or "")[:2048],
                        **check.parameters,
                    )
                    verification_results.append(asdict(verified))
                except TargetScopeError as exc:
                    rejection = {
                        "check": check.check,
                        "passed": False,
                        "expected": "target inside configured CIDR allowlist",
                        "observed": "target rejected",
                        "message": str(exc),
                    }
                    verification_results.append(rejection)
                    if orchestrator.state:
                        orchestrator.state.append_task_state_event(task_id, "verification_rejected", rejection)
                except ValueError as exc:
                    rejection = {
                        "check": check.check,
                        "passed": False,
                        "expected": "valid verification parameters",
                        "observed": "verification rejected",
                        "message": str(exc),
                    }
                    verification_results.append(rejection)
                    if orchestrator.state:
                        orchestrator.state.append_task_state_event(task_id, "verification_rejected", rejection)
            if request.verifications:
                result["verification_results"] = verification_results
                all_passed = all(item["passed"] for item in verification_results)
                result["verification_status"] = "passed" if all_passed else "failed"
                if not all_passed:
                    result["status"] = "error"
                    result["failure_class"] = "deterministic_verification_failed"
                    result["review_required"] = True
            else:
                result["verification_status"] = "not_requested"
            report = finalize_investigation_report(
                plan, result,
                orchestrator.state.list_recent_task_state_events(task_id, limit=10_000) if orchestrator.state else [],
            )
            result["investigation_report"] = report
            if report["status"] == "review_required":
                result["review_required"] = True
                result.setdefault("failure_class", "review_required")
            record_plan_status(report["status"], steps=report["steps"])
            task_events = orchestrator.state.list_recent_task_state_events(task_id, limit=10_000) if orchestrator.state else []
            result["tool_availability"] = {
                "available": sorted(getattr(app.state, "live_tool_registry", {})),
                "unavailable": dict(app.state.live_tool_unavailable),
            }
            outcome = classify_task_outcome(
                request_data, result, task_events,
                live_tools_enabled=app.state.live_tools_enabled,
                unavailable_tools=app.state.live_tool_unavailable,
            )
            result.update(outcome)
            review_required = bool(result.get("review_required"))
            failed = result.get("status") == "error" or review_required
            if review_required and result.get("status") != "error":
                result["status"] = "error"
                result.setdefault("failure_class", "review_required")
            status = "error" if failed else "completed"
            task_store.update(task_id, status, result)
            publish(task_id, "task_completed", {"status": status, **outcome}, outcome["outcome_message"])
        except TaskRejected:
            record_plan_status("rejected", "human approval was rejected")
            rejected = {
                "status": "rejected", "outcome": "blocked",
                "outcome_message": "Stopped because the requested tool was not approved.",
                "error": "human approval was rejected",
            }
            task_store.update(task_id, "rejected", rejected)
            publish(task_id, "task_rejected", {"outcome": "blocked"}, rejected["outcome_message"])
        except TaskInterrupted:
            result = {
                "status": "error",
                "outcome": "failed",
                "outcome_message": "Task interrupted during service shutdown; review is required before retrying.",
                "failure_class": "interrupted_requires_review",
                "error": "Task execution was interrupted during service shutdown and requires review.",
            }
            record_plan_status("interrupted", result["error"])
            task_store.update(task_id, "error", result)
            publish(task_id, "task_interrupted", result, result["outcome_message"])
        except TimeoutError:
            record_plan_status("timed_out", "approval timed out")
            try:
                timeout = {
                    "status": "timed_out", "outcome": "blocked",
                    "outcome_message": "Stopped because approval was not received in time.",
                    "error": "approval timed out",
                }
                task_store.update(task_id, "timed_out", timeout)
            except ValueError:
                pass
            publish(task_id, "task_timed_out", {"outcome": "blocked"}, "Stopped because approval was not received in time.")
        except UnknownAgent:
            record_plan_status("failed", "unknown agent")
            result = {
                "status": "error", "outcome": "failed",
                "outcome_message": "The selected agent is unavailable.",
                "response": "", "error": "unknown_agent",
            }
            task_store.update(task_id, "error", result)
            publish(task_id, "task_error", {"error": "unknown_agent", "outcome": "failed"}, result["outcome_message"])
        except Exception as exc:
            record_plan_status("failed", type(exc).__name__)
            logger = getattr(orchestrator, "logger", None)
            if logger:
                logger.log("api", "error", {"error_type": type(exc).__name__}, task_id=task_id)
            result = {
                "status": "error", "outcome": "failed",
                "outcome_message": "The task failed during internal processing. Open Advanced details for the error category.",
                "response": "", "error": "internal processing error",
            }
            task_store.update(task_id, "error", result)
            publish(task_id, "task_error", {
                "error_type": type(exc).__name__, "outcome": "failed",
            }, result["outcome_message"])

    def execute_task(task_id: str, request: TaskRequest) -> None:
        try:
            scope = active_verification_scope.for_task_target(request.target)
        except TargetScopeError:
            # Keep analysis tasks usable for supplied evidence while granting
            # them no network access when their target exceeds operator scope.
            scope = TargetScope()
        with task_target_scope(scope):
            execute_task_in_scope(task_id, request)

    async def task_worker() -> None:
        while not app.state.task_shutdown.is_set():
            # Clear before querying durable state so a concurrent submission is
            # either observed by the query or leaves the event set for the wait.
            app.state.task_wakeup.clear()
            record = await asyncio.to_thread(task_store.claim_next_queued_task)
            if record is None:
                await app.state.task_wakeup.wait()
                continue
            try:
                request = TaskRequest(**record["request"])
                await asyncio.to_thread(execute_task, record["task_id"], request)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                try:
                    task_store.update(record["task_id"], "error", {
                        "status": "error", "outcome": "failed",
                        "outcome_message": "The queued task could not be started. Open Advanced details for the error category.",
                        "failure_class": "task_worker_error",
                        "error": "queued task could not be processed",
                    })
                    publish(record["task_id"], "task_error", {
                        "error_type": type(exc).__name__, "outcome": "failed",
                    }, "The queued task could not be started. Open Advanced details for the error category.")
                except Exception:
                    pass

    @asynccontextmanager
    async def lifespan(_app):
        if task_runner is None:
            await asyncio.to_thread(orchestrator.prewarm_router_model)
        for record in task_store.list_interrupted_tasks():
            interrupted = {
                "status": "error",
                "failure_class": "interrupted_requires_review",
                "error": (
                    "Task execution was interrupted and was not resumed because prior actions may have side effects. "
                    "Review its activity before submitting a new task."
                ),
            }
            task_store.update(record["task_id"], "error", interrupted)
            publish(
                record["task_id"], "task_interrupted", interrupted,
                "The interrupted task was not resumed. Review its activity before continuing.",
            )
        workers = [asyncio.create_task(task_worker()) for _ in range(max_concurrent_tasks)]
        app.state.running_tasks = workers
        app.state.recovery_tasks = workers
        app.state.task_wakeup.set()
        app.state.stream_loop = asyncio.get_running_loop()
        event_logger = getattr(orchestrator, "logger", None)
        if event_logger:
            event_logger.add_listener(notify_streams)
        try:
            yield
        finally:
            app.state.task_shutdown.set()
            app.state.task_wakeup.set()
            if event_logger:
                event_logger.remove_listener(notify_streams)
            app.state.stream_loop = None
            approval_gate.interrupt_pending()
            _done, pending = await asyncio.wait(workers, timeout=10)
            if pending:
                logger = getattr(orchestrator, "logger", None)
                if logger:
                    logger.log("api", "error", {"event": "task_workers_shutdown_timeout", "workers": len(pending)})
                # Cancelling asyncio.to_thread only cancels its awaiter; the
                # model/tool thread keeps running. Drain the workers so no task
                # thread survives a successful application shutdown.
                await asyncio.gather(*pending, return_exceptions=True)

    app.router.lifespan_context = lifespan

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "cyber-agent-api"}

    @app.get("/")
    def operator_interface():
        page = Path(__file__).parents[1] / "interface" / "web" / "index.html"
        if not page.is_file():
            raise HTTPException(status_code=404, detail="operator interface is not installed")
        return FileResponse(page)

    @app.get("/assets/{asset_name}")
    def interface_asset(asset_name: str):
        if asset_name not in {"style.css", "app.js"}:
            raise HTTPException(status_code=404, detail="asset not found")
        asset = Path(__file__).parents[1] / "interface" / "web" / asset_name
        if not asset.is_file():
            raise HTTPException(status_code=404, detail="asset not found")
        return FileResponse(asset)

    @app.post("/task", status_code=202)
    async def submit_task(request: TaskRequest, _: None = Depends(verify_token)) -> dict[str, Any]:
        if app.state.live_tools_enabled and not request.safe_mode:
            try:
                active_verification_scope.for_task_target(request.target)
            except TargetScopeError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from None
        if sum(bool(value) for value in (request.agent, request.pipeline, request.agents)) > 1:
            raise HTTPException(status_code=422, detail="agent, pipeline, and parallel agents are mutually exclusive")
        if request.planning_mode == "adaptive" and any((request.agent, request.pipeline, request.agents)):
            raise HTTPException(status_code=422, detail="adaptive planning cannot be combined with a fixed agent or pipeline")
        if request.planning_mode == "adaptive" and not orchestrator.agents:
            raise HTTPException(status_code=503, detail="adaptive planning requires registered agents")
        if request.tools is not None and not (request.agent or request.pipeline):
            raise HTTPException(status_code=422, detail="tool selection requires a selected agent or pipeline")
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
            tool_agent = request.agent or configured_pipelines[request.pipeline][0]
            granted_tools = set(orchestrator.agents[tool_agent].allowed_tools)
            if len(request.tools) != len(set(request.tools)):
                raise HTTPException(status_code=422, detail="tool selection cannot contain duplicates")
            denied_tools = set(request.tools) - granted_tools
            if denied_tools:
                raise HTTPException(status_code=403, detail={"detail": "pipeline's first agent is not configured for selected tools", "tools": sorted(denied_tools)})
        admission_limit = max_concurrent_tasks + max_queued_tasks
        active_count = task_store.count_active_tasks()
        if active_count >= admission_limit:
            raise HTTPException(
                status_code=429,
                detail={"message": "task capacity reached", "active": active_count, "capacity": admission_limit},
                headers={"Retry-After": "5"},
            )
        task_id = str(uuid.uuid4())
        task_store.create(task_id, request.model_dump())
        publish(task_id, "task_queued", {"target": request.target}, "Task queued.")
        app.state.task_wakeup.set()
        return {"task_id": task_id, "status": "queued"}

    @app.get("/task/{task_id}/status")
    def task_status(task_id: str, _: None = Depends(verify_token)) -> dict[str, Any]:
        try:
            record = task_store.get_task(task_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="task not found") from None
        payload = record.get("result") or {}
        return {
            key: record[key] for key in ("task_id", "created_at", "updated_at", "status")
        } | {
            "outcome": payload.get("outcome"),
            "outcome_message": payload.get("outcome_message"),
        }

    @app.get("/task/{task_id}")
    def task_result(task_id: str, _: None = Depends(verify_token)) -> dict[str, Any]:
        try:
            return task_store.get_task(task_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="task not found") from None

    @app.post("/approve/{task_id}")
    def approve_task(task_id: str, auto_safe: bool = False, _: None = Depends(verify_token)) -> dict[str, Any]:
        try:
            checkpoint = approval_gate.resolve(task_id, "approve", auto_safe)
        except ApprovalUnavailable:
            raise HTTPException(status_code=409, detail="task is not waiting for approval") from None
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        return {"task_id": task_id, "status": "approved", "checkpoint": checkpoint}

    @app.post("/reject/{task_id}")
    def reject_task(task_id: str, _: None = Depends(verify_token)) -> dict[str, str]:
        try:
            approval_gate.resolve(task_id, "reject")
        except ApprovalUnavailable:
            raise HTTPException(status_code=409, detail="task is not waiting for approval") from None
        return {"task_id": task_id, "status": "rejected"}

    @app.get("/status")
    def status(_: None = Depends(verify_token)) -> dict[str, Any]:
        try:
            loaded_models = orchestrator.get_loaded_models()
        except Exception:
            loaded_models = [{"status": "unavailable"}]
        try:
            from framework.onboarding import read_resource_usage

            resources = asdict(read_resource_usage())
        except Exception:
            resources = {"ram_used_gb": None, "ram_total_gb": None, "vram_used_gb": None, "vram_total_gb": None, "gpu_name": None}
        active = orchestrator.get_runtime_status() if hasattr(orchestrator, "get_runtime_status") else {"active_tasks": []}
        running = []
        now = datetime.now(UTC)
        pending_approvals = approval_gate.list_pending_approvals()
        for record in task_store.list_active_tasks():
            created = datetime.fromisoformat(record["created_at"])
            running.append({
                "task_id": record["task_id"], "status": record["status"],
                "elapsed_seconds": max(0.0, (now - created).total_seconds()),
                "target": (record.get("request") or {}).get("target"),
                "approval": pending_approvals.get(record["task_id"]),
            })
        active_tasks = active.get("active_tasks", [])
        return {
            "active_agent": active_tasks[0].get("agent") if active_tasks else None,
            "active_tasks": active_tasks,
            "running_tasks": running,
            "loaded_models": loaded_models,
            "resources": resources,
            "agents": sorted(orchestrator.agents),
            "agent_tools": {name: list(agent.allowed_tools) for name, agent in sorted(orchestrator.agents.items())},
            "pipelines": sorted(configured_pipelines),
            "live_tools_enabled": app.state.live_tools_enabled,
            "live_tool_unavailable": app.state.live_tool_unavailable,
            "degraded_embeddings": os.environ.get("CYBER_AGENT_EMBEDDING_MODE") == "hash",
        }

    @app.get("/history")
    def history(last: int = 50, target: str | None = None, _: None = Depends(verify_token)) -> list[dict[str, Any]]:
        if not 1 <= last <= 1000:
            raise HTTPException(status_code=422, detail="last must be between 1 and 1000")
        result = []
        for record in task_store.list_tasks(last, target):
            request_data = record.get("request") or {}
            started = datetime.fromisoformat(record["created_at"])
            ended = datetime.fromisoformat(record["updated_at"])
            payload = record.get("result") or {}
            result.append({
                "task_id": record["task_id"], "description": request_data.get("task", ""),
                "target": request_data.get("target", ""), "preset": request_data.get("preset"),
                "status": record["status"], "result": payload.get("response", payload.get("error")),
                "outcome": payload.get("outcome", "completed" if record["status"] == "completed" else "failed"),
                "outcome_message": payload.get("outcome_message", ""),
                "created_at": record["created_at"], "time_taken_seconds": max(0.0, (ended - started).total_seconds()),
            })
        return result

    @app.get("/history/{task_id}/logs")
    def task_logs(task_id: str, _: None = Depends(verify_token)) -> dict[str, Any]:
        try:
            task_store.get_task(task_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="task not found") from None
        logger = getattr(orchestrator, "logger", None)
        if logger:
            events = logger.export_events(limit=10_000, task_id=task_id)
        else:
            with event_lock:
                events = [event for event in fallback_events if event.get("task_id") == task_id]
        state_store = getattr(orchestrator, "state", None)
        if state_store is not None and hasattr(state_store, "get_task_state"):
            state_events = state_store.get_task_state(task_id, limit=10_000)
            events.extend({
                "timestamp": event["timestamp"],
                "component": event["agent"],
                "status": event["metadata"].get("status", "ok"),
                "detail": {
                    **event["metadata"], "event": event["event_type"], "message": event["content"],
                },
                "latency_ms": 0,
                "task_id": task_id,
                "task_state_sequence": event["sequence"],
            } for event in state_events)
            events.sort(key=lambda event: event["timestamp"])
        return {"task_id": task_id, "events": [
            {**event, "message": format_task_activity_message(event), "raw": event}
            for event in events
        ]}

    @app.websocket("/stream")
    async def stream(websocket: WebSocket, task_id: str | None = None):
        supplied = websocket.query_params.get("ticket")
        now = monotonic()
        with stream_ticket_lock:
            expires_at = stream_tickets.pop(supplied, None) if supplied else None
        if expires_at is None or expires_at <= now:
            await websocket.close(code=4401, reason="authentication required")
            return
        logger = getattr(orchestrator, "logger", None)
        subscriber: asyncio.Queue[None] = asyncio.Queue(maxsize=1)
        stream_subscribers.add(subscriber)
        seen: set[str] = set()
        try:
            last_event_id, initial_events = logger.snapshot_events_for_stream(task_id) if logger else (0, [])
            await websocket.accept()
            while True:
                if logger:
                    events = initial_events
                    initial_events = []
                    if not events:
                        events = logger.export_events_after(last_event_id, limit=250, task_id=task_id)
                    for event in events:
                        await websocket.send_json({
                            "task_id": event.get("task_id"), "timestamp": event.get("timestamp"),
                            "type": event.get("detail", {}).get("event", event.get("component")),
                            "message": format_task_activity_message(event), "raw": event,
                        })
                        last_event_id = max(last_event_id, event["sequence"])
                else:
                    with event_lock:
                        events = [event for event in fallback_events if task_id is None or event.get("task_id") == task_id]
                    for event in reversed(events):
                        identifier = event.get("event_hash") or f"{event.get('timestamp')}:{event.get('task_id')}:{event.get('component')}"
                        if identifier in seen:
                            continue
                        seen.add(identifier)
                        if len(seen) > 5000:
                            seen.clear()
                            seen.add(identifier)
                        await websocket.send_json({
                            "task_id": event.get("task_id"), "timestamp": event.get("timestamp"),
                            "type": event.get("detail", {}).get("event", event.get("component")),
                            "message": format_task_activity_message(event), "raw": event,
                        })
                try:
                    await asyncio.wait_for(subscriber.get(), timeout=1.0)
                except TimeoutError:
                    continue
        except WebSocketDisconnect:
            return
        finally:
            stream_subscribers.discard(subscriber)

    return app
