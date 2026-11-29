"""Explicit multi-agent pipeline execution."""

from __future__ import annotations

from collections.abc import Sequence
from time import perf_counter
from typing import TYPE_CHECKING, Any

from framework.agents.base_agent import Agent
from framework.adapters.model_adapter import ModelBackend
from .memory import TaskStateStore

if TYPE_CHECKING:
    from .event_log import EventLogger
    from .router import Router


class UnknownAgent(KeyError):
    """A task requested an unregistered specialist."""


class Orchestrator:
    """Agent registry plus human-selected dispatch and sequential pipelines."""

    def __init__(self, logger: EventLogger | None = None, router_model: ModelBackend | None = None, confidence_threshold: float = 0.5) -> None:
        self.agents: dict[str, Agent] = {}
        self.logger = logger
        self._router_model = router_model
        self.confidence_threshold = confidence_threshold
        self.state = TaskStateStore(logger.database_path) if logger else None

    def register(self, agent: Agent) -> None:
        if agent.name in self.agents:
            raise ValueError(f"agent already registered: {agent.name}")
        self.agents[agent.name] = agent

    def dispatch(
        self,
        task: str,
        agent_name: str,
        task_id: str | None = None,
        allowed_tools: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        if agent_name not in self.agents:
            self._log("error", {"requested_agent": agent_name, "reason": "unknown_agent"}, task_id)
            raise UnknownAgent(agent_name)
        started = perf_counter()
        agent_task = task
        if task_id and self.state:
            prior_state = self.state.summary(task_id)
            self.state.append(task_id, "agent_started", {"agent": agent_name, "task": task})
            if prior_state:
                prior_state = prior_state.replace("--- BEGIN UNTRUSTED DATA ---", "[escaped state boundary]")
                prior_state = prior_state.replace("--- END UNTRUSTED DATA ---", "[escaped state boundary]")
                agent_task = (
                    "--- BEGIN UNTRUSTED DATA ---\nShared task state from prior steps:\n"
                    + prior_state
                    + "\n--- END UNTRUSTED DATA ---\n\nCurrent task:\n"
                    + task
                )
        result = self.agents[agent_name].run(agent_task, task_id=task_id, allowed_tools=allowed_tools)
        if task_id and self.state:
            self.state.append(task_id, "agent_result", {
                "agent": agent_name,
                "status": result.get("status"),
                "response": result.get("response", ""),
                "error": result.get("error"),
            })
        self._log(result["status"], {"requested_agent": agent_name}, task_id, started)
        return result

    def pipeline(self, task: str, agent_sequence: Sequence[str], task_id: str | None = None) -> list[dict[str, Any]]:
        if not agent_sequence:
            self._log("error", {"pipeline": [], "reason": "empty_pipeline"}, task_id)
            raise ValueError("pipeline must include at least one agent")
        unknown = set(agent_sequence) - set(self.agents)
        if unknown:
            self._log("error", {"pipeline": list(agent_sequence), "unknown_agents": sorted(unknown)}, task_id)
            raise UnknownAgent(", ".join(sorted(unknown)))
        results: list[dict[str, Any]] = []
        prior_outputs: list[str] = []
        for name in agent_sequence:
            current_task = task
            if self.state is None and prior_outputs:
                current_task = "\n\n".join(prior_outputs)
            output = self.dispatch(current_task, name, task_id=task_id)
            results.append(output)
            if output["status"] != "ok":
                break
            if self.state is None:
                prior_outputs.append(f"{output['agent']}:\n{output['response']}")
        self._log(
            results[-1]["status"] if results else "error",
            {"pipeline": list(agent_sequence), "completed_agents": [result["agent"] for result in results]},
            task_id,
        )
        return results

    def route(self, task: str, task_id: str | None = None) -> tuple[str, float, str]:
        if self._router_model is None:
            raise RuntimeError("automatic routing requires a router model")
        from .router import Router

        decision = Router(self._router_model, self.confidence_threshold, self.logger).route(task, list(self.agents), task_id)
        return decision.agent_name, decision.confidence, decision.status

    def loaded_models(self) -> list[dict[str, Any]]:
        """Expose router backend state without leaking the backend field."""
        return self._router_model.loaded_models() if self._router_model else []

    def dispatch_auto(self, task: str, task_id: str | None = None) -> dict[str, Any]:
        agent_name, confidence, route_status = self.route(task, task_id)
        if task_id and self.state:
            self.state.append(task_id, "route_decision", {
                "agent": agent_name,
                "confidence": confidence,
                "status": route_status,
            })
        result = self.dispatch(task, agent_name, task_id)
        result.update({"routed_to": agent_name, "confidence": confidence, "route_status": route_status})
        return result

    def _log(self, status: str, detail: dict[str, Any], task_id: str | None, started: float | None = None) -> None:
        if self.logger:
            latency = round((perf_counter() - started) * 1000) if started else 0
            self.logger.log("orchestrator", status, detail, latency, task_id)
