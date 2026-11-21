"""Auditable LLM routing with a conservative general-agent fallback."""

from __future__ import annotations

from dataclasses import dataclass
from time import perf_counter
from typing import TYPE_CHECKING

from framework.adapters.model_adapter import ModelBackend, ModelBackendError

if TYPE_CHECKING:
    from .event_log import EventLogger


ROUTER_SYSTEM = """You are a routing classifier. Given a user query, respond with ONLY the exact
name of the best specialist agent, nothing else. Available agents: {agent_list}"""


@dataclass(frozen=True)
class RouteDecision:
    agent_name: str
    confidence: float
    status: str
    raw_choice: str


class Router:
    def __init__(self, model: ModelBackend, confidence_threshold: float = 0.5, logger: EventLogger | None = None) -> None:
        if not 0 <= confidence_threshold <= 1:
            raise ValueError("confidence_threshold must be between 0 and 1")
        self.model = model
        self.confidence_threshold = confidence_threshold
        self.logger = logger

    def route(self, task: str, agent_names: list[str], task_id: str | None = None) -> RouteDecision:
        if "general" not in agent_names:
            raise ValueError("routing requires a general fallback agent")
        started = perf_counter()
        try:
            response = self.model.generate(
                task,
                system=ROUTER_SYSTEM.format(agent_list=", ".join(sorted(name for name in agent_names if name != "general"))),
                keep_alive=-1,
            )
            raw_choice = str(response.get("content", "")).strip().lower()
            try:
                confidence = float(response.get("confidence", 1.0))
            except (TypeError, ValueError):
                confidence = 0.0
            confidence = min(1.0, max(0.0, confidence))
            if raw_choice not in agent_names:
                decision = RouteDecision("general", confidence, "fallback", raw_choice)
            elif confidence < self.confidence_threshold:
                decision = RouteDecision("general", confidence, "low_confidence", raw_choice)
            else:
                decision = RouteDecision(raw_choice, confidence, "ok", raw_choice)
        except ModelBackendError as exc:
            decision = RouteDecision("general", 0.0, "fallback", f"router_error:{exc}")
        if self.logger:
            self.logger.log(
                "orchestrator",
                decision.status,
                {"raw_choice": decision.raw_choice, "chosen": decision.agent_name, "confidence": decision.confidence},
                round((perf_counter() - started) * 1000),
                task_id,
            )
        return decision

