"""Auditable LLM routing with a conservative general-agent fallback."""

from __future__ import annotations

from dataclasses import dataclass
import math
from time import perf_counter
from typing import TYPE_CHECKING, Mapping

from framework.adapters.model_adapter import ModelBackend, ModelBackendError
from framework.prompts import AGENT_SCHEMAS, render_prompt

if TYPE_CHECKING:
    from .event_log import EventLogger


ROUTER_SYSTEM = """You are a routing classifier. Choose the best specialist for the user query.
Return only a JSON object with this shape: {{"agent": "agent_name", "confidence": 0.0}}.
Use a confidence from 0.0 to 1.0 to report how certain the selected agent is.
Available agents and roles: {agent_list}. Use "general" when no specialist clearly fits."""

ROUTE_SCHEMA = {
    "type": "object",
    "properties": {
        "agent": {"type": "string"},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    },
    "required": ["agent", "confidence"],
    "additionalProperties": False,
}
assert ROUTE_SCHEMA == AGENT_SCHEMAS["orchestrator"]


@dataclass(frozen=True)
class RouteDecision:
    agent_name: str
    confidence: float
    status: str
    raw_choice: str


class Router:
    def __init__(self, model: ModelBackend, confidence_threshold: float = 0.6, logger: EventLogger | None = None,
                 low_confidence_agent: str | None = None) -> None:
        if not 0 <= confidence_threshold <= 1:
            raise ValueError("confidence_threshold must be between 0 and 1")
        self.model = model
        self.confidence_threshold = confidence_threshold
        self.logger = logger
        self.low_confidence_agent = low_confidence_agent

    def route(
        self,
        task: str,
        agent_names: list[str],
        task_id: str | None = None,
        agent_descriptions: Mapping[str, str] | None = None,
    ) -> RouteDecision:
        if "general" not in agent_names:
            raise ValueError("routing requires a general fallback agent")
        started = perf_counter()
        try:
            available = "; ".join(
                    f"{name}: {agent_descriptions[name][:240]}" if agent_descriptions and name in agent_descriptions else name
                    for name in sorted(name for name in agent_names if name != "general")
                )
            rendered = render_prompt("orchestrator", task=task + "\nAvailable agents: " + available)
            response = self.model.generate_structured(
                rendered.dynamic_tail,
                system=rendered.static_prefix,
                schema=ROUTE_SCHEMA,
                keep_alive=-1,
                options={"num_predict": 64, "temperature": 0},
            )
            content = response.get("content", "")
            try:
                import json

                structured = json.loads(str(content))
                if not isinstance(structured, dict):
                    raise ValueError("router response must be a JSON object")
                raw_choice = str(structured.get("agent", "")).strip().lower().strip(" \t\r\n.,:;!?`\"'")
                confidence_value = structured.get("confidence", 0.0)
            except (ValueError, TypeError):
                raw_choice = str(content).strip().lower().strip(" \t\r\n.,:;!?`\"'")
                confidence_value = response.get("confidence", 0.0)
            try:
                if isinstance(confidence_value, bool):
                    raise ValueError("confidence must be a number between 0 and 1")
                confidence = float(confidence_value)
                if not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
                    raise ValueError("confidence must be a finite number between 0 and 1")
            except (TypeError, ValueError):
                decision = RouteDecision("general", 0.0, "fallback", f"invalid_confidence:{raw_choice}")
            else:
                if raw_choice not in agent_names:
                    decision = RouteDecision("general", confidence, "fallback", raw_choice)
                elif confidence < self.confidence_threshold:
                    escalation = self.low_confidence_agent if self.low_confidence_agent in agent_names else "general"
                    decision = RouteDecision(escalation, confidence, "low_confidence", raw_choice)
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
