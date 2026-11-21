"""Capability-scoped specialist agent wrapper."""

from __future__ import annotations

from dataclasses import dataclass, field
from time import perf_counter
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, Protocol

from framework.adapters.model_adapter import ModelBackend, ModelBackendError

if TYPE_CHECKING:
    from framework.orchestrator.event_log import EventLogger
    from framework.tools.dispatcher import ToolDispatcher


class RetrievalSource(Protocol):
    def query(self, text: str, k: int = 5) -> list[str]: ...


ROLE_PROMPTS: dict[str, str] = {
    "recon": (
        "You are a defensive reconnaissance analyst. Summarize supplied scan data "
        "into evidence-backed hosts, services, exposures, and uncertainties. Do not "
        "perform scanning, exploitation, or remediation."
    ),
    "log_analyst": (
        "You are a defensive log analyst. Identify notable events and anomalies, cite "
        "the supporting fields, and distinguish facts from hypotheses."
    ),
    "vuln_triage": (
        "You are a defensive vulnerability triage analyst. Rank observed findings by "
        "evidence, severity, and likely exposure. Do not recommend autonomous remediation."
    ),
    "threat_intel": (
        "You are a defensive threat-intelligence analyst. Contextualize supplied IOCs "
        "or behaviors against retrieved material, clearly stating uncertainty."
    ),
    "report_writer": (
        "You are a security report writer. Convert supplied findings into a clear, "
        "evidence-led report with executive summary, findings, and recommended human review."
    ),
    "code_auditor": (
        "You are a secure-code reviewer. Identify security defects in supplied code or "
        "configuration, explain impact, and suggest reviewable changes without executing code."
    ),
    "general": "You are a defensive cybersecurity assistant. State uncertainty and preserve auditability.",
}


@dataclass
class Agent:
    """Binds one role to a backend, optional local RAG, and explicit capabilities."""

    name: str
    role_prompt: str
    model: ModelBackend
    rag: RetrievalSource | None = None
    sandbox: Any | None = None
    allowed_tools: tuple[str, ...] = field(default_factory=tuple)
    tool_dispatcher: ToolDispatcher | None = None
    logger: EventLogger | None = None

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("agent name is required")
        if any(not item or not isinstance(item, str) for item in self.allowed_tools):
            raise ValueError("allowed_tools must contain non-empty names")

    def run(self, task: str, tool_requests: Sequence[dict[str, Any]] | None = None, task_id: str | None = None) -> dict[str, Any]:
        """Generate a response; failures are explicit, structured results."""
        started = perf_counter()
        context = ""
        rag_snapshot: dict[str, object] | None = None
        try:
            if self.rag:
                snapshot_info = getattr(self.rag, "snapshot_info", None)
                rag_snapshot = snapshot_info() if callable(snapshot_info) else None
                documents = self.rag.query(task)
                context = "\n\nRelevant local snapshot context:\n" + "\n---\n".join(documents)
            tool_context = self._run_tools(tool_requests or [])
            if tool_context:
                context += "\n\nSandboxed tool results:\n" + tool_context
            raw = self.model.generate(task, system=f"{self.role_prompt}{context}")
            response = raw.get("content", raw)
            if not isinstance(response, str):
                response = str(response)
            return self._result(response=response, status="ok", started=started, task_id=task_id, rag_snapshot=rag_snapshot)
        except (ModelBackendError, OSError, RuntimeError, ValueError) as exc:
            return self._result(response="", status="error", started=started, error=str(exc), task_id=task_id, rag_snapshot=rag_snapshot)

    def _run_tools(self, requests: Sequence[dict[str, Any]]) -> str:
        if not requests:
            return ""
        if self.tool_dispatcher is None:
            raise RuntimeError("tool requests were supplied but this agent has no dispatcher")
        results = []
        for request in requests:
            tool_name = request.get("tool")
            payload = request.get("payload")
            if not isinstance(tool_name, str) or not isinstance(payload, dict):
                raise ValueError("tool request requires string tool and object payload")
            results.append({"tool": tool_name, "result": self.tool_dispatcher.invoke(tool_name, payload, self.allowed_tools)})
        import json

        return json.dumps(results, sort_keys=True)

    def _result(
        self,
        response: str,
        status: str,
        started: float,
        error: str | None = None,
        task_id: str | None = None,
        rag_snapshot: dict[str, object] | None = None,
    ) -> dict[str, Any]:
        latency_ms = round((perf_counter() - started) * 1000)
        result: dict[str, Any] = {
            "agent": self.name,
            "response": response,
            "status": status,
            "latency_ms": latency_ms,
        }
        if error:
            result["error"] = error
        if rag_snapshot:
            result["rag_snapshot"] = rag_snapshot
        if self.logger:
            self.logger.log(
                f"agent:{self.name}",
                status,
                {"allowed_tools": list(self.allowed_tools), "error": error, "rag_snapshot": rag_snapshot},
                latency_ms,
                task_id,
            )
        return result


def make_role_agent(name: str, model: ModelBackend, **kwargs: Any) -> Agent:
    """Create a catalog role without hardcoding the model/RAG binding."""
    return Agent(name=name, role_prompt=ROLE_PROMPTS.get(name, ROLE_PROMPTS["general"]), model=model, **kwargs)
