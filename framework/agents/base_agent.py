"""Capability-scoped specialist agent wrapper."""

from __future__ import annotations

from dataclasses import dataclass, field
from time import perf_counter
from typing import Any, Protocol

from framework.adapters.model_adapter import ModelBackend, ModelBackendError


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

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("agent name is required")
        if any(not item or not isinstance(item, str) for item in self.allowed_tools):
            raise ValueError("allowed_tools must contain non-empty names")

    def run(self, task: str) -> dict[str, Any]:
        """Generate a response; failures are explicit, structured results."""
        started = perf_counter()
        context = ""
        try:
            if self.rag:
                documents = self.rag.query(task)
                context = "\n\nRelevant local snapshot context:\n" + "\n---\n".join(documents)
            raw = self.model.generate(task, system=f"{self.role_prompt}{context}")
            response = raw.get("content", raw)
            if not isinstance(response, str):
                response = str(response)
            return self._result(response=response, status="ok", started=started)
        except (ModelBackendError, OSError, RuntimeError, ValueError) as exc:
            return self._result(response="", status="error", started=started, error=str(exc))

    def _result(self, response: str, status: str, started: float, error: str | None = None) -> dict[str, Any]:
        result: dict[str, Any] = {
            "agent": self.name,
            "response": response,
            "status": status,
            "latency_ms": round((perf_counter() - started) * 1000),
        }
        if error:
            result["error"] = error
        return result


def make_role_agent(name: str, model: ModelBackend, **kwargs: Any) -> Agent:
    """Create a catalog role without hardcoding the model/RAG binding."""
    return Agent(name=name, role_prompt=ROLE_PROMPTS.get(name, ROLE_PROMPTS["general"]), model=model, **kwargs)

