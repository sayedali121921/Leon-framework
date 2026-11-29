"""Construct the configured runtime without embedding deployment choices in code."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from framework.adapters import ChromaRAG, ModelBackend, OllamaBackend, RAGError, RAGSource, UnavailableRAG, make_sandbox
from framework.agents import (
    Agent, CodeAuditorAgent, LogAnalystAgent, ReconAgent, ReportWriterAgent,
    ThreatIntelAgent, VulnTriageAgent,
)
from framework.agents.base_agent import ROLE_PROMPTS
from framework.config import AppConfig
from framework.orchestrator import EventLogger, Orchestrator
from framework.tools import ToolDispatcher


AGENT_CLASSES: dict[str, type[Agent]] = {
    "recon": ReconAgent,
    "log_analyst": LogAnalystAgent,
    "vuln_triage": VulnTriageAgent,
    "threat_intel": ThreatIntelAgent,
    "report_writer": ReportWriterAgent,
    "code_auditor": CodeAuditorAgent,
}


def build_orchestrator(
    config: AppConfig,
    logger: EventLogger,
    model_factory: Callable[[str], ModelBackend] | None = None,
    rag_factory: Callable[[str, Path], RAGSource] = ChromaRAG,
) -> Orchestrator:
    """Create all configured agents, strictly from config plus injected adapters."""
    config.validate()
    if model_factory is None:
        models = {
            alias: OllamaBackend(model_name, num_ctx=config.model_contexts.get(alias, 8192))
            for alias, model_name in config.models.items()
        }
    else:
        models = {alias: model_factory(model_name) for alias, model_name in config.models.items()}
    rags: dict[str, RAGSource] = {}
    for name, source in config.rag_sources.items():
        try:
            rags[name] = rag_factory(source.collection, source.path)
        except RAGError as exc:
            rags[name] = UnavailableRAG(name, str(exc))
    sandbox = make_sandbox(config.sandbox, logger)
    input_root = config.data_dir / "inputs"
    input_root.mkdir(parents=True, exist_ok=True)
    dispatcher = ToolDispatcher(sandbox, input_root)
    orchestrator = Orchestrator(
        logger=logger,
        router_model=models["orchestrator"],
        confidence_threshold=config.confidence_threshold,
        fallback_chains=config.fallback_chains,
    )
    for name, agent_config in config.agents.items():
        agent_class = AGENT_CLASSES.get(name, Agent)
        orchestrator.register(agent_class(
            name=name,
            role_prompt=ROLE_PROMPTS.get(name, ROLE_PROMPTS["general"]),
            model=models[agent_config.model],
            rag=rags.get(agent_config.rag) if agent_config.rag else None,
            sandbox=sandbox,
            allowed_tools=agent_config.tools,
            tool_dispatcher=dispatcher,
            logger=logger,
        ))
    # The general fallback is an implementation invariant, not a user-routed specialist.
    if "general" not in orchestrator.agents:
        orchestrator.register(Agent(
            name="general",
            role_prompt=ROLE_PROMPTS["general"],
            model=models["general"],
            sandbox=sandbox,
            tool_dispatcher=dispatcher,
            logger=logger,
        ))
    return orchestrator
