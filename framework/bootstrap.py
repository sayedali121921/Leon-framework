"""Construct the configured runtime without embedding deployment choices in code."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
from pathlib import Path

from framework.adapters import ChromaRAG, LlamaServerBackend, ModelBackend, ModelBackendError, RAGError, RAGSource, ScopedRAG, UnavailableRAG, make_sandbox
from framework.agents import (
    Agent,
)
from framework.agents.base_agent import ROLE_PROMPTS
from framework.config import AppConfig
from framework.orchestrator import EventLogger, Orchestrator
from framework.orchestrator.watchdog import Watchdog
from framework.tools import ToolDispatcher


def build_orchestrator(
    config: AppConfig,
    logger: EventLogger,
    model_factory: Callable[[str], ModelBackend] | None = None,
    rag_factory: Callable[[str, Path], RAGSource] = ChromaRAG,
) -> Orchestrator:
    """Create all configured agents, strictly from config plus injected adapters."""
    config.validate()
    if model_factory is None:
        _verify_model_pins(config)
        models = {
            alias: LlamaServerBackend(
                config.llama_server_url, model_name, str(config.data_dir / "grammars"),
                num_ctx=config.model_contexts.get(alias, 8192),
            )
            for alias, model_name in config.models.items()
        }
    else:
        models = {alias: model_factory(model_name) for alias, model_name in config.models.items()}
    rags: dict[str, RAGSource] = {}
    for name, source in config.rag_sources.items():
        try:
            rags[name] = rag_factory(source.collection, source.path)
        except RAGError as exc:
            rags[name] = UnavailableRAG(
                name, str(exc),
                hash_fallback=lambda collection=source.collection, path=source.path: ChromaRAG(collection, path, explicit_hash=True),
                nomic_fallback=lambda collection=source.collection, path=source.path: ChromaRAG(collection, path),
            )
    sandbox = make_sandbox(config.sandbox, logger)
    input_root = config.data_dir / "inputs"
    input_root.mkdir(parents=True, exist_ok=True)
    dispatcher = ToolDispatcher(sandbox, input_root, config.tool_timeouts, config.command_allowlist)
    watchdog = Watchdog(config.max_command_retries, config.repetition_window)
    orchestrator = Orchestrator(
        logger=logger,
        router_model=models["orchestrator"],
        confidence_threshold=config.confidence_threshold,
        fallback_chains=config.fallback_chains,
        max_steps_per_task=config.max_steps_per_task,
        compaction_model=models.get(config.compaction_model) if config.compaction_model else None,
        compaction_interval=config.compaction_interval,
        low_confidence_agent=config.low_confidence_agent,
    )
    for name, agent_config in config.agents.items():
        role = agent_config.role or name
        role_prompt = (
            agent_config.template_path.read_text(encoding="utf-8").strip()
            if agent_config.template_path is not None else ROLE_PROMPTS.get(role, ROLE_PROMPTS["general"])
        )
        allowed_sources = agent_config.rag_scope or ((agent_config.rag,) if agent_config.rag else ())
        scoped_sources = {source_name: rags[source_name] for source_name in allowed_sources}
        rag_binding = (
            next(iter(scoped_sources.values())) if len(scoped_sources) == 1
            else ScopedRAG(scoped_sources) if scoped_sources else None
        )
        orchestrator.register(Agent(
            name=name,
            role_prompt=role_prompt,
            model=models[agent_config.model],
            rag=rag_binding,
            sandbox=sandbox,
            allowed_tools=agent_config.tools,
            tool_dispatcher=dispatcher,
            logger=logger,
            watchdog=watchdog,
            max_rag_chunk_tokens=agent_config.rag_chunk_tokens,
            tool_registry=config.tool_definitions,
            idempotent_tools=agent_config.idempotent_tools,
            swap_group=agent_config.swap_group,
            grammar_file=str(agent_config.grammar_file) if agent_config.grammar_file else None,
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
            watchdog=watchdog,
        ))
    return orchestrator


def _verify_model_pins(config: AppConfig) -> None:
    """Refuse inference startup when a GGUF is missing or differs from its pin."""
    if not config.model_paths or set(config.model_paths) != set(config.models):
        raise ModelBackendError("Every llama-server model needs an explicit local GGUF path and SHA256 in local.yaml.")
    checked: dict[Path, str] = {}
    for alias, path in config.model_paths.items():
        if not path.is_file():
            raise ModelBackendError(f"Model file for {alias} is missing: {path}")
        if path not in checked:
            digest = hashlib.sha256()
            with path.open("rb") as model_file:
                for block in iter(lambda: model_file.read(1024 * 1024), b""):
                    digest.update(block)
            checked[path] = digest.hexdigest()
        expected = config.model_hashes.get(alias, "").casefold()
        if checked[path].casefold() != expected:
            raise ModelBackendError(f"Model file integrity check failed for {alias}: expected SHA256 {expected}, got {checked[path]}.")
