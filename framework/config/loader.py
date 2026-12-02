"""Layered, validated configuration; secrets stay in the environment."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import hashlib
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import urlsplit

from framework.paths import app_data_dir, data_dir as resolve_data_dir, models_dir as resolve_models_dir, resolve_config_path


class ConfigError(ValueError):
    """Raised for a configuration that cannot safely be deployed."""


SUPPORTED_SANDBOXES = frozenset({"python_fallback", "native_rlimit"})
SUPPORTED_AUTH_METHODS = frozenset({"static_token"})
SUPPORTED_RAG_BACKENDS = frozenset({"chroma", "jsonl"})
SUPPORTED_TOOLS = frozenset({"parse_nmap", "parse_log", "parse_pcap"})
DEFAULT_TOOL_TIMEOUTS = {"parse_nmap": 10, "parse_log": 20, "parse_pcap": 30}
DEFAULT_PARSER_WORKER_ARGUMENT_TEMPLATE = [
    "-m", "framework.tools.parser_worker", "--tool", "{tool}", "--timeout", "{timeout}",
    "--max-mem-mb", "{memory}", "--input-root", "{input_root}",
]
DEFAULT_COMMAND_ALLOWLIST = {
    "parse_nmap": {"binary": "python", "argv_template": DEFAULT_PARSER_WORKER_ARGUMENT_TEMPLATE, "payload_fields": ["xml"]},
    "parse_log": {"binary": "python", "argv_template": DEFAULT_PARSER_WORKER_ARGUMENT_TEMPLATE, "payload_fields": ["path"]},
    "parse_pcap": {"binary": "python", "argv_template": DEFAULT_PARSER_WORKER_ARGUMENT_TEMPLATE, "payload_fields": ["path"]},
}


@dataclass(frozen=True)
class RAGConfig:
    name: str
    backend: str
    path: Path
    collection: str


@dataclass(frozen=True)
class AgentConfig:
    name: str
    model: str
    rag: str | None = None
    tools: tuple[str, ...] = ()
    role: str | None = None
    rag_scope: tuple[str, ...] = ()
    rag_chunk_tokens: int = 256
    swap_group: str = "default"
    fallback_chain: tuple[str, ...] = ()
    idempotent_tools: tuple[str, ...] = ()
    grammar_file: Path | None = None
    template_path: Path | None = None


@dataclass(frozen=True)
class AppConfig:
    models: dict[str, str]
    rag_sources: dict[str, RAGConfig]
    agents: dict[str, AgentConfig]
    model_contexts: dict[str, int] = field(default_factory=dict)
    model_reasoning_budgets: dict[str, int] = field(default_factory=dict)
    sandbox: str = "python_fallback"
    auth: str = "static_token"
    bind_host: str = "127.0.0.1"
    rate_limit: bool = False
    confidence_threshold: float = 0.6
    max_steps_per_task: int = 12
    max_concurrent_tasks: int = 1
    max_queued_tasks: int = 4
    tool_timeouts: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_TOOL_TIMEOUTS))
    data_dir: Path = field(default_factory=lambda: app_data_dir() / "data")
    profile: str = "local"
    pipelines: dict[str, tuple[str, ...]] = field(default_factory=dict)
    fallback_chains: dict[str, tuple[str, ...]] = field(default_factory=dict)
    compaction_model: str | None = None
    compaction_interval: int = 15
    max_command_retries: int = 3
    repetition_window: int = 5
    model_paths: dict[str, Path] = field(default_factory=dict)
    model_hashes: dict[str, str] = field(default_factory=dict)
    model_ngl: dict[str, int] = field(default_factory=dict)
    auxiliary_models: dict[str, dict[str, Any]] = field(default_factory=dict)
    llama_server_url: str = "http://127.0.0.1:8080"
    low_confidence_agent: str | None = None
    command_allowlist: dict[str, dict[str, Any]] = field(default_factory=lambda: dict(DEFAULT_COMMAND_ALLOWLIST))
    tool_definitions: dict[str, dict[str, Any]] = field(default_factory=dict)

    def validate(self) -> None:
        try:
            address = ipaddress.ip_address(self.bind_host)
        except ValueError as exc:
            raise ConfigError("bind_host must be a numeric loopback, private, or VPN address") from exc
        if address.is_unspecified:
            raise ConfigError("bind_host must name a specific interface; wildcard binds are prohibited")
        tailscale_network = ipaddress.ip_network("100.64.0.0/10")
        if not (address.is_loopback or address.is_private or address in tailscale_network):
            raise ConfigError("bind_host must be a loopback, private, or VPN address; public binds are prohibited")
        if not 0.0 <= self.confidence_threshold <= 1.0:
            raise ConfigError("confidence_threshold must be between 0 and 1")
        if not 1 <= self.max_steps_per_task <= 24:
            raise ConfigError("max_steps_per_task must be between 1 and the hard limit of 24")
        if not 1 <= self.max_concurrent_tasks <= 16:
            raise ConfigError("max_concurrent_tasks must be between 1 and 16")
        if not 1 <= self.max_queued_tasks <= 256:
            raise ConfigError("max_queued_tasks must be between 1 and 256")
        if self.compaction_interval < 1:
            raise ConfigError("compaction_interval must be at least 1")
        if self.compaction_model is not None and self.compaction_model not in self.models:
            raise ConfigError(f"compaction_model references unknown model alias {self.compaction_model}")
        if self.low_confidence_agent is not None and self.low_confidence_agent not in (set(self.agents) | {"general"}):
            raise ConfigError(f"low_confidence_agent references unknown agent {self.low_confidence_agent}")
        if self.max_command_retries < 0:
            raise ConfigError("max_command_retries must be non-negative")
        if not 3 <= self.repetition_window <= 10:
            raise ConfigError("repetition_window must be between 3 and 10")
        parsed_server = urlsplit(self.llama_server_url)
        if parsed_server.scheme != "http" or parsed_server.hostname not in {"127.0.0.1", "localhost", "::1", "host.docker.internal"} or parsed_server.username:
            raise ConfigError("llama_server_url must use the local loopback interface")
        if set(self.model_paths) - set(self.models) or set(self.model_hashes) - set(self.models):
            raise ConfigError("model_paths and model_hashes must use configured model aliases")
        if self.model_paths and set(self.model_paths) != set(self.model_hashes):
            raise ConfigError("every configured model path must have a pinned SHA256")
        if any(len(value) != 64 or any(char not in "0123456789abcdefABCDEF" for char in value) for value in self.model_hashes.values()):
            raise ConfigError("model_hashes entries must be SHA256 hex digests")
        if any(
            not isinstance(entry.get("path"), Path)
            or not isinstance(entry.get("sha256"), str)
            or len(entry["sha256"]) != 64
            or any(char not in "0123456789abcdefABCDEF" for char in entry["sha256"])
            for entry in self.auxiliary_models.values()
        ):
            raise ConfigError("every auxiliary model needs a local path and SHA256")
        if any(not 0 <= layers <= 999 for layers in self.model_ngl.values()):
            raise ConfigError("model_ngl entries must be between 0 and 999")
        if set(self.model_ngl) - set(self.models):
            raise ConfigError("model_ngl entries must use configured model aliases")
        if any(not 0 <= budget <= 8192 for budget in self.model_reasoning_budgets.values()):
            raise ConfigError("model_reasoning_budgets entries must be between 0 and 8192")
        if set(self.model_reasoning_budgets) - set(self.models):
            raise ConfigError("model_reasoning_budgets entries must use configured model aliases")
        if set(self.tool_timeouts) - SUPPORTED_TOOLS:
            raise ConfigError(f"tool_timeouts contains unsupported tools: {sorted(set(self.tool_timeouts) - SUPPORTED_TOOLS)}")
        if set(self.command_allowlist) - SUPPORTED_TOOLS:
            raise ConfigError("command_allowlist contains an unsupported tool")
        if any(
            not isinstance(policy, dict)
            or not policy.get("payload_fields")
            or set(policy["payload_fields"]) - {"xml", "path"}
            or policy.get("binary") != "python"
            or not isinstance(policy.get("argv_template"), list)
            for policy in self.command_allowlist.values()
        ):
            raise ConfigError("command_allowlist contains unsupported payload fields")
        if any(not 1 <= timeout <= 300 for timeout in self.tool_timeouts.values()):
            raise ConfigError("tool timeouts must be between 1 and 300 seconds")
        if set(self.tool_definitions) - SUPPORTED_TOOLS:
            raise ConfigError("tool registry contains an unsupported tool")
        for name, entry in self.tool_definitions.items():
            definition = entry.get("definition")
            function = definition.get("function") if isinstance(definition, dict) else None
            if not isinstance(entry.get("idempotent"), bool) or not isinstance(function, dict):
                raise ConfigError(f"tool registry entry {name} requires idempotent and definition fields")
            if function.get("name") != name:
                raise ConfigError(f"tool registry schema name does not match {name}")
        if self.sandbox not in SUPPORTED_SANDBOXES:
            raise ConfigError(f"unsupported sandbox backend: {self.sandbox}")
        if self.auth not in SUPPORTED_AUTH_METHODS:
            raise ConfigError(f"unsupported authentication method: {self.auth}")
        missing_models = {"orchestrator", "general"} - set(self.models)
        if missing_models:
            raise ConfigError(f"models must define aliases: {sorted(missing_models)}")
        for alias, context in self.model_contexts.items():
            if alias not in self.models:
                raise ConfigError(f"model_contexts references unknown model alias {alias}")
            if context < 2048:
                raise ConfigError(f"model context for {alias} must be at least 2048")
        for source in self.rag_sources.values():
            if source.backend not in SUPPORTED_RAG_BACKENDS:
                raise ConfigError(f"RAG source {source.name} uses unsupported backend {source.backend}")
        for agent in self.agents.values():
            if agent.role is not None and (not isinstance(agent.role, str) or not agent.role.strip()):
                raise ConfigError(f"agent {agent.name} role must be a non-empty string")
            if agent.model not in self.models:
                raise ConfigError(f"agent {agent.name} references unknown model alias {agent.model}")
            if agent.rag and agent.rag not in self.rag_sources:
                raise ConfigError(f"agent {agent.name} references unknown RAG source {agent.rag}")
            if set(agent.rag_scope) - set(self.rag_sources):
                raise ConfigError(f"agent {agent.name} references unknown RAG scope: {sorted(set(agent.rag_scope) - set(self.rag_sources))}")
            if agent.rag and agent.rag_scope and agent.rag not in agent.rag_scope:
                raise ConfigError(f"agent {agent.name} primary RAG source must be included in rag_scope")
            if not 1 <= agent.rag_chunk_tokens <= 4096:
                raise ConfigError(f"agent {agent.name} rag_chunk_tokens must be between 1 and 4096")
            if set(agent.idempotent_tools) - set(agent.tools):
                raise ConfigError(f"agent {agent.name} marks an unavailable tool idempotent")
            if any(
                tool in self.tool_definitions and not self.tool_definitions[tool].get("idempotent", False)
                for tool in agent.idempotent_tools
            ):
                raise ConfigError(f"agent {agent.name} marks a non-idempotent registry tool as idempotent")
            if any(target not in (set(self.agents) | {"general"}) for target in agent.fallback_chain):
                raise ConfigError(f"agent {agent.name} fallback chain contains an unknown agent")
            if not agent.swap_group:
                raise ConfigError(f"agent {agent.name} swap_group must be non-empty")
            if agent.template_path is not None and not agent.template_path.is_file():
                raise ConfigError(f"agent {agent.name} template is missing: {agent.template_path}")
            unknown_tools = set(agent.tools) - SUPPORTED_TOOLS
            if unknown_tools:
                raise ConfigError(f"agent {agent.name} references unknown tools: {sorted(unknown_tools)}")
        for name, stages in self.pipelines.items():
            if not stages:
                raise ConfigError(f"pipeline {name} must define at least one agent")
            unknown = set(stages) - set(self.agents)
            if unknown:
                raise ConfigError(f"pipeline {name} references unknown agents: {sorted(unknown)}")
        for name, chain in self.fallback_chains.items():
            if name not in self.agents:
                raise ConfigError(f"fallback chain references unknown agent {name}")
            if len(chain) != len(set(chain)) or name in chain:
                raise ConfigError(f"fallback chain for {name} must not repeat itself or contain cycles")
            unknown = set(chain) - (set(self.agents) | {"general"})
            if unknown:
                raise ConfigError(f"fallback chain for {name} references unknown agents: {sorted(unknown)}")


def _read_yaml_config(path: Path) -> dict[str, Any]:
    try:
        import yaml
    except ImportError as exc:
        raise ConfigError("PyYAML is required to load configuration; install the project dependencies") from exc
    if not path.is_file():
        raise ConfigError(f"configuration file not found: {path}")
    with path.open("r", encoding="utf-8") as handle:
        parsed = yaml.safe_load(handle) or {}
    if not isinstance(parsed, dict):
        raise ConfigError(f"configuration root must be a mapping: {path}")
    return parsed


def _deep_merge_config(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge_config(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(config_dir: str | Path, profile: str = "local") -> AppConfig:
    """Load `base.yaml` plus a deployment profile without reading secrets."""
    root = Path(config_dir).resolve()
    package_config = Path(__file__).parent.resolve()
    base_root = root if (root / "base.yaml").is_file() else package_config
    profile_root = root if (root / f"{profile}.yaml").is_file() else base_root
    project_root = (
        base_root.parent.parent
        if base_root.name == "config" and base_root.parent.name == "framework"
        else base_root.parent
    )
    raw = _deep_merge_config(_read_yaml_config(base_root / "base.yaml"), _read_yaml_config(profile_root / f"{profile}.yaml"))
    resolved_data_dir = resolve_data_dir(raw.get("data_dir"), project_root)
    tool_definitions: dict[str, dict[str, Any]] = {}
    registry_name = raw.get("agent_registry")
    if registry_name:
        registry_path = Path(registry_name)
        if not registry_path.is_absolute():
            registry_path = base_root / registry_path
        registry = _read_yaml_config(registry_path)
        raw["agents"] = registry.get("agents", {})
        raw["fallback_chains"] = {
            name: entry.get("fallback_chain", []) for name, entry in raw["agents"].items()
        }
        tool_definitions = registry.get("tools", {})
        raw["command_allowlist"] = {
            name: {
                "binary": definition.get("binary", "python"),
                "argv_template": definition.get("argv_template", DEFAULT_PARSER_WORKER_ARGUMENT_TEMPLATE),
                "payload_fields": definition.get("payload_fields", []),
            }
            for name, definition in tool_definitions.items()
        }
    models = raw.get("models", {})
    if not models or not isinstance(models, dict):
        raise ConfigError("models must define at least an orchestrator model")
    raw_sources = raw.get("rag_sources", {})
    if not isinstance(raw_sources, dict):
        raise ConfigError("rag_sources must be a mapping")
    for name, entry in raw_sources.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) or not entry["path"].strip():
            raise ConfigError(f"RAG source {name} requires a non-empty path")
    raw_agents = raw.get("agents", {})
    if not isinstance(raw_agents, dict):
        raise ConfigError("agents must be a mapping")
    for name, entry in raw_agents.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("model"), str) or not entry["model"].strip():
            raise ConfigError(f"agent {name} requires a model alias")
    sources = {
        name: RAGConfig(
            name=name,
            backend=entry.get("backend", "chroma"),
            path=resolve_config_path(entry["path"], project_root if entry.get("backend", "chroma") == "jsonl" else resolved_data_dir),
            collection=entry.get("collection", name),
        )
        for name, entry in raw_sources.items()
    }
    agents = {
        name: AgentConfig(
            name=name,
            model=entry["model"],
            rag=entry.get("rag"),
            tools=tuple(entry.get("tools", [])),
            role=entry.get("role"),
            rag_scope=tuple(entry.get("rag_scope", ([entry["rag"]] if entry.get("rag") else []))),
            rag_chunk_tokens=int(entry.get("rag_chunk_tokens", 256)),
            swap_group=str(entry.get("swap_group", "default")),
            fallback_chain=tuple(entry.get("fallback_chain", [])),
            idempotent_tools=tuple(entry.get("idempotent_tools", [])),
            grammar_file=(
                Path(entry["grammar_file"]) if Path(entry["grammar_file"]).is_absolute()
                else project_root / entry["grammar_file"]
            ) if entry.get("grammar_file") else None,
            template_path=(
                Path(entry["template_path"]) if Path(entry["template_path"]).is_absolute()
                else project_root / entry["template_path"]
            ) if entry.get("template_path") else None,
        )
        for name, entry in raw_agents.items()
    }
    model_paths: dict[str, Path] = {}
    model_hashes: dict[str, str] = {}
    model_ids: dict[str, str] = {}
    relative_model_files: list[str] = []
    for entry in models.values():
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            continue
        model_path_text = entry["path"]
        if not (Path(model_path_text).is_absolute() or PurePosixPath(model_path_text).is_absolute() or PureWindowsPath(model_path_text).is_absolute()):
            relative_model_files.append(model_path_text)
    for entry in raw.get("auxiliary_models", {}).values():
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            continue
        model_path_text = entry["path"]
        if not (Path(model_path_text).is_absolute() or PurePosixPath(model_path_text).is_absolute() or PureWindowsPath(model_path_text).is_absolute()):
            relative_model_files.append(model_path_text)
    configured_models_dir = resolve_models_dir(
        raw.get("models_dir"), project_root, required_files=relative_model_files,
    )
    for alias, value in models.items():
        if isinstance(value, dict):
            model_ids[str(alias)] = str(value.get("id", alias))
            if value.get("path"):
                model_paths[str(alias)] = resolve_config_path(value["path"], configured_models_dir)
            if value.get("sha256"):
                model_hashes[str(alias)] = str(value["sha256"])
        else:
            model_ids[str(alias)] = str(value)
    config = AppConfig(
        models=model_ids,
        rag_sources=sources,
        agents=agents,
        model_contexts={str(k): int(v) for k, v in raw.get("model_contexts", {}).items()},
        model_reasoning_budgets={str(k): int(v) for k, v in raw.get("model_reasoning_budgets", {}).items()},
        sandbox=str(raw.get("sandbox", "python_fallback")),
        auth=str(raw.get("auth", "static_token")),
        bind_host=os.environ.get("CYBER_AGENT_BIND_HOST", str(raw.get("bind_host", "127.0.0.1"))),
        rate_limit=bool(raw.get("rate_limit", False)),
        confidence_threshold=float(raw.get("confidence_threshold", 0.6)),
        max_steps_per_task=int(raw.get("max_steps_per_task", 12)),
        max_concurrent_tasks=int(raw.get("max_concurrent_tasks", 1)),
        max_queued_tasks=int(raw.get("max_queued_tasks", 4)),
        tool_timeouts={
            **DEFAULT_TOOL_TIMEOUTS,
            **{str(name): int(timeout) for name, timeout in raw.get("tool_timeouts", {}).items()},
        },
        data_dir=resolved_data_dir,
        profile=profile,
        pipelines={name: tuple(value) for name, value in raw.get("pipelines", {}).items()},
        fallback_chains={name: tuple(value) for name, value in raw.get("fallback_chains", {}).items()},
        compaction_model=str(raw["compaction_model"]) if raw.get("compaction_model") else None,
        compaction_interval=int(raw.get("compaction_interval", 15)),
        max_command_retries=int(raw.get("max_command_retries", 3)),
        repetition_window=int(raw.get("repetition_window", 5)),
        model_paths=model_paths,
        model_hashes=model_hashes,
        model_ngl={str(k): int(v) for k, v in raw.get("model_ngl", {}).items()},
        auxiliary_models={
            str(name): {
                "path": resolve_config_path(entry["path"], configured_models_dir),
                "sha256": str(entry["sha256"]),
            }
            for name, entry in raw.get("auxiliary_models", {}).items()
        },
        llama_server_url=os.environ.get("CYBER_AGENT_LLAMA_SERVER_URL", str(raw.get("llama_server_url", "http://127.0.0.1:8080"))),
        low_confidence_agent=str(raw["low_confidence_agent"]) if raw.get("low_confidence_agent") else None,
        command_allowlist={name: dict(policy) for name, policy in raw.get("command_allowlist", DEFAULT_COMMAND_ALLOWLIST).items()},
        tool_definitions=tool_definitions,
    )
    config.validate()
    return config
