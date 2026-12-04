"""Validated metadata for explicitly registered local security tools."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .parsers import parse_nmap_xml


class ToolRegistryError(ValueError):
    """Raised when the configured tool registry cannot be used safely."""


@dataclass(frozen=True)
class ToolDiscoveryResult:
    """Available reviewed tools and per-tool reasons for unavailable entries."""

    available: dict[str, "RegisteredTool"]
    unavailable: dict[str, str]


class PlatformInvocation(BaseModel):
    """A platform-specific execution backend for a registered tool."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    backend: Literal["wsl"]
    distro: str = Field(min_length=1, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    binary_path: str = Field(min_length=1)

    @field_validator("binary_path")
    @classmethod
    def binary_path_is_absolute_posix(cls, value: str) -> str:
        path = PurePosixPath(value)
        if (
            not path.is_absolute()
            or path.parts[:2] != ("/", "usr")
            or any(char in value for char in "\x00\r\n")
        ):
            raise ValueError("WSL binary_path must be an absolute path below /usr")
        return value


class RegisteredTool(BaseModel):
    """One external tool and the bounded invocation template used by the runner."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, pattern=r"^[a-z][a-z0-9_]*$")
    binary_path: str = Field(min_length=1)
    argument_template: list[str] = Field(min_length=1)
    timeout_seconds: int = Field(ge=1, le=3600)
    idempotent: bool
    risk_level: Literal["recon", "exploitation", "post_exploitation"]
    requires_approval: bool
    output_parser: str | None = None
    platform_invocations: dict[str, PlatformInvocation] = Field(default_factory=dict)
    execution_backend: Literal["host", "wsl"] = "host"
    execution_distro: str | None = None

    @field_validator("binary_path")
    @classmethod
    def binary_path_is_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("binary_path must not be blank")
        return value

    @field_validator("argument_template")
    @classmethod
    def argument_template_has_no_blank_items(cls, value: list[str]) -> list[str]:
        if any(not item.strip() for item in value):
            raise ValueError("argument_template items must not be blank")
        allowed_placeholders = {"target", "url", "wordlist", "userlist", "passlist", "service"}
        for item in value:
            if "{" not in item and "}" not in item:
                continue
            if item.startswith("{") and item.endswith("}") and item[1:-1] in allowed_placeholders:
                continue
            raise ValueError(f"unsupported argument_template placeholder or brace syntax: {item!r}")
        return value

    @model_validator(mode="after")
    def risky_tools_require_approval(self) -> "RegisteredTool":
        if self.risk_level in {"exploitation", "post_exploitation"} and not self.requires_approval:
            raise ValueError(f"{self.risk_level} tools must require human approval")
        return self

    @model_validator(mode="before")
    @classmethod
    def runtime_resolution_fields_are_not_configurable(cls, value: Any) -> Any:
        if isinstance(value, dict) and (
            value.get("execution_backend", "host") != "host"
            or value.get("execution_distro") is not None
        ):
            raise ValueError("execution backend and distro are selected from platform_invocations")
        return value


class ToolRegistryDocument(BaseModel):
    """Top-level registry document with unique tool names."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tools: list[RegisteredTool] = Field(min_length=1)

    @model_validator(mode="after")
    def tool_names_are_unique(self) -> "ToolRegistryDocument":
        names = [tool.name for tool in self.tools]
        if len(names) != len(set(names)):
            raise ValueError("tool names must be unique")
        return self


DEFAULT_TOOL_REGISTRY_PATH = Path(__file__).with_name("registry.yaml")
OUTPUT_PARSERS: dict[str, Callable[..., Any]] = {
    "parse_nmap_xml": parse_nmap_xml,
}


def load_tool_registry(
    path: str | Path = DEFAULT_TOOL_REGISTRY_PATH,
    *,
    binary_resolver: Callable[[str], str | None] | None = None,
    platform: str | None = None,
    wsl_binary_resolver: Callable[[str, str], str | None] | None = None,
) -> dict[str, RegisteredTool]:
    """Load every catalog entry, failing if any configured executable is missing."""
    discovery = discover_tool_registry(
        path,
        binary_resolver=binary_resolver,
        platform=platform,
        wsl_binary_resolver=wsl_binary_resolver,
    )
    if discovery.unavailable:
        name, reason = next(iter(discovery.unavailable.items()))
        raise ToolRegistryError(f"tool {name!r} {reason}")
    return discovery.available


def discover_tool_registry(
    path: str | Path = DEFAULT_TOOL_REGISTRY_PATH,
    *,
    binary_resolver: Callable[[str], str | None] | None = None,
    platform: str | None = None,
    wsl_binary_resolver: Callable[[str, str], str | None] | None = None,
) -> ToolDiscoveryResult:
    """Resolve available tools without making one missing binary block the rest."""
    registry_path = Path(path)
    try:
        import yaml
    except ImportError as exc:
        raise ToolRegistryError("PyYAML is required to load the tool registry") from exc

    try:
        with registry_path.open("r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle)
        document = ToolRegistryDocument.model_validate(raw)
    except OSError as exc:
        raise ToolRegistryError(f"cannot read tool registry {registry_path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ToolRegistryError(f"invalid YAML in tool registry {registry_path}: {exc}") from exc
    except ValidationError as exc:
        raise ToolRegistryError(f"invalid tool registry {registry_path}: {exc}") from exc

    resolver = binary_resolver or shutil.which
    selected_platform = platform or _current_platform_name()
    resolved_tools: dict[str, RegisteredTool] = {}
    unavailable: dict[str, str] = {}
    for tool in document.tools:
        if tool.output_parser is not None and tool.output_parser not in OUTPUT_PARSERS:
            raise ToolRegistryError(
                f"tool {tool.name!r} references unknown output parser {tool.output_parser!r}"
            )
        invocation = tool.platform_invocations.get(selected_platform)
        if invocation is not None:
            remote_resolver = wsl_binary_resolver or _resolve_wsl_binary
            resolved = remote_resolver(invocation.distro, invocation.binary_path)
            if resolved is None:
                unavailable[tool.name] = (
                    f"requires WSL binary {invocation.binary_path!r} in distro "
                    f"{invocation.distro!r}, but it was not found or executable"
                )
                continue
            if resolved != invocation.binary_path:
                raise ToolRegistryError("WSL binary resolver returned a path different from the configured path")
            resolved_tools[tool.name] = tool.model_copy(update={
                "binary_path": resolved,
                "execution_backend": "wsl",
                "execution_distro": invocation.distro,
            })
            continue
        configured_path = Path(tool.binary_path).expanduser()
        if configured_path.is_absolute() or len(configured_path.parts) > 1:
            resolved = str(configured_path.resolve()) if configured_path.is_file() else None
        else:
            resolved = resolver(tool.binary_path)
        if resolved is None or not Path(resolved).is_file():
            unavailable[tool.name] = (
                f"requires binary {tool.binary_path!r}, but it was not found on this system"
            )
            continue
        resolved_tools[tool.name] = tool.model_copy(update={"binary_path": str(Path(resolved).resolve())})
    return ToolDiscoveryResult(resolved_tools, unavailable)


def _current_platform_name() -> str:
    if sys.platform == "win32":
        return "windows"
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "macos"
    return sys.platform


def _resolve_wsl_binary(distro: str, binary_path: str) -> str | None:
    executable = shutil.which("wsl.exe")
    if executable is None:
        return None
    try:
        result = subprocess.run(
            [executable, "-d", distro, "--", "test", "-x", binary_path],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return binary_path if result.returncode == 0 else None
