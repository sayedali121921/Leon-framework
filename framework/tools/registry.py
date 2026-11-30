"""Validated metadata for explicitly registered local security tools."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
import shutil
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .parsers import parse_nmap_xml


class ToolRegistryError(ValueError):
    """Raised when the configured tool registry cannot be used safely."""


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
) -> dict[str, RegisteredTool]:
    """Load, validate, and resolve every registered binary before the runner starts."""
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
    resolved_tools: dict[str, RegisteredTool] = {}
    for tool in document.tools:
        if tool.output_parser is not None and tool.output_parser not in OUTPUT_PARSERS:
            raise ToolRegistryError(
                f"tool {tool.name!r} references unknown output parser {tool.output_parser!r}"
            )
        configured_path = Path(tool.binary_path).expanduser()
        if configured_path.is_absolute() or len(configured_path.parts) > 1:
            resolved = str(configured_path.resolve()) if configured_path.is_file() else None
        else:
            resolved = resolver(tool.binary_path)
        if resolved is None or not Path(resolved).is_file():
            raise ToolRegistryError(
                f"tool {tool.name!r} requires binary {tool.binary_path!r}, but it was not found on this system"
            )
        resolved_tools[tool.name] = tool.model_copy(update={"binary_path": str(Path(resolved).resolve())})
    return resolved_tools
