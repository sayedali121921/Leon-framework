"""Validated metadata for explicitly registered local security tools."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import os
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

    backend: Literal["linux", "wsl"]
    distro: str | None = Field(default=None, min_length=1, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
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
            raise ValueError("platform binary_path must be an absolute path below /usr")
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
    required_files: list[str] = Field(default_factory=list)
    argument_defaults: dict[str, str] = Field(default_factory=dict)
    platform_invocations: dict[str, PlatformInvocation] = Field(default_factory=dict)
    execution_backend: Literal["host", "linux", "wsl"] = "host"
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

    @field_validator("required_files")
    @classmethod
    def required_files_are_absolute_paths(cls, value: list[str]) -> list[str]:
        if any(
            not path.startswith("/") or "\x00" in path or "\n" in path or "\r" in path
            for path in value
        ):
            raise ValueError("required_files must contain absolute POSIX paths")
        return value

    @model_validator(mode="after")
    def argument_defaults_match_placeholders(self) -> "RegisteredTool":
        placeholders = {
            item[1:-1]
            for item in self.argument_template
            if item.startswith("{") and item.endswith("}")
        }
        if not set(self.argument_defaults).issubset(placeholders):
            raise ValueError("argument_defaults may only define argument template placeholders")
        if any(not isinstance(value, str) or not value for value in self.argument_defaults.values()):
            raise ValueError("argument_defaults values must be non-empty strings")
        if "wordlist" in self.argument_defaults and self.required_files \
                and self.argument_defaults["wordlist"] not in self.required_files:
            raise ValueError("a default wordlist must be included in required_files for preflight")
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
    platform: str | None = None,
    wsl_binary_resolver: Callable[[str, str], str | None] | None = None,
    wsl_distro_resolver: Callable[[], Sequence[str]] | None = None,
    required_file_resolver: Callable[[str], bool] | None = None,
    wsl_file_resolver: Callable[[str, str], bool] | None = None,
) -> dict[str, RegisteredTool]:
    """Load every catalog entry, failing if any configured executable is missing."""
    discovery = discover_tool_registry(
        path,
        binary_resolver=binary_resolver,
        platform=platform,
        wsl_binary_resolver=wsl_binary_resolver,
        wsl_distro_resolver=wsl_distro_resolver,
        required_file_resolver=required_file_resolver,
        wsl_file_resolver=wsl_file_resolver,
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
    wsl_distro_resolver: Callable[[], Sequence[str]] | None = None,
    required_file_resolver: Callable[[str], bool] | None = None,
    wsl_file_resolver: Callable[[str, str], bool] | None = None,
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
    local_file_resolver = required_file_resolver or _is_readable_file
    selected_platform = platform or _current_platform_name()
    distro_names: list[str] = []
    if selected_platform == "windows":
        try:
            detected_distros = list((wsl_distro_resolver or list_wsl_distros)())
            distro_names = list(dict.fromkeys(
                (["kali-linux"] if "kali-linux" in detected_distros else []) + detected_distros
            ))
        except (OSError, subprocess.SubprocessError, ValueError):
            distro_names = []
    resolved_tools: dict[str, RegisteredTool] = {}
    unavailable: dict[str, str] = {}
    wsl_resolution_cache: dict[tuple[str, str], str | None] = {}
    wsl_file_cache: dict[tuple[str, str], bool] = {}
    for tool in document.tools:
        if tool.output_parser is not None and tool.output_parser not in OUTPUT_PARSERS:
            raise ToolRegistryError(
                f"tool {tool.name!r} references unknown output parser {tool.output_parser!r}"
            )
        invocation = tool.platform_invocations.get(selected_platform)
        if invocation is not None:
            if invocation.backend == "linux":
                resolved = resolver(invocation.binary_path)
                if resolved is None or not Path(resolved).is_file():
                    unavailable[tool.name] = (
                        f"requires native Linux binary {invocation.binary_path!r}, "
                        "but it was not found on this system"
                    )
                    continue
                if Path(resolved).resolve() != Path(invocation.binary_path).resolve():
                    raise ToolRegistryError(
                        "native Linux binary resolver returned a path different from the configured path"
                    )
                missing_files = [path for path in tool.required_files if not local_file_resolver(path)]
                if missing_files:
                    unavailable[tool.name] = (
                        "requires readable Linux file(s): " + ", ".join(missing_files)
                    )
                    continue
                resolved_tools[tool.name] = tool.model_copy(update={
                    "binary_path": str(Path(resolved).resolve()),
                    "execution_backend": "linux",
                })
                continue
            remote_resolver = wsl_binary_resolver or _resolve_wsl_binary
            candidates = list(dict.fromkeys(
                ([invocation.distro] if invocation.distro else []) + distro_names
            ))
            selected_distro = None
            resolved = None
            missing_files: list[str] = []
            for candidate_distro in candidates:
                cache_key = (candidate_distro, invocation.binary_path)
                if cache_key not in wsl_resolution_cache:
                    wsl_resolution_cache[cache_key] = remote_resolver(
                        candidate_distro, invocation.binary_path,
                    )
                resolved = wsl_resolution_cache[cache_key]
                if resolved is not None:
                    file_resolver = wsl_file_resolver or _resolve_wsl_file
                    missing_files = []
                    for required_file in tool.required_files:
                        file_key = (candidate_distro, required_file)
                        if file_key not in wsl_file_cache:
                            wsl_file_cache[file_key] = file_resolver(candidate_distro, required_file)
                        if not wsl_file_cache[file_key]:
                            missing_files.append(required_file)
                    if not missing_files:
                        selected_distro = candidate_distro
                        break
            if resolved is None or selected_distro is None:
                if missing_files:
                    unavailable[tool.name] = (
                        "requires readable WSL file(s): " + ", ".join(missing_files)
                    )
                else:
                    unavailable[tool.name] = (
                        f"requires WSL binary {invocation.binary_path!r}, but it was not "
                        "found in an installed WSL distribution"
                    )
                continue
            if resolved != invocation.binary_path:
                raise ToolRegistryError("WSL binary resolver returned a path different from the configured path")
            resolved_tools[tool.name] = tool.model_copy(update={
                "binary_path": resolved,
                "execution_backend": "wsl",
                "execution_distro": selected_distro,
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
        missing_files = [path for path in tool.required_files if not local_file_resolver(path)]
        if missing_files:
            unavailable[tool.name] = "requires readable file(s): " + ", ".join(missing_files)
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


def _resolve_wsl_file(distro: str, file_path: str) -> bool:
    executable = shutil.which("wsl.exe")
    if executable is None:
        return False
    try:
        result = subprocess.run(
            [executable, "-d", distro, "--", "test", "-r", file_path],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _is_readable_file(file_path: str) -> bool:
    return Path(file_path).is_file() and os.access(file_path, os.R_OK)


def list_wsl_distros(
    *,
    wsl_executable: str = "wsl.exe",
    process_runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> list[str]:
    """Return installed WSL distro names, handling WSL's UTF-16 console output."""
    executable = shutil.which(wsl_executable)
    if executable is None:
        return []
    try:
        result = process_runner(
            [executable, "--list", "--quiet"],
            capture_output=True,
            timeout=10,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    raw = result.stdout or b""
    if isinstance(raw, str):
        output = raw
    else:
        encoding = "utf-16-le" if b"\x00" in raw else "utf-8-sig"
        output = raw.decode(encoding, errors="replace")
    names = []
    for line in output.replace("\x00", "").splitlines():
        name = line.strip().lstrip("* ").strip()
        if name and name not in names and "\ufffd" not in name:
            names.append(name)
    if "kali-linux" in names:
        names.remove("kali-linux")
        names.insert(0, "kali-linux")
    return names
