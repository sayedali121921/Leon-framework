"""IP/CIDR scope policy for registered live-tool invocations."""

from __future__ import annotations

import ipaddress
import os
from contextvars import ContextVar, Token
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator


class TargetScopeError(ValueError):
    """A target is malformed or outside the configured lab CIDR ranges."""


class TargetScope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed_cidrs: list[str] = Field(default_factory=list)
    allow_broad_ipv4_cidrs: bool = False

    @field_validator("allowed_cidrs")
    @classmethod
    def cidrs_are_valid(cls, values: list[str]) -> list[str]:
        for value in values:
            try:
                network = ipaddress.ip_network(value, strict=True)
            except ValueError as exc:
                raise ValueError(f"invalid target-scope CIDR {value!r}: {exc}") from exc
            if network.prefixlen == 0:
                raise ValueError("unrestricted /0 target ranges are forbidden")
            if network.network_address.is_unspecified or network.is_multicast:
                raise ValueError("unspecified and multicast target ranges are forbidden")
        return values

    @model_validator(mode="after")
    def ipv4_ranges_are_bounded(self) -> "TargetScope":
        if not self.allow_broad_ipv4_cidrs:
            for value in self.allowed_cidrs:
                network = ipaddress.ip_network(value, strict=True)
                if network.version == 4 and network.prefixlen < 16:
                    raise ValueError("IPv4 target ranges broader than /16 require allow_broad_ipv4_cidrs")
        return self

    def validate_tool_arguments(self, tool: Any, arguments: list[str]) -> None:
        """Check every target-bearing template value before execution."""
        for template, value in zip(tool.argument_template, arguments, strict=True):
            if template == "{target}":
                if getattr(tool, "name", None) == "nikto" and value.startswith(("http://", "https://")):
                    parsed = urlsplit(value)
                    if (
                        parsed.scheme not in {"http", "https"}
                        or parsed.hostname is None
                        or parsed.username is not None
                        or parsed.password is not None
                    ):
                        raise TargetScopeError("Nikto URL target must contain a valid scoped host")
                    try:
                        parsed.port
                    except ValueError as exc:
                        raise TargetScopeError("Nikto URL target must contain a valid port") from exc
                    self.validate_target(parsed.hostname)
                    continue
                self.validate_target(value)
            elif template == "{url}":
                parsed = urlsplit(value)
                host = parsed.hostname
                if host is None:
                    raise TargetScopeError("URL target must contain an IP address in its host")
                self.validate_target(host)

    def validate_target(self, value: str) -> None:
        try:
            try:
                target: ipaddress.IPv4Address | ipaddress.IPv6Address | ipaddress.IPv4Network | ipaddress.IPv6Network
                target = ipaddress.ip_address(value)
            except ValueError:
                target = ipaddress.ip_network(value, strict=True)
        except ValueError as exc:
            raise TargetScopeError("target must be a valid IP address or CIDR network") from exc

        if not self.allowed_cidrs:
            raise TargetScopeError("no target CIDRs are configured; live network execution is disabled")

        for configured in self.allowed_cidrs:
            network = ipaddress.ip_network(configured, strict=True)
            if isinstance(target, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                if target.version == network.version and target.subnet_of(network):
                    return
            elif target.version == network.version and target in network:
                return
        raise TargetScopeError(f"target {value!r} is outside the configured CIDR allowlist")

    def for_task_target(self, value: str) -> "TargetScope":
        """Return a fail-closed scope limited to the task's explicit IP/CIDR target.

        Descriptive targets such as ``local evidence`` grant no network access.
        A literal target outside the operator allowlist is rejected instead of
        being silently clipped or promoted to the machine-wide scope.
        """
        try:
            try:
                requested = ipaddress.ip_address(value)
                requested_network = ipaddress.ip_network(
                    f"{requested}/{requested.max_prefixlen}", strict=True,
                )
            except ValueError:
                requested_network = ipaddress.ip_network(value, strict=True)
        except ValueError:
            return TargetScope()

        if not self.allowed_cidrs:
            raise TargetScopeError("no target CIDRs are configured; live network execution is disabled")
        for configured in self.allowed_cidrs:
            operator_network = ipaddress.ip_network(configured, strict=True)
            if (
                requested_network.version == operator_network.version
                and requested_network.subnet_of(operator_network)
            ):
                return TargetScope(allowed_cidrs=[str(requested_network)])
        raise TargetScopeError(
            f"task target {value!r} is outside the configured CIDR allowlist"
        )


_TASK_TARGET_SCOPE: ContextVar[TargetScope | None] = ContextVar("leon_task_target_scope", default=None)


@contextmanager
def task_target_scope(scope: TargetScope):
    """Apply a task-local scope for tool dispatch and deterministic verification."""
    token: Token[TargetScope | None] = _TASK_TARGET_SCOPE.set(scope)
    try:
        yield
    finally:
        _TASK_TARGET_SCOPE.reset(token)


def current_task_target_scope(default: TargetScope) -> TargetScope:
    """Get the active task scope, falling back to the configured operator scope."""
    return _TASK_TARGET_SCOPE.get() or default


DEFAULT_TARGET_SCOPE_PATH = Path(__file__).with_name("target_scope.yaml")


def load_target_scope(path: str | Path | None = None) -> TargetScope:
    """Load the configured CIDR allowlist; an empty list deliberately fails closed."""
    if path is not None:
        selected_path = Path(path)
    else:
        candidates = []
        env_path = os.environ.get("CYBER_AGENT_SCOPE_FILE")
        if env_path:
            candidates.append(Path(env_path))
        candidates.extend([Path.cwd() / "scope.local.yaml", DEFAULT_TARGET_SCOPE_PATH])
        selected_path = next((candidate for candidate in candidates if candidate.exists()), candidates[-1])
    try:
        import yaml
    except ImportError as exc:
        raise TargetScopeError("PyYAML is required to load target scope") from exc

    try:
        with selected_path.open("r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle)
        return TargetScope.model_validate(raw)
    except OSError as exc:
        raise TargetScopeError(f"cannot read target-scope config {selected_path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise TargetScopeError(f"invalid YAML in target-scope config {selected_path}: {exc}") from exc
    except ValidationError as exc:
        raise TargetScopeError(f"invalid target-scope config {selected_path}: {exc}") from exc
