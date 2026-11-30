"""Capability-scoped parsing tools."""

from .dispatcher import ToolAccessDenied, ToolDispatcher
from .execution import RegisteredToolExecutor, ToolExecutionError
from .registry import RegisteredTool, ToolRegistryError, load_tool_registry
from .scope import TargetScope, TargetScopeError, load_target_scope
from .wsl_sandbox import WSLSandboxError, WSLSandboxRunner

__all__ = [
    "RegisteredTool", "RegisteredToolExecutor", "ToolAccessDenied", "ToolDispatcher",
    "TargetScope", "TargetScopeError", "ToolExecutionError", "ToolRegistryError",
    "WSLSandboxError", "WSLSandboxRunner", "load_target_scope", "load_tool_registry",
]
