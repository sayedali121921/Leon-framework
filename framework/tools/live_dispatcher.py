"""Adapter from model tool payloads to the registered live-tool executor."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .execution import RegisteredToolExecutor, ToolExecutionError
from .registry import RegisteredTool


class LiveToolDispatcher:
    """Translate named model arguments to the executor's fixed argv template."""

    def __init__(
        self,
        executor: RegisteredToolExecutor,
        registry: Mapping[str, RegisteredTool],
    ) -> None:
        self.executor = executor
        self.registry = dict(registry)
        # RoleAgent only enforces sandbox type matching when it owns a parser
        # sandbox. This dispatcher delegates isolation to RegisteredToolExecutor.
        self.sandbox = None

    def invoke(
        self,
        tool_name: str,
        payload: dict[str, Any],
        allowed_tools: Iterable[str],
        *,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        tool = self.registry.get(tool_name)
        if tool is None:
            raise ToolExecutionError(f"live tool {tool_name!r} is not registered")
        if tool_name not in set(allowed_tools):
            raise ToolExecutionError(f"live tool {tool_name!r} is not an allowed capability")
        if not task_id:
            raise ToolExecutionError("live tool execution requires a task id")
        if not isinstance(payload, dict):
            raise ToolExecutionError("live tool payload must be an object")

        expected = {
            item[1:-1]
            for item in tool.argument_template
            if item.startswith("{") and item.endswith("}")
        }
        if set(payload) != expected:
            raise ToolExecutionError("live tool payload keys do not match its registered argument template")
        arguments: list[str] = []
        for item in tool.argument_template:
            if item.startswith("{") and item.endswith("}"):
                value = payload[item[1:-1]]
                if not isinstance(value, str):
                    raise ToolExecutionError("live tool argument values must be strings")
                arguments.append(value)
            else:
                arguments.append(item)
        return self.executor.execute(task_id, tool_name, arguments)
