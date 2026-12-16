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
        fallback_dispatcher: Any | None = None,
    ) -> None:
        self.executor = executor
        self.registry = dict(registry)
        self.fallback_dispatcher = fallback_dispatcher
        self.sandbox = getattr(fallback_dispatcher, "sandbox", None)

    @staticmethod
    def model_tool_registry(registry: Mapping[str, RegisteredTool]) -> dict[str, dict[str, Any]]:
        """Build strict function schemas from registered argument templates."""
        result: dict[str, dict[str, Any]] = {}
        for name, tool in registry.items():
            placeholders = [item[1:-1] for item in tool.argument_template if item.startswith("{") and item.endswith("}")]
            properties = {
                key: {
                    "type": "string",
                    "description": (
                        (
                            "HTTP(S) URL or bare in-scope host for the registered Nikto invocation"
                            if name == "nikto" and key == "target"
                            else f"{key} value for the registered {name} invocation"
                        )
                        + (f"; configured default: {tool.argument_defaults[key]}" if key in tool.argument_defaults else "")
                    ),
                }
                for key in placeholders
            }
            approval = " Human approval is required before execution." if tool.requires_approval else ""
            result[name] = {"definition": {
                "type": "function",
                "function": {
                    "name": name,
                    "description": f"Run registered {tool.risk_level} tool {name} within the configured target scope.{approval}",
                    "parameters": {
                        "type": "object",
                        "properties": properties,
                        "required": [key for key in placeholders if key not in tool.argument_defaults],
                        "additionalProperties": False,
                    },
                },
            }}
        return result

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
            if self.fallback_dispatcher is not None:
                return self.fallback_dispatcher.invoke(tool_name, payload, allowed_tools, task_id=task_id)
            raise ToolExecutionError(f"live tool {tool_name!r} is not registered")
        if tool_name not in set(allowed_tools):
            raise ToolExecutionError(f"live tool {tool_name!r} is not an allowed capability")
        if not task_id:
            raise ToolExecutionError("live tool execution requires a task id")
        if not isinstance(payload, dict):
            raise ToolExecutionError("live tool payload must be an object")

        placeholders = {
            item[1:-1]
            for item in tool.argument_template
            if item.startswith("{") and item.endswith("}")
        }
        required = placeholders - set(tool.argument_defaults)
        if (
            not required.issubset(payload)
            or not set(payload).issubset(placeholders)
            or any(payload[key] != tool.argument_defaults[key] for key in payload if key in tool.argument_defaults)
        ):
            raise ToolExecutionError("live tool payload keys do not match its registered argument template")
        arguments: list[str] = []
        for item in tool.argument_template:
            if item.startswith("{") and item.endswith("}"):
                placeholder = item[1:-1]
                value = payload.get(placeholder, tool.argument_defaults.get(placeholder))
                if not isinstance(value, str):
                    raise ToolExecutionError("live tool argument values must be strings")
                arguments.append(value)
            else:
                arguments.append(item)
        result = self.executor.execute(task_id, tool_name, arguments)
        if result.get("timed_out") or result.get("output_limited") or result.get("returncode") != 0:
            reason = (
                "timeout" if result.get("timed_out")
                else "output_limited" if result.get("output_limited")
                else "nonzero_exit"
            )
            self.executor.state_store.append_task_state_event(task_id, "tool_execution_failed", {
                "tool": tool_name,
                "reason": reason,
                "returncode": result.get("returncode"),
                "timed_out": bool(result.get("timed_out")),
                "output_limited": bool(result.get("output_limited")),
            })
            # A process-level failure is recoverable: return a diagnostic to the
            # agent so it can choose another registered approach. Keep the raw
            # process output in the durable execution event, but never pass it as
            # findings or successful tool output.
            return {
                "tool": tool_name,
                "execution_status": "failed",
                "failure_reason": reason,
                "returncode": result.get("returncode"),
                "timed_out": bool(result.get("timed_out")),
                "output_limited": bool(result.get("output_limited")),
                "diagnostic": str(result.get("stderr") or result.get("stdout") or "")[:600],
            }
        if tool.output_parser and not result.get("timed_out") and result.get("returncode") == 0:
            from .registry import OUTPUT_PARSERS

            try:
                result["parsed_output"] = OUTPUT_PARSERS[tool.output_parser](result.get("stdout", ""))
            except Exception as exc:
                self.executor.state_store.append_task_state_event(task_id, "tool_parsing_failed", {
                    "tool": tool_name,
                    "parser": tool.output_parser,
                    "error_type": type(exc).__name__,
                })
                raise ToolExecutionError(
                    f"registered output parser {tool.output_parser!r} rejected {tool_name!r} output: {exc}"
                ) from exc
            self.executor.state_store.append_task_state_event(task_id, "tool_parsing_succeeded", {
                "tool": tool_name,
                "parser": tool.output_parser,
            })
        # Keep full stdout/stderr in RegisteredToolExecutor's durable event, but
        # pass concise evidence to the model so tool chatter does not crowd out
        # its next decision within the configured context window.
        model_result = dict(result)
        if "parsed_output" in model_result:
            model_result["stdout"] = ""
            model_result["stderr"] = ""
        else:
            model_result["stdout"] = str(model_result.get("stdout", ""))[:1800]
            model_result["stderr"] = str(model_result.get("stderr", ""))[:1200]
        return model_result
