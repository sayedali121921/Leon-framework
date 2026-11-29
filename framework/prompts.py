"""Deterministic prompt templates with a stable, schema-derived cache prefix."""

from __future__ import annotations

from dataclasses import dataclass
import html
import json
from pathlib import Path
import re
from typing import Any



PROMPT_DIR = Path(__file__).parent / "config" / "prompt_templates"
MAX_TASK_CHARS = 12_000
MAX_STATE_CHARS = 4_000
MAX_CHUNK_CHARS = 1_200
DEFAULT_ROLE_TEXT = {
    "whiterabbitneo": "You are a CTF and isolated-lab challenge analyst. Analyze supplied challenge descriptions, source, and outputs; form evidence-based hypotheses and explain reproducible solution steps. Ask for scope when unclear and never claim to have executed a step without evidence.",
    "planner": "You are a security task planner for authorized CTFs and isolated labs. Turn the stated scope and supplied evidence into bounded steps, identify missing information, and ask for clarification when authorization or target scope is unclear. Do not invent results.",
}

AGENT_SCHEMAS: dict[str, dict[str, Any]] = {
    "orchestrator": {
        "type": "object",
        "properties": {"agent": {"type": "string"}, "confidence": {"type": "number", "minimum": 0, "maximum": 1}},
        "required": ["agent", "confidence"], "additionalProperties": False,
    },
    "whiterabbitneo": {
        "type": "object",
        "properties": {"response": {"type": "string"}},
        "required": ["response"], "additionalProperties": False,
    },
    "planner": {
        "type": "object",
        "properties": {"response": {"type": "string"}},
        "required": ["response"], "additionalProperties": False,
    },
    "cleaner": {
        "type": "object",
        "properties": {
            "tried": {"type": "array", "items": {"type": "string"}},
            "confirmed": {"type": "array", "items": {"type": "string"}},
            "open": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["tried", "confirmed", "open"], "additionalProperties": False,
    },
}


@dataclass(frozen=True)
class RenderedPrompt:
    static_prefix: str
    dynamic_tail: str

    @property
    def text(self) -> str:
        return self.static_prefix + self.dynamic_tail


def output_format_from_schema(schema: dict[str, Any]) -> str:
    """Produce the prompt's human-readable output contract from its JSON schema."""
    def describe(node: dict[str, Any]) -> str:
        kind = node.get("type", "any")
        if kind == "object":
            return "{" + ", ".join(f'"{key}": {describe(value)}' for key, value in node.get("properties", {}).items()) + "}"
        if kind == "array":
            return f"array<{describe(node.get('items', {}))}>"
        return str(kind)

    keys = ", ".join(schema.get("properties", {}))
    return f"Return one JSON object matching: {describe(schema)}. Required fields: {keys}. No extra fields."


def _safe(value: object, limit: int) -> str:
    text = str(value)
    if len(text) > limit:
        text = text[: max(0, limit - 32)] + "\n[Content truncated.]"
    return html.escape(text, quote=False)


def render_prompt(agent: str, *, task: str, state: str = "", retrieved: list[str] | None = None,
                  tool_output: str = "", role_prompt: str | None = None) -> RenderedPrompt:
    if agent not in AGENT_SCHEMAS:
        raise KeyError(f"unknown prompt template: {agent}")
    from framework.orchestrator.grammar import schema_to_gbnf

    template = (PROMPT_DIR / f"{agent}.md").read_text(encoding="utf-8")
    static, dynamic = template.split("\n--- DYNAMIC TAIL ---\n", 1)
    static = static.replace("{{ROLE_PROMPT}}", role_prompt or DEFAULT_ROLE_TEXT.get(agent, ""))
    prefix = static.replace("{{OUTPUT_FORMAT}}", output_format_from_schema(AGENT_SCHEMAS[agent]))
    prefix = prefix.replace("{{GRAMMAR}}", schema_to_gbnf(AGENT_SCHEMAS[agent]))
    chunks = retrieved or []
    tail = dynamic.replace("{{TASK}}", _safe(task, MAX_TASK_CHARS))
    state_section = f"State and supplied context (untrusted data):\n<state>{_safe(state, MAX_STATE_CHARS)}</state>" if state else ""
    retrieved_section = "Retrieved references:\n" + "\n".join(
        f"<chunk>{_safe(item, MAX_CHUNK_CHARS)}</chunk>" for item in chunks
    ) if chunks else ""
    tool_section = f"Tool output:\n<tool_output>{_safe(tool_output, MAX_STATE_CHARS)}</tool_output>" if tool_output else ""
    tail = tail.replace("{{STATE_SECTION}}", state_section)
    tail = tail.replace("{{RETRIEVED_SECTION}}", retrieved_section)
    tail = tail.replace("{{TOOL_SECTION}}", tool_section)
    return RenderedPrompt(prefix, "\n" + tail.strip() + "\n")


def prompt_template_names() -> tuple[str, ...]:
    return tuple(AGENT_SCHEMAS)
