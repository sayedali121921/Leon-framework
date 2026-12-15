"""Generate llama.cpp GBNF files directly from JSON schemas."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any


JSON_SCHEMA_PRIMITIVE_GBNF_RULES = {
    "string": '"\\"" ( [^"\\\\] | "\\\\" ( ["\\\\/bfnrt] | "u" [0-9a-fA-F]{4} ) )* "\\""',
    "number": "-? (0 | [1-9] [0-9]*) (\\. [0-9]+)? ([eE] [+-]? [0-9]+)?",
    "integer": "-? (0 | [1-9] [0-9]*)",
    "boolean": '"true" | "false"',
    "null": '"null"',
}


def schema_to_gbnf(schema: dict[str, Any]) -> str:
    """Convert the JSON Schema subset used by Leon responses into valid GBNF."""
    rules: list[str] = []
    def build_grammar_rule(node: dict[str, Any]) -> str:
        if "oneOf" in node:
            choices = node["oneOf"]
            if not isinstance(choices, list) or not choices:
                raise ValueError("schema oneOf must be a non-empty list")
            return "(" + " | ".join(build_grammar_rule(choice) for choice in choices) + ")"
        kind = node.get("type")
        if "enum" in node:
            values = node["enum"]
            if not isinstance(values, list) or not values:
                raise ValueError("schema enum must be a non-empty list")
            return "(" + " | ".join(json.dumps(value, ensure_ascii=False) for value in values) + ")"
        if kind == "number" and node.get("minimum") == 0 and node.get("maximum") == 1:
            return '("0" ("." [0-9]+)? | "1" ("." "0"+)? )'
        if kind == "number" and ({"minimum", "maximum"} & set(node)):
            raise ValueError("unsupported numeric bounds for GBNF generation")
        if kind in JSON_SCHEMA_PRIMITIVE_GBNF_RULES:
            return JSON_SCHEMA_PRIMITIVE_GBNF_RULES[kind]
        if kind == "array":
            item = build_grammar_rule(node.get("items", {}))
            if node.get("maxItems") == 1:
                return f'"[" ws ({item})? ws "]"'
            return f'"[" ws ({item} (ws "," ws {item})*)? ws "]"'
        if kind == "object":
            properties = node.get("properties", {})
            required = node.get("required", [])
            if not isinstance(properties, dict) or set(required) != set(properties):
                raise ValueError("GBNF object schemas must require every declared property")
            if node.get("additionalProperties", False) is not False:
                raise ValueError("GBNF object schemas must disable additional properties")
            fields = [f'{json.dumps(key, ensure_ascii=False)} ws ":" ws {build_grammar_rule(value)}' for key, value in properties.items()]
            return '"{" ws ' + ' ws "," ws '.join(fields) + ' ws "}"'
        raise ValueError(f"unsupported JSON Schema type for GBNF: {kind!r}")

    value = build_grammar_rule(schema)
    rules.append(f"root ::= ws {value} ws")
    rules.append('ws ::= [ \\t\\n\\r]*')
    return "\n".join(rules) + "\n"


def write_schema_grammar(
    schema: dict[str, Any], directory: str | Path, name: str, grammar_file: str | Path | None = None,
) -> Path:
    """Write a deterministic grammar file tied to the schema content."""
    safe_name = re.sub(r"[^a-zA-Z0-9_-]+", "_", name).strip("_") or "output"
    fingerprint = hashlib.sha256(json.dumps(schema, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:12]
    path = Path(grammar_file) if grammar_file else Path(directory) / f"{safe_name}-{fingerprint}.gbnf"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(schema_to_gbnf(schema), encoding="utf-8")
    return path
