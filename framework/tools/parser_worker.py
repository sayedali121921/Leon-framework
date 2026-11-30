"""Sandbox child process for fixed parser capabilities; never called directly by agents."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .parsers import parse_large_log, parse_nmap_xml, parse_pcap


def _resolve_approved_input_file(value: Any, input_root: Path) -> str:
    if not isinstance(value, str) or not value.strip() or Path(value).is_absolute() or Path(value).drive:
        raise ValueError("file parser paths must be non-empty and relative to data/inputs")
    root = input_root.resolve()
    try:
        path = (root / value).resolve(strict=True)
    except OSError as exc:
        raise ValueError("input file is unavailable") from exc
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError("file parser path must resolve to a file under data/inputs")
    if path.stat().st_size > 128 * 1024 * 1024:
        raise ValueError("file parser input exceeds the 128 MiB limit")
    return str(path)


def run_parser_tool(tool: str, payload: dict[str, Any], input_root: Path = Path("data/inputs")) -> dict[str, Any]:
    if tool == "parse_nmap":
        return parse_nmap_xml(str(payload["xml"]))
    if tool == "parse_log":
        return parse_large_log(_resolve_approved_input_file(payload.get("path"), input_root))
    if tool == "parse_pcap":
        return parse_pcap(_resolve_approved_input_file(payload.get("path"), input_root))
    raise ValueError(f"unsupported worker tool: {tool}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", required=True)
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("--max-mem-mb", type=int, default=256)
    parser.add_argument("--input-root", type=Path, default=Path("data/inputs"))
    arguments = parser.parse_args()
    if os.name == "posix":
        import resource

        memory = arguments.max_mem_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        resource.setrlimit(resource.RLIMIT_CPU, (arguments.timeout, arguments.timeout))
    print(json.dumps(run_parser_tool(arguments.tool, json.load(sys.stdin), arguments.input_root), sort_keys=True))


if __name__ == "__main__":
    main()
