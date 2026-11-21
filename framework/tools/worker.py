"""Sandbox child process for fixed parser capabilities; never called directly by agents."""

from __future__ import annotations

import argparse
import json
from typing import Any

from .parsers import parse_large_log, parse_nmap_xml, parse_pcap


def run(tool: str, payload: dict[str, Any]) -> dict[str, Any]:
    if tool == "parse_nmap":
        return parse_nmap_xml(str(payload["xml"]))
    if tool == "parse_log":
        return parse_large_log(str(payload["path"]))
    if tool == "parse_pcap":
        return parse_pcap(str(payload["path"]))
    raise ValueError(f"unsupported worker tool: {tool}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", required=True)
    parser.add_argument("--payload", required=True)
    arguments = parser.parse_args()
    print(json.dumps(run(arguments.tool, json.loads(arguments.payload)), sort_keys=True))


if __name__ == "__main__":
    main()

