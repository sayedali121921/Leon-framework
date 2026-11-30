"""Native-first parsers with pure-Python fallbacks."""

from __future__ import annotations

import importlib
import importlib.util
import os
from pathlib import Path
import shutil
import struct
from collections import Counter
from typing import Any

from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException


class ParseError(ValueError):
    """Input could not be parsed as the declared security format."""


_NATIVE_DLL_HANDLES: list[object] = []


def _register_native_parser_dll_directories(module_path: str | None) -> None:
    """Expose MinGW's dependent DLLs to Python's secure extension loader."""
    if os.name != "nt":
        return
    candidates: list[Path] = []
    if module_path:
        candidates.append(Path(module_path).resolve().parent)
    compiler = shutil.which("g++")
    if compiler:
        candidates.append(Path(compiler).resolve().parent)
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if entry:
            candidates.append(Path(entry))
    for candidate in candidates:
        if not all((candidate / name).is_file() for name in ("libgcc_s_seh-1.dll", "libstdc++-6.dll", "libwinpthread-1.dll")):
            continue
        try:
            handle = os.add_dll_directory(str(candidate))
        except OSError:
            continue
        _NATIVE_DLL_HANDLES.append(handle)
        return


def _load_native_parser_extension() -> Any | None:
    spec = importlib.util.find_spec("cyber_core")
    if spec is None:
        return None
    _register_native_parser_dll_directories(spec.origin)
    try:
        return importlib.import_module("cyber_core")
    except (ImportError, OSError) as exc:
        raise RuntimeError(
            f"cyber_core was found at {spec.origin}, but its native runtime could not load: {exc}"
        ) from exc


def parse_nmap_xml(xml_text: str) -> dict[str, Any]:
    native = _load_native_parser_extension()
    if native:
        return dict(native.parse_nmap_xml(xml_text))
    try:
        root = ET.fromstring(xml_text)
    except (ET.ParseError, DefusedXmlException) as exc:
        raise ParseError(f"invalid nmap XML: {exc}") from exc
    hosts: list[dict[str, Any]] = []
    for host in root.findall("host"):
        address = next((item.attrib.get("addr") for item in host.findall("address") if item.attrib.get("addr")), None)
        ports = []
        for port in host.findall("./ports/port"):
            try:
                port_number = int(port.attrib["portid"])
            except (KeyError, ValueError) as exc:
                raise ParseError("nmap port requires a numeric portid") from exc
            state = port.find("state")
            service = port.find("service")
            ports.append({
                "port": port_number,
                "protocol": port.attrib.get("protocol", "tcp"),
                "state": state.attrib.get("state", "unknown") if state is not None else "unknown",
                "service": service.attrib.get("name", "unknown") if service is not None else "unknown",
                "product": service.attrib.get("product", "") if service is not None else "",
                "version": service.attrib.get("version", "") if service is not None else "",
            })
        host_status = host.find("status")
        hosts.append({"address": address, "status": host_status.attrib.get("state", "unknown") if host_status is not None else "unknown", "ports": ports})
    return {"parser": "python", "host_count": len(hosts), "hosts": hosts}


def parse_large_log(filepath: str | Path, max_lines: int = 2_000_000) -> dict[str, Any]:
    native = _load_native_parser_extension()
    if native:
        return dict(native.parse_large_log(str(filepath)))
    path = Path(filepath)
    if not path.is_file():
        raise ParseError(f"log file not found: {path}")
    levels: Counter[str] = Counter()
    total = 0
    samples: list[str] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            total += 1
            if total > max_lines:
                raise ParseError(f"log exceeds configured maximum of {max_lines} lines")
            upper = line.upper()
            for level in ("CRITICAL", "ERROR", "WARNING", "WARN", "INFO", "DEBUG"):
                if level in upper:
                    levels[level] += 1
                    if level in {"CRITICAL", "ERROR", "WARNING", "WARN"} and len(samples) < 20:
                        samples.append(line.rstrip()[:1000])
                    break
    return {"parser": "python", "line_count": total, "levels": dict(levels), "notable_samples": samples}


def parse_pcap(filepath: str | Path, max_packets: int = 5_000_000) -> dict[str, Any]:
    """Count PCAP records in a streaming fallback; native mode provides richer fields."""
    native = _load_native_parser_extension()
    if native:
        return dict(native.parse_pcap(str(filepath)))
    path = Path(filepath)
    if not path.is_file():
        raise ParseError(f"pcap file not found: {path}")
    with path.open("rb") as handle:
        header = handle.read(24)
        if len(header) != 24 or header[:4] not in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}:
            raise ParseError("unsupported or invalid PCAP header")
        little_endian = header[:4] in {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"}
        record_format = "<IIII" if little_endian else ">IIII"
        packets = 0
        total_bytes = 0
        while record := handle.read(16):
            if len(record) != 16:
                raise ParseError("truncated PCAP packet header")
            _, _, included_length, original_length = struct.unpack(record_format, record)
            if included_length > original_length:
                raise ParseError("PCAP captured length exceeds original packet length")
            remaining = included_length
            while remaining:
                chunk = handle.read(min(64 * 1024, remaining))
                if not chunk:
                    raise ParseError("truncated PCAP packet payload")
                remaining -= len(chunk)
            packets += 1
            total_bytes += included_length
            if packets > max_packets:
                raise ParseError(f"pcap exceeds configured maximum of {max_packets} packets")
    return {"parser": "python", "packet_count": packets, "captured_bytes": total_bytes}
