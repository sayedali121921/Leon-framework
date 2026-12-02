"""Create a bounded local-first Leon pilot from the audited JSONL catalogs.

The `extract` phase copies selected, sanitized records into this project. The
`normalize` phase reads only that local copy and emits Leon JSONL inputs. No
repository code, templates, payloads, notebooks, or binaries are executed.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Iterable

from framework.knowledge.archive_adapter import canonicalize_archive_record


LOCK_PATH = Path(__file__).with_name("archive_audit") / "source_lock.json"
DATA_DIR = Path(__file__).with_name("data")
CATALOGS = {
    "CheatSheetSeries": ("chunks.jsonl", "vector"),
    "HackTricks": ("HackTricks_final_chunks.jsonl", "vector"),
    "PayloadsAllTheThings": ("PayloadsAllTheThings_chunks.jsonl", "vector"),
    "ExploitDB": ("ExploitDB_exploit_metadata.jsonl", "structured"),
    "Nuclei-Templates": ("Nuclei-Templates_metadata.jsonl", "structured"),
    "SecLists": ("SecLists_catalog.jsonl", "structured"),
    "cvelistV5": ("cvelistV5_retrieval_chunks_final_v3.jsonl", "structured"),
    "kev-data": ("kev-data_chunks.jsonl", "structured"),
    "Security-Datasets": ("Security-Datasets_dataset_catalog.jsonl", "structured"),
    "CTF-Wiki-English": ("CTF-Wiki-English_chunks.jsonl", "vector"),
    "how2heap": ("how2heap_chunks.jsonl", "vector"),
    "GTFOBins": ("GTFOBins_chunks.jsonl", "structured"),
    "LOLBAS": ("LOLBAS_chunks.jsonl", "structured"),
}
LIMITS = {
    "HackTricks": 450,
    "PayloadsAllTheThings": 400,
    "ExploitDB": 300,
    "SecLists": 500,
    "CTF-Wiki-English": 400,
}
_TOPIC_RE = re.compile(
    r"web|network|linux|windows|active.?directory|cloud|api|auth|credential|"
    r"privilege|container|forensic|incident|vulnerab|injection|crypto|wireless|mobile",
    re.IGNORECASE,
)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,8}\b", re.IGNORECASE)


def _read_jsonl(path: Path) -> Iterable[tuple[int, dict[str, Any]]]:
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"{path.name}:{line_number} is not a JSON object")
            yield line_number, row


def _record_text(row: dict[str, Any]) -> str:
    return " ".join(str(row.get(field, "")) for field in (
        "title", "name", "topic", "subdomain", "domain", "source_relative_path", "tags", "description",
    ))


def _score(repository: str, row: dict[str, Any]) -> int:
    text = _record_text(row)
    score = len(_TOPIC_RE.findall(text))
    path = str(row.get("source_relative_path", "")).casefold()
    if repository == "PayloadsAllTheThings":
        selected = ("sql injection", "xss injection", "ssrf", "command injection", "file inclusion", "insecure deserialization", "upload insecure", "authentication", "ldap injection", "xxe")
        score += sum(4 for token in selected if token in path)
    if repository == "HackTricks" and ("src/" in path or "/" in path):
        score += 2
    if repository == "CTF-Wiki-English" and path.endswith(".md"):
        score += 2
    return score


def _structured_projection(repository: str, row: dict[str, Any]) -> dict[str, Any]:
    """Drop executable/payload and dataset-preview fields before copying."""
    if repository == "ExploitDB":
        fields = (
            "document_id", "edb_id", "title", "entry_type", "exploit_type", "platform", "date_published",
            "date_added", "product", "vendor", "vulnerabilities", "cve_ids", "cwe_ids", "summary",
            "impact", "prerequisites", "authentication_requirements", "privilege_requirements", "known_limitations",
            "detection", "mitigations", "remediation", "references", "tags", "topic", "domain", "subdomain",
            "source_relative_path", "source_commit", "source_repository", "content_hash", "validation_status", "verified_flag",
        )
        projected = {key: row[key] for key in fields if key in row}
        projected["content_type"] = "exploit_metadata"
        projected["content"] = "\n".join(f"{key.replace('_', ' ').title()}: {projected[key]}" for key in (
            "edb_id", "title", "entry_type", "exploit_type", "platform", "date_published", "product", "vendor",
            "vulnerabilities", "cve_ids", "summary", "impact", "prerequisites", "mitigations", "remediation",
        ) if projected.get(key) not in (None, "", []))
        return projected
    if repository == "Nuclei-Templates":
        fields = ("document_id", "template_id", "name", "severity", "tags", "description", "classification", "cve_ids", "cwe_ids", "cvss", "references", "remediation", "validation_status", "source_relative_path", "source_commit", "source_repository", "content_hash")
        projected = {key: row[key] for key in fields if key in row}
        metadata = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
        classification = row.get("classification") if isinstance(row.get("classification"), dict) else {}
        projected["severity"] = projected.get("severity") or metadata.get("severity") or classification.get("severity")
        projected["tags"] = projected.get("tags") or metadata.get("tags") or row.get("tags", [])
        projected["title"] = projected.get("name") or projected.get("template_id")
        projected["content_type"] = "nuclei_template_metadata"
        projected["content"] = "\n".join(f"{key.replace('_', ' ').title()}: {projected[key]}" for key in (
            "template_id", "title", "severity", "tags", "description", "cve_ids", "cwe_ids", "cvss", "remediation",
        ) if projected.get(key) not in (None, "", []))
        return projected
    if repository == "Security-Datasets":
        fields = ("dataset_id", "content_type", "data_format", "parse_status", "platform", "line_count", "size_bytes", "mitre_attack_ids", "event_ids", "scenario_path", "copy_path", "source_relative_path", "source_commit", "source_repository", "sha256")
        projected = {key: row[key] for key in fields if key in row}
        projected["content"] = "\n".join(f"{key.replace('_', ' ').title()}: {projected[key]}" for key in fields if projected.get(key) not in (None, "", []))
        projected["content_type"] = "dataset_catalog"
        return projected
    if repository == "SecLists":
        return {**row, "content": None}
    return row


def _is_selected(repository: str, row: dict[str, Any], kev_ids: set[str]) -> bool:
    source_path = str(row.get("source_relative_path", "")).replace("\\", "/")
    if repository == "CheatSheetSeries":
        title = str(row.get("title", "")).casefold()
        return "historical" not in title and "draft" not in title
    if repository in {"HackTricks", "PayloadsAllTheThings", "CTF-Wiki-English"}:
        if repository == "CTF-Wiki-English" and not source_path.casefold().endswith(".md"):
            return False
        return _score(repository, row) > 0
    if repository == "ExploitDB":
        date = str(row.get("date_published", row.get("date_added", "")))
        return len(date) >= 4 and date[:4].isdigit() and int(date[:4]) >= 2015 and bool(row.get("title"))
    if repository == "Nuclei-Templates":
        # Index the sanitized metadata projection for every template, including
        # informational detection templates. Request bodies and code are dropped
        # by _structured_projection and never enter the retrieval catalog.
        return True
    if repository == "SecLists":
        category = str(row.get("category", "")).casefold()
        intended = str(row.get("intended_use", "")).casefold()
        return any(term in category + " " + intended for term in ("password", "discovery", "fuzz", "username", "web", "api", "directory"))
    if repository == "cvelistV5":
        primary_ids = {value.upper() for value in _CVE_RE.findall(str(row.get("document_id", "")) + " " + str(row.get("title", "")))}
        return bool(primary_ids & kev_ids) and str(row.get("record_status", "")).upper() != "REJECTED"
    if repository == "kev-data":
        return True
    if repository == "Security-Datasets":
        # Catalog metadata only. Never copy text previews, notebook cells, or event payloads.
        return True
    if repository == "how2heap":
        return True
    if repository in {"GTFOBins", "LOLBAS"}:
        if repository == "GTFOBins":
            return source_path.startswith("_gtfobins/")
        return source_path.startswith("yml/")
    return False


def extract_archive_slice(metadata_root: Path, output_file: Path) -> dict[str, Any]:
    """Copy curated source rows into the project without altering the archive."""
    lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    commits = {item["name"]: item["source_commit"] for item in lock["repositories"]}
    kev_file = metadata_root / "kev-data_chunks.jsonl"
    kev_ids = {
        match.upper()
        for _, row in _read_jsonl(kev_file)
        for match in _CVE_RE.findall(str(row.get("document_id", "")))
    }
    chosen: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    scanned: Counter[str] = Counter()
    for repository, (filename, _route) in CATALOGS.items():
        path = metadata_root / filename
        if not path.is_file():
            raise FileNotFoundError(path)
        rows: list[tuple[int, dict[str, Any]]] = []
        for line_number, source_row in _read_jsonl(path):
            scanned[repository] += 1
            row = _structured_projection(repository, source_row) if _route == "structured" else dict(source_row)
            row.setdefault("source_repository", repository)
            row.setdefault("source_commit", commits[repository])
            if not _is_selected(repository, row, kev_ids):
                continue
            if row.get("source_commit") != commits[repository]:
                raise ValueError(f"source commit mismatch in {repository}:{line_number}")
            row["archive_row_number"] = line_number
            row["selection_route"] = _route
            rows.append((line_number, row))
        limit = LIMITS.get(repository)
        if limit and len(rows) > limit:
            rows.sort(key=lambda pair: (-_score(repository, pair[1]), str(pair[1].get("source_relative_path", "")), str(pair[1].get("chunk_id", pair[1].get("document_id", "")))))
            rows = rows[:limit]
        chosen[repository] = rows
    output_file.parent.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}
    with output_file.open("w", encoding="utf-8", newline="\n") as handle:
        for repository in CATALOGS:
            rows = chosen[repository]
            counts[repository] = len(rows)
            for _line_number, row in sorted(rows, key=lambda pair: (str(pair[1].get("source_relative_path", "")), str(pair[1].get("chunk_id", pair[1].get("document_id", ""))))):
                handle.write(json.dumps({"repository": repository, "record": row}, ensure_ascii=False, sort_keys=True) + "\n")
    digest = hashlib.sha256(output_file.read_bytes()).hexdigest()
    report = {
        "schema_version": "leon-pentest-pilot-extract-v1",
        "source_catalog_root": "Pentest-Knowledge-Base/Metadata",
        "source_lock": str(LOCK_PATH.relative_to(Path(__file__).parents[2])).replace("\\", "/"),
        "source_commits": commits,
        "scanned_rows": dict(scanned),
        "selected_rows": counts,
        "selected_total": sum(counts.values()),
        "selected_source_slice_sha256": digest,
        "selection_policy": {
            "vector": "Published/curated prose and code examples from OWASP, HackTricks, PayloadsAllTheThings, CTF Wiki Markdown, and how2heap; deterministic topic filters and per-source caps.",
            "structured": "KEV plus corresponding non-rejected CVE records; all Nuclei template metadata with request bodies excluded; catalog-only SecLists; sanitized ExploitDB and dataset metadata; current GTFOBins/LOLBAS records.",
            "excluded": "Nuclei request/template bodies; Security-Datasets previews/notebooks/events; ExploitDB source code/commands; wordlist contents; PDFs; archived LOLBAS rows; oversized or malformed chunk content is filtered during normalization.",
            "evaluation_leakage": "The evaluation questions were not used to select records.",
        },
    }
    report_path = output_file.with_name("extract_report.json")
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def expand_nuclei_metadata(source_slice: Path, metadata_file: Path) -> dict[str, Any]:
    """Add sanitized Nuclei catalog metadata from a project-local audited copy."""
    lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    commits = {item["name"]: item["source_commit"] for item in lock["repositories"]}
    expected_commit = commits["Nuclei-Templates"]
    retained = [
        envelope for _, envelope in _read_jsonl(source_slice)
        if envelope.get("repository") != "Nuclei-Templates"
    ]
    nuclei_rows: list[tuple[str, str, dict[str, Any]]] = []
    for line_number, source_row in _read_jsonl(metadata_file):
        row = _structured_projection("Nuclei-Templates", source_row)
        row.setdefault("source_repository", "Nuclei-Templates")
        row.setdefault("source_commit", expected_commit)
        if row.get("source_commit") != expected_commit:
            raise ValueError(f"source commit mismatch in Nuclei-Templates:{line_number}")
        if not _is_selected("Nuclei-Templates", row, set()):
            continue
        row["archive_row_number"] = line_number
        row["selection_route"] = "structured"
        nuclei_rows.append((
            str(row.get("source_relative_path", "")),
            str(row.get("template_id", row.get("document_id", ""))),
            row,
        ))
    output = source_slice.with_name(source_slice.name + ".refreshing")
    try:
        with output.open("w", encoding="utf-8", newline="\n") as handle:
            for envelope in retained:
                handle.write(json.dumps(envelope, ensure_ascii=False, sort_keys=True) + "\n")
            for _path, _record_id, row in sorted(nuclei_rows, key=lambda item: (item[0], item[1])):
                handle.write(json.dumps({"repository": "Nuclei-Templates", "record": row}, ensure_ascii=False, sort_keys=True) + "\n")
        os.replace(output, source_slice)
    except Exception:
        output.unlink(missing_ok=True)
        raise
    report_path = source_slice.with_name("extract_report.json")
    report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.is_file() else {}
    selected = report.setdefault("selected_rows", {})
    old_nuclei_count = int(selected.get("Nuclei-Templates", 0))
    selected["Nuclei-Templates"] = len(nuclei_rows)
    report["selected_total"] = int(report.get("selected_total", sum(selected.values()))) + len(nuclei_rows) - old_nuclei_count
    report["selected_source_slice_sha256"] = hashlib.sha256(source_slice.read_bytes()).hexdigest()
    report["nuclei_metadata_sha256"] = hashlib.sha256(metadata_file.read_bytes()).hexdigest()
    report.setdefault("selection_policy", {})["structured"] = (
        "KEV plus corresponding non-rejected CVE records; all Nuclei template metadata with request bodies excluded; "
        "catalog-only SecLists; sanitized ExploitDB and dataset metadata; current GTFOBins/LOLBAS records."
    )
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "nuclei_metadata_records": len(nuclei_rows),
        "selected_total": report["selected_total"],
        "selected_source_slice_sha256": report["selected_source_slice_sha256"],
        "nuclei_metadata_sha256": report["nuclei_metadata_sha256"],
    }


def _load_nomic_tokenizer(model_path: Path):
    try:
        from llama_cpp import Llama
    except (ImportError, OSError) as exc:
        raise RuntimeError("normalization requires the project's llama-cpp-python RAG dependency") from exc
    return Llama(model_path=str(model_path), embedding=True, n_ctx=2048, verbose=False)


def _markdown_blocks(text: str) -> list[tuple[str, str]]:
    """Return (kind, text) blocks without splitting fences, tables, or list groups."""
    lines = text.splitlines()
    blocks: list[tuple[str, str]] = []
    pending: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if not line.strip():
            if pending:
                blocks.append(("text", "\n".join(pending).strip()))
                pending = []
            index += 1
            continue
        if re.match(r"^\s*#{1,6}\s+", line):
            if pending:
                blocks.append(("text", "\n".join(pending).strip()))
                pending = []
            blocks.append(("heading", line.rstrip()))
            index += 1
            continue
        if re.match(r"^\s*(`{3,}|~{3,})", line):
            if pending:
                blocks.append(("text", "\n".join(pending).strip()))
                pending = []
            fence = re.match(r"^\s*(`{3,}|~{3,})", line).group(1)
            code = [line]
            index += 1
            while index < len(lines):
                code.append(lines[index])
                closer = re.match(r"^\s*(`{3,}|~{3,})\s*$", lines[index])
                index += 1
                if closer and closer.group(1)[0] == fence[0] and len(closer.group(1)) >= len(fence):
                    break
            blocks.append(("code", "\n".join(code)))
            continue
        if "|" in line and index + 1 < len(lines) and re.match(r"^\s*\|?\s*:?-{3,}", lines[index + 1]):
            if pending:
                blocks.append(("text", "\n".join(pending).strip()))
                pending = []
            table = [line, lines[index + 1]]
            index += 2
            while index < len(lines) and "|" in lines[index] and lines[index].strip():
                table.append(lines[index])
                index += 1
            blocks.append(("table", "\n".join(table)))
            continue
        pending.append(line)
        index += 1
    if pending:
        blocks.append(("text", "\n".join(pending).strip()))
    return blocks


def _split_long_text_block(block: str, tokenizer: Any, max_tokens: int) -> list[str] | None:
    lines = block.splitlines()
    pieces: list[str] = []
    current: list[str] = []
    for line in lines:
        trial = "\n".join(current + [line])
        if len(tokenizer.tokenize(trial.encode("utf-8"), add_bos=False)) <= max_tokens:
            current.append(line)
            continue
        if current:
            pieces.append("\n".join(current))
            current = []
        if len(tokenizer.tokenize(line.encode("utf-8"), add_bos=False)) <= max_tokens:
            current = [line]
            continue
        sentences = re.split(r"(?<=[.!?])\s+", line)
        sentence_buffer: list[str] = []
        for sentence in sentences:
            candidate = " ".join(sentence_buffer + [sentence])
            if len(tokenizer.tokenize(candidate.encode("utf-8"), add_bos=False)) > max_tokens:
                if not sentence_buffer:
                    return None
                pieces.append(" ".join(sentence_buffer))
                sentence_buffer = [sentence]
            else:
                sentence_buffer.append(sentence)
        current = [" ".join(sentence_buffer)] if sentence_buffer else []
    if current:
        pieces.append("\n".join(current))
    return pieces


def _split_markdown(text: str, tokenizer: Any, target_tokens: int, max_tokens: int) -> list[str] | None:
    blocks = _markdown_blocks(text)
    expanded: list[tuple[str, str]] = []
    for kind, block in blocks:
        count = len(tokenizer.tokenize(block.encode("utf-8"), add_bos=False))
        if count <= max_tokens:
            expanded.append((kind, block))
        elif kind in {"code", "table"}:
            return None
        else:
            pieces = _split_long_text_block(block, tokenizer, max_tokens)
            if pieces is None:
                return None
            expanded.extend((kind, piece) for piece in pieces)
    chunks: list[str] = []
    current: list[str] = []
    headings: list[str] = []
    current_headings: list[str] = []
    for kind, block in expanded:
        if kind == "heading":
            level = len(re.match(r"^\s*(#{1,6})", block).group(1))
            headings = [item for item in headings if len(re.match(r"^\s*(#{1,6})", item).group(1)) < level]
            headings.append(block)
        prefix = "\n".join(headings)
        trial_blocks = current + [block]
        trial = "\n\n".join([*([prefix] if prefix and not current else []), *trial_blocks])
        if current and len(tokenizer.tokenize(trial.encode("utf-8"), add_bos=False)) > target_tokens:
            existing_prefix = "\n".join(current_headings)
            chunks.append("\n\n".join([*([existing_prefix] if existing_prefix else []), *current]))
            current = [block]
            current_headings = list(headings)
        else:
            if not current:
                current_headings = list(headings)
            current.append(block)
    if current:
        existing_prefix = "\n".join(current_headings)
        chunks.append("\n\n".join([*([existing_prefix] if existing_prefix else []), *current]))
    if any(len(tokenizer.tokenize(chunk.encode("utf-8"), add_bos=False)) > max_tokens for chunk in chunks):
        return None
    return chunks or [text]


def normalize_source_slice(source_slice: Path, output_dir: Path, model_path: Path, max_tokens: int = 700, target_tokens: int = 550) -> dict[str, Any]:
    """Normalize copied records, enforce Nomic tokenizer limits, split by safe boundaries."""
    tokenizer = _load_nomic_tokenizer(model_path)
    vector_rows: list[dict[str, Any]] = []
    structured_rows: list[dict[str, Any]] = []
    excluded: Counter[str] = Counter()
    source_line_count = 0
    seen_ids: Counter[str] = Counter()
    for line_number, envelope in _read_jsonl(source_slice):
        source_line_count += 1
        repository = envelope["repository"]
        source = envelope["record"]
        if not isinstance(source, dict):
            excluded["invalid_record"] += 1
            continue
        route = str(source.get("selection_route", "vector"))
        ordinal_key = "\0".join((repository, str(source.get("source_relative_path", "")), str(source.get("chunk_id", source.get("document_id", ""))), str(source.get("content_hash", ""))))
        seen_ids[ordinal_key] += 1
        try:
            canonical = canonicalize_archive_record(
                repository,
                source,
                canonical_source_id=str(source.get("canonical_chunk_id")) if source.get("canonical_chunk_id") else None,
                duplicate_ordinal=seen_ids[ordinal_key],
            )
        except ValueError as exc:
            excluded[f"invalid_provenance:{type(exc).__name__}"] += 1
            continue
        canonical["metadata"]["archive_row_number"] = int(source.get("archive_row_number", line_number))
        canonical["metadata"]["selection_route"] = route
        if route == "structured":
            structured_rows.append(canonical)
            continue
        content = str(source.get("content", source.get("text", "")))
        if _has_unclosed_fence(content):
            excluded["unbalanced_code_fence"] += 1
            continue
        citation_header = canonical["document"].split("\n\n", 1)[0]
        header_tokens = len(tokenizer.tokenize((citation_header + "\n\n").encode("utf-8"), add_bos=False))
        # Budget the source text for its citation/provenance header up front. A
        # small reserve covers the derived chunk suffix and metadata prompt.
        body_limit = max_tokens - header_tokens - 16
        if body_limit < 64:
            excluded["citation_header_exceeds_chunk_budget"] += 1
            continue
        body_target = min(target_tokens, max(64, body_limit - 32))
        pieces = _split_markdown(content, tokenizer, body_target, body_limit)
        if pieces is None:
            excluded["oversized_indivisible_block"] += 1
            continue
        for part_index, piece in enumerate(pieces, start=1):
            part_source = dict(source)
            part_source["content"] = piece
            original_id = str(source.get("chunk_id", source.get("document_id", "source-record")))
            canonical = canonicalize_archive_record(
                repository,
                part_source,
                canonical_source_id=f"{original_id}#derived-{part_index:04d}" if len(pieces) > 1 else None,
                duplicate_ordinal=seen_ids[ordinal_key],
            )
            token_count = len(tokenizer.tokenize(("search_document: " + canonical["document"]).encode("utf-8"), add_bos=False))
            if token_count > max_tokens:
                excluded["oversized_after_citation_header"] += 1
                continue
            canonical["metadata"]["nomic_token_count"] = token_count
            if len(pieces) > 1:
                canonical["metadata"]["derived_chunk_index"] = part_index
                canonical["metadata"]["derived_chunk_count"] = len(pieces)
            vector_rows.append(canonical)
    output_dir.mkdir(parents=True, exist_ok=True)
    vector_file = output_dir / "curated_vector_pilot.jsonl"
    structured_file = output_dir / "curated_structured_catalog.jsonl"
    _write_jsonl(vector_file, vector_rows)
    _write_jsonl(structured_file, structured_rows)
    all_ids = [row["id"] for row in vector_rows + structured_rows]
    if len(all_ids) != len(set(all_ids)):
        raise ValueError("canonical document identifiers are not unique")
    report = {
        "schema_version": "leon-pentest-pilot-normalized-v1",
        "source_slice": source_slice.name,
        "source_slice_sha256": hashlib.sha256(source_slice.read_bytes()).hexdigest(),
        "nomic_tokenizer_model": model_path.name,
        "nomic_input_prefix": "search_document: ",
        "max_nomic_tokens": max_tokens,
        "target_nomic_tokens": target_tokens,
        "source_rows": source_line_count,
        "vector_records": len(vector_rows),
        "structured_records": len(structured_rows),
        "excluded_records": dict(excluded),
        "vector_ids_unique": len({row["id"] for row in vector_rows}) == len(vector_rows),
        "all_ids_unique": len(all_ids) == len(set(all_ids)),
        "vector_sha256": hashlib.sha256(vector_file.read_bytes()).hexdigest(),
        "structured_sha256": hashlib.sha256(structured_file.read_bytes()).hexdigest(),
        "citation_policy": "Each indexed document begins with an archive-source citation containing repository, source-relative path, source record ID, and pinned commit.",
    }
    (output_dir / "normalization_report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def _has_unclosed_fence(text: str) -> bool:
    fence: tuple[str, int] | None = None
    for line in text.splitlines():
        match = re.match(r"^\s*(`{3,}|~{3,})", line)
        if not match:
            continue
        marker = match.group(1)
        char = marker[0]
        if fence is None:
            fence = (char, len(marker))
        elif char == fence[0] and len(marker) >= fence[1]:
            fence = None
    return fence is not None


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    extract = commands.add_parser("extract", help="copy curated, sanitized source rows into the project")
    extract.add_argument("--metadata-root", type=Path, required=True)
    extract.add_argument("--output", type=Path, default=DATA_DIR / "selected_source_records.jsonl")
    normalize = commands.add_parser("normalize", help="normalize only the copied source slice")
    normalize.add_argument("--source-slice", type=Path, default=DATA_DIR / "selected_source_records.jsonl")
    normalize.add_argument("--output-dir", type=Path, default=DATA_DIR)
    normalize.add_argument("--model", type=Path, required=True, help="local Nomic Embed v1.5 GGUF used only for token counting")
    normalize.add_argument("--max-tokens", type=int, default=1700)
    normalize.add_argument("--target-tokens", type=int, default=550)
    expand_nuclei = commands.add_parser("expand-nuclei", help="expand sanitized Nuclei metadata from a project-local audited copy")
    expand_nuclei.add_argument("--source-slice", type=Path, default=DATA_DIR / "selected_source_records.jsonl")
    expand_nuclei.add_argument("--metadata-file", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "extract":
        report = extract_archive_slice(args.metadata_root, args.output)
    elif args.command == "normalize":
        report = normalize_source_slice(args.source_slice, args.output_dir, args.model, args.max_tokens, args.target_tokens)
    else:
        report = expand_nuclei_metadata(args.source_slice, args.metadata_file)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
