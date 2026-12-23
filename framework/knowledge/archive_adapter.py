"""Canonical, provenance-preserving adapter for audited archive records."""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import re
from urllib.parse import quote
from typing import Any


SCHEMA_VERSION = "leon-pentest-archive-v1"
PARSER_VERSION = "archive-adapter-v1"
_CITATION_RE = re.compile(r"\[(?:archive|snapshot)-source:[^\]\r\n]+\]")


class ArchiveSourceError(ValueError):
    """An archive record lacks fields needed for stable ingestion or provenance."""


def _first(record: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        value = record.get(key)
        if value is not None and value != "":
            return value
    return None


def _string(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return "" if value is None else str(value)


def _body(record: Mapping[str, Any]) -> str:
    value = _first(record, "content", "text", "retrieval_text", "description", "text_preview")
    if isinstance(value, str) and value.strip():
        return value.strip()
    # Catalog records are structured data. Render only their identifying fields;
    # never embed raw wordlist entries or opaque dataset contents by accident.
    if record.get("content_type") == "wordlist_catalog":
        fields = (
            ("filename", "Filename"), ("category", "Category"),
            ("line_count", "Line count"), ("encoding", "Encoding"),
            ("intended_use", "Intended use"), ("description", "Description"),
            ("relative_path", "Wordlist path"), ("sha256", "File SHA-256"),
        )
        rendered = [f"{label}: {_string(record[key])}" for key, label in fields if record.get(key) not in (None, "")]
        if rendered:
            return "\n".join(rendered)
    raise ArchiveSourceError("record has no non-empty supported retrieval body")


def _safe_token(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.casefold()).strip("-") or "record"


def canonicalize_archive_record(
    repository: str,
    record: Mapping[str, Any],
    *,
    source_commit: str | None = None,
    canonical_source_id: str | None = None,
    duplicate_ordinal: int = 1,
) -> dict[str, Any]:
    """Convert one audited JSONL row to Leon's `{id, document, metadata}` contract.

    The source's body/hash/ID are preserved separately from canonical fields. An
    occurrence ordinal is required when an input catalog contains byte-identical
    rows with the same source path and original ID.
    """
    if not repository.strip():
        raise ArchiveSourceError("source repository is required")
    if duplicate_ordinal < 1:
        raise ArchiveSourceError("duplicate_ordinal must be positive")
    source_path = _string(_first(record, "source_relative_path", "relative_path", "source_path", "copy_path", "scenario_path"))
    if not source_path:
        raise ArchiveSourceError("source-relative path is required")
    commit = _string(source_commit or record.get("source_commit"))
    if not commit:
        raise ArchiveSourceError("pinned source commit is required")
    original_id = _string(_first(
        record, "chunk_id", "document_id", "dataset_id", "template_id", "cve_id", "id",
    ))
    if not original_id:
        raise ArchiveSourceError("source record identifier is required")
    ingestion_id = _string(canonical_source_id or record.get("canonical_chunk_id")) or original_id
    content = _body(record)
    body_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
    identity = "\0".join((repository, commit, source_path, ingestion_id, body_hash, str(duplicate_ordinal)))
    stable_id = f"leon-archive-{_safe_token(repository)}-{hashlib.sha256(identity.encode('utf-8')).hexdigest()[:32]}"
    citation_path = quote(source_path.replace("\\", "/"), safe="/.-_~")
    citation = f"[archive-source:{repository}:{citation_path}#{quote(original_id, safe='.-_')}@{commit}]"
    title = _string(_first(record, "title", "document_title", "filename", "template_id", "dataset_id"))
    topic = _string(_first(record, "topic", "subdomain", "category", "tags"))
    content_type = _string(_first(record, "content_type")) or "unknown"
    language = _string(_first(record, "language", "code_language")) or None
    metadata: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "parser_version": PARSER_VERSION,
        "document_id": stable_id,
        "source_document_id": _string(_first(record, "document_id", "dataset_id")) or original_id,
        "source_chunk_id": _string(record.get("chunk_id")) or None,
        "source_record_id": original_id,
        "canonical_source_id": ingestion_id,
        "content_type": content_type,
        "source_repository": repository,
        "source_path": source_path,
        "source_relative_path": source_path,
        "source_commit": commit,
        "source_content_hash": _string(_first(record, "content_hash", "sha256", "source_sha256")) or None,
        "source_hash": _string(_first(record, "source_sha256", "sha256")) or None,
        "content_hash": body_hash,
        "citation": citation,
        "document_title": title or None,
        "title": title or None,
        "section_title": _string(_first(record, "section_title", "section")) or None,
        "topic": topic or None,
        "subtopic": _string(_first(record, "subdomain")) or None,
        "domain": _string(_first(record, "domain")) or None,
        "language": language,
        "chunk_index": record.get("chunk_index"),
        "document_status": _string(_first(record, "document_status", "source_status", "status")) or None,
        "retrieval_path": _retrieval_path(repository, content_type),
    }
    for key in ("template_id", "severity", "cve_id", "record_status", "published_date", "modified_date", "platform", "line_count", "file_format", "topic_id"):
        value = record.get(key)
        if isinstance(value, (str, int, float, bool)) and value != "":
            metadata[key] = value
    for key in ("tags", "references", "mitre_attack_ids", "event_ids"):
        value = record.get(key)
        if isinstance(value, list):
            metadata[key] = ", ".join(_string(item) for item in value)
    document = f"Source citation: {citation}\nSource: {repository} / {source_path} @ {commit}\nTitle: {title or original_id}\n\n{content}"
    # Chroma metadata accepts scalar values and homogeneous scalar lists, but
    # rejects nulls and nested objects. Canonical records therefore omit
    # unavailable fields while preserving their raw source object upstream.
    metadata = {key: value for key, value in metadata.items() if value is not None}
    return {"id": stable_id, "document": document, "metadata": metadata}


def validate_source_citations(response: str, retrieved_documents: list[str]) -> dict[str, Any]:
    """Check that cited archive or snapshot records were present in this response's context.

    This verifies citation identity and provenance resolution, not whether each
    natural-language claim is entailed by that source.
    """
    allowed = sorted({citation for document in retrieved_documents for citation in _CITATION_RE.findall(document)})
    cited = sorted(set(_CITATION_RE.findall(response)))
    unknown = sorted(set(cited) - set(allowed))
    missing = bool(allowed) and not cited
    status = "invalid" if unknown else "no_sources" if not allowed else "missing" if missing else "valid"
    return {
        "status": status,
        "validation_type": "citation_membership_only",
        "claim_entailment": "not_assessed",
        "retrieved_citations": allowed,
        "cited_citations": cited,
        "unknown_citations": unknown,
    }


def _retrieval_path(repository: str, content_type: str) -> str:
    if repository in {"cvelistV5", "kev-data", "ExploitDB", "Nuclei-Templates", "SecLists", "Security-Datasets", "GTFOBins", "LOLBAS"}:
        return "structured_catalog"
    if content_type in {"nuclei_template", "wordlist_catalog", "cve_record", "kev_record", "exploit_metadata", "dataset_catalog"}:
        return "structured_catalog"
    return "vector_prose"
