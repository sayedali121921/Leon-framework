"""Explicit, local-file-only snapshot refresh; never used on the query path."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from framework.orchestrator import EventLogger


def load_jsonl_documents(source_file: str | Path) -> tuple[list[str], list[str], list[dict[str, Any]]]:
    """Load an operator-prepared local JSONL file without any network access."""
    path = Path(source_file)
    if not path.is_file():
        raise FileNotFoundError(path)
    ids: list[str] = []
    documents: list[str] = []
    metadata: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        record = json.loads(line)
        document = record.get("document")
        if not isinstance(document, str) or not document.strip():
            raise ValueError(f"line {number} requires a non-empty document")
        ids.append(str(record.get("id", f"record-{number}")))
        documents.append(document)
        metadata.append(dict(record.get("metadata", {})))
    if len(ids) != len(set(ids)):
        raise ValueError("document ids must be unique")
    return ids, documents, metadata


def refresh_chroma_snapshot(
    source_file: str | Path,
    persist_dir: str | Path,
    collection: str,
    version: str,
    logger: EventLogger | None = None,
) -> dict[str, Any]:
    """Replace one local Chroma collection from a declared, versioned local source."""
    if not version.strip():
        raise ValueError("a non-empty snapshot version is required")
    ids, documents, metadata = load_jsonl_documents(source_file)
    destination = Path(persist_dir)
    destination.mkdir(parents=True, exist_ok=True)
    try:
        import chromadb
    except ImportError as exc:
        raise RuntimeError("refresh requires `pip install .[rag]") from exc
    client = chromadb.PersistentClient(path=str(destination))
    try:
        client.delete_collection(collection)
    except Exception:
        pass  # First refresh has no prior collection; this never hides a logged refresh result.
    target = client.create_collection(collection)
    if documents:
        target.add(ids=ids, documents=documents, metadatas=metadata)
    manifest = {
        "version": version,
        "refreshed_at": datetime.now(UTC).isoformat(),
        "record_count": len(documents),
        "source_file": str(Path(source_file)),
    }
    (destination / "snapshot.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    if logger:
        logger.log("rag_refresh", "ok", {"collection": collection, "path": str(destination), **manifest})
    return manifest

