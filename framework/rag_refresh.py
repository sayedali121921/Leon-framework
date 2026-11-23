"""Explicit, local-file-only snapshot refresh; never used on the query path."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from framework.orchestrator import EventLogger
from framework.adapters.local_embeddings import LocalHashEmbedding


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
        raise RuntimeError("refresh requires `pip install .[rag]`") from exc
    client = chromadb.PersistentClient(path=str(destination))
    collection_version = f"{collection[:40].strip('-_') or 'snapshot'}_{uuid4().hex[:12]}"
    target = client.create_collection(
        collection_version,
        embedding_function=LocalHashEmbedding(),
        metadata={"hnsw:space": "cosine"},
    )
    try:
        if documents:
            target.add(ids=ids, documents=documents, metadatas=metadata)
    except Exception as exc:
        try:
            client.delete_collection(collection_version)
        except Exception as cleanup_error:
            exc.add_note(f"cleanup also failed: {type(cleanup_error).__name__}")
        raise
    manifest = {
        "version": version,
        "refreshed_at": datetime.now(UTC).isoformat(),
        "record_count": len(documents),
        "collection": collection_version,
        "embedding": LocalHashEmbedding().name(),
        "source_file": str(Path(source_file)),
    }
    manifest_path = destination / "snapshot.json"
    temporary_manifest = destination / f".snapshot-{uuid4().hex}.tmp"
    try:
        with temporary_manifest.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(manifest, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_manifest, manifest_path)
    except Exception as exc:
        temporary_manifest.unlink(missing_ok=True)
        try:
            client.delete_collection(collection_version)
        except Exception as cleanup_error:
            exc.add_note(f"cleanup also failed: {type(cleanup_error).__name__}")
        raise
    if logger:
        logger.log("rag_refresh", "ok", {"collection": collection, "path": str(destination), **manifest})
    return manifest
