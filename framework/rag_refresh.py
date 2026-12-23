"""Explicit, local-file-only snapshot refresh; never used on the query path."""

from __future__ import annotations

import json
import os
import threading
from contextlib import contextmanager
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from framework.orchestrator import EventLogger
from framework.adapters.local_embeddings import ExplicitHashEmbedding, NomicGGUFEmbedding

RAG_REFRESH_BATCH_SIZE = 128
_SNAPSHOT_UPDATE_LOCK = threading.Lock()


@contextmanager
def _snapshot_update_lock(destination: Path) -> Iterator[None]:
    """Serialize manifest/history updates across threads and refresh processes."""
    lock_path = destination / ".snapshot-update.lock"
    with _SNAPSHOT_UPDATE_LOCK, lock_path.open("a+b") as lock_file:
        if os.name == "nt":
            import msvcrt

            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.write(b"\0")
                lock_file.flush()
            lock_file.seek(0)
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _read_manifest(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"invalid RAG snapshot manifest: {path.name}") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"invalid RAG snapshot manifest: {path.name}")
    return value


def _write_json_atomically(path: Path, payload: object) -> None:
    temporary = path.parent / f".{path.stem}-{uuid4().hex}.tmp"
    try:
        with temporary.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _append_history(history: list[dict[str, Any]], manifest: dict[str, Any] | None) -> list[dict[str, Any]]:
    if manifest is None:
        return history
    signature = (manifest.get("collection"), manifest.get("version"))
    if not any((item.get("collection"), item.get("version")) == signature for item in history):
        history.append(dict(manifest))
    return history


def _read_history(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        history = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("invalid RAG snapshot history") from exc
    if not isinstance(history, list) or any(not isinstance(item, dict) for item in history):
        raise RuntimeError("invalid RAG snapshot history")
    return history


def _iter_jsonl_documents(source_file: str | Path) -> Iterator[tuple[str, str, dict[str, Any]]]:
    """Yield validated local records while retaining only the seen ID set."""
    path = Path(source_file)
    if not path.is_file():
        raise FileNotFoundError(path)
    seen_ids: set[str] = set()
    with path.open("r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            record = json.loads(line)
            document = record.get("document")
            if not isinstance(document, str) or not document.strip():
                raise ValueError(f"line {number} requires a non-empty document")
            record_id = str(record.get("id", f"record-{number}"))
            if record_id in seen_ids:
                raise ValueError("document ids must be unique")
            seen_ids.add(record_id)
            yield record_id, document, dict(record.get("metadata", {}))


def load_jsonl_documents(source_file: str | Path) -> tuple[list[str], list[str], list[dict[str, Any]]]:
    """Load an operator-prepared local JSONL file without any network access."""
    ids: list[str] = []
    documents: list[str] = []
    metadata: list[dict[str, Any]] = []
    for record_id, document, record_metadata in _iter_jsonl_documents(source_file):
        ids.append(record_id)
        documents.append(document)
        metadata.append(record_metadata)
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
    source_path = Path(source_file)
    if not source_path.is_file():
        raise FileNotFoundError(source_path)
    destination = Path(persist_dir)
    destination.mkdir(parents=True, exist_ok=True)
    try:
        import chromadb
    except ImportError as exc:
        raise RuntimeError("refresh requires `pip install .[rag]`") from exc
    client = chromadb.PersistentClient(path=str(destination))
    degraded_hash = os.environ.get("CYBER_AGENT_EMBEDDING_MODE") == "hash"
    embedding = ExplicitHashEmbedding() if degraded_hash else NomicGGUFEmbedding()
    manifest_path = destination / "snapshot.json"
    history_path = destination / "snapshot_history.json"
    collection_version = f"{collection[:40].strip('-_') or 'snapshot'}_{uuid4().hex[:12]}"
    target = client.create_collection(
        collection_version,
        embedding_function=embedding,
        metadata={"hnsw:space": "cosine"},
    )
    batch_ids: list[str] = []
    batch_documents: list[str] = []
    batch_metadata: list[dict[str, Any]] = []
    record_count = 0

    def flush_batch() -> None:
        if not batch_documents:
            return
        target.add(
            ids=batch_ids,
            documents=batch_documents,
            embeddings=embedding.embed_documents(batch_documents),
            metadatas=batch_metadata,
        )
        batch_ids.clear()
        batch_documents.clear()
        batch_metadata.clear()

    try:
        for record_id, document, record_metadata in _iter_jsonl_documents(source_path):
            batch_ids.append(record_id)
            batch_documents.append(document)
            batch_metadata.append(record_metadata)
            record_count += 1
            if len(batch_documents) >= RAG_REFRESH_BATCH_SIZE:
                flush_batch()
        flush_batch()
    except Exception as exc:
        try:
            client.delete_collection(collection_version)
        except Exception as cleanup_error:
            exc.add_note(f"cleanup also failed: {type(cleanup_error).__name__}")
        raise
    manifest = {
        "version": version,
        "refreshed_at": datetime.now(UTC).isoformat(),
        "record_count": record_count,
        "collection": collection_version,
        "embedding": embedding.name(),
        "source_file": str(Path(source_file)),
    }
    if degraded_hash:
        manifest["degraded"] = True
    else:
        manifest["embedding_model"] = str(embedding.model_path)
    try:
        with _snapshot_update_lock(destination):
            # Read the active pointer and history only after acquiring the lock:
            # another refresh may have switched snapshots while this one indexed.
            active_manifest = _read_manifest(manifest_path)
            history = _append_history(_read_history(history_path), active_manifest)
            # Persist the old active snapshot before switching the pointer. If
            # the process stops between these writes, the old collection stays active.
            if history:
                _write_json_atomically(history_path, history)
            _write_json_atomically(manifest_path, manifest)
    except Exception as exc:
        try:
            client.delete_collection(collection_version)
        except Exception as cleanup_error:
            exc.add_note(f"cleanup also failed: {type(cleanup_error).__name__}")
        raise
    if logger:
        logger.log("rag_refresh", "ok", {"collection": collection, "path": str(destination), **manifest})
    return manifest


def rollback_chroma_snapshot(
    persist_dir: str | Path,
    version: str,
    logger: EventLogger | None = None,
) -> dict[str, Any]:
    """Atomically reactivate a retained snapshot without deleting any collections."""
    if not version.strip():
        raise ValueError("a non-empty snapshot version is required")
    destination = Path(persist_dir)
    manifest_path = destination / "snapshot.json"
    history_path = destination / "snapshot_history.json"
    if _read_manifest(manifest_path) is None:
        raise RuntimeError("no active RAG snapshot is available to roll back")
    with _snapshot_update_lock(destination):
        active = _read_manifest(manifest_path)
        if active is None:
            raise RuntimeError("no active RAG snapshot is available to roll back")
        history = _read_history(history_path)
        candidates = [item for item in history if item.get("version") == version]
        if not candidates:
            raise ValueError(f"snapshot version {version!r} is not retained")
        target = candidates[-1]
        try:
            import chromadb
        except ImportError as exc:
            raise RuntimeError("rollback requires `pip install .[rag]`") from exc
        client = chromadb.PersistentClient(path=str(destination))
        try:
            client.get_collection(str(target["collection"]))
        except Exception as exc:
            raise RuntimeError(f"retained snapshot collection {target.get('collection')!r} is unavailable") from exc
        history = _append_history(history, active)
        _write_json_atomically(history_path, history)
        _write_json_atomically(manifest_path, target)
    if logger:
        logger.log("rag_rollback", "ok", {"path": str(destination), "from": active, "to": target})
    return target
