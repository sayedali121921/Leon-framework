"""Local snapshot retrieval adapters; query paths never call external services."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from pathlib import Path


class RAGError(RuntimeError):
    """A local vector-store or snapshot metadata error."""


class RAGSource(ABC):
    @abstractmethod
    def query(self, text: str, k: int = 5) -> list[str]:
        """Search a pre-populated local snapshot only."""

    @abstractmethod
    def snapshot_info(self) -> dict[str, object]:
        """Describe the static data version used for a response."""


class ChromaRAG(RAGSource):
    """Chroma persistent client rooted in one versioned local snapshot directory."""

    def __init__(self, collection_name: str, persist_dir: str | Path) -> None:
        self.collection_name = collection_name
        self.persist_dir = Path(persist_dir)
        if not self.persist_dir.is_dir():
            raise RAGError(f"local RAG snapshot directory does not exist: {self.persist_dir}")
        try:
            import chromadb
        except ImportError as exc:
            raise RAGError("Chroma support requires `pip install .[rag]`") from exc
        self._client = chromadb.PersistentClient(path=str(self.persist_dir))
        # Query execution must not create or mutate collections.
        try:
            self.collection = self._client.get_collection(collection_name)
        except Exception as exc:
            raise RAGError(f"local collection {collection_name!r} is unavailable") from exc

    def query(self, text: str, k: int = 5) -> list[str]:
        if not text.strip():
            return []
        if k < 1:
            raise ValueError("k must be positive")
        try:
            results = self.collection.query(query_texts=[text], n_results=k)
            documents = results.get("documents", [[]])[0]
        except Exception as exc:
            raise RAGError(f"local Chroma query failed: {exc}") from exc
        return [str(document) for document in documents if document is not None]

    def snapshot_info(self) -> dict[str, object]:
        manifest = self.persist_dir / "snapshot.json"
        info: dict[str, object] = {
            "backend": "chroma",
            "collection": self.collection_name,
            "path": str(self.persist_dir),
            "version": "unversioned",
        }
        if manifest.is_file():
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise RAGError(f"invalid snapshot manifest: {manifest}") from exc
            info.update({key: data[key] for key in ("version", "refreshed_at", "record_count") if key in data})
        return info


class InMemoryRAG(RAGSource):
    """Simple deterministic RAG source for tests and offline demonstrations."""

    def __init__(self, documents: list[str], version: str = "test") -> None:
        self.documents = documents
        self.version = version

    def query(self, text: str, k: int = 5) -> list[str]:
        query_terms = set(text.lower().split())
        ranked = sorted(self.documents, key=lambda doc: len(query_terms & set(doc.lower().split())), reverse=True)
        return ranked[:k]

    def snapshot_info(self) -> dict[str, object]:
        return {"backend": "memory", "version": self.version, "record_count": len(self.documents)}


class UnavailableRAG(RAGSource):
    """Visible startup-degraded RAG binding; it never substitutes live data."""

    def __init__(self, source_name: str, reason: str) -> None:
        self.source_name = source_name
        self.reason = reason

    def query(self, text: str, k: int = 5) -> list[str]:
        raise RAGError(f"local RAG source {self.source_name!r} is unavailable: {self.reason}")

    def snapshot_info(self) -> dict[str, object]:
        return {"backend": "unavailable", "source": self.source_name, "version": "unavailable", "reason": self.reason}
