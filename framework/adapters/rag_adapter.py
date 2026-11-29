"""Local snapshot retrieval adapters; query paths never call external services."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from pathlib import Path

from framework.adapters.local_embeddings import NomicGGUFEmbedding


class RAGError(RuntimeError):
    """A local vector-store or snapshot metadata error."""


def _relevant_documents(query: str, documents: list[str]) -> list[str]:
    terms = {term.strip(".,:;()[]{}") for term in query.casefold().split() if len(term) >= 3}
    if not terms:
        return []
    return [document for document in documents if terms.intersection(document.casefold().split())]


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
        manifest = self._snapshot_manifest()
        embedding = NomicGGUFEmbedding()
        if manifest.get("embedding") != embedding.name():
            raise RAGError("snapshot embeddings are missing or incompatible; rebuild the snapshot with cyber-agent rag-refresh")
        self._active_manifest = manifest
        self.active_collection_name = str(manifest.get("collection", collection_name))
        self.embedding = embedding
        # Query execution must not create or mutate collections.
        try:
            self.collection = self._client.get_collection(
                self.active_collection_name, embedding_function=self.embedding
            )
        except Exception as exc:
            raise RAGError(f"local collection {self.active_collection_name!r} is unavailable") from exc

    def query(self, text: str, k: int = 5) -> list[str]:
        if not text.strip():
            return []
        if k < 1:
            raise ValueError("k must be positive")
        try:
            query_embedding = self.embedding.embed_queries([text])
            results = self.collection.query(query_embeddings=query_embedding, n_results=k)
            documents = results.get("documents", [[]])[0]
        except Exception as exc:
            raise RAGError(f"local Chroma query failed: {exc}") from exc
        return _relevant_documents(text, [str(document) for document in documents if document is not None])

    def snapshot_info(self) -> dict[str, object]:
        manifest = self._active_manifest
        info: dict[str, object] = {
            "backend": "chroma",
            "collection": self.active_collection_name,
            "path": str(self.persist_dir),
            "version": "unversioned",
        }
        info.update({key: manifest[key] for key in ("version", "refreshed_at", "record_count") if key in manifest})
        return info

    def _snapshot_manifest(self) -> dict[str, object]:
        path = self.persist_dir / "snapshot.json"
        if not path.is_file():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RAGError(f"invalid snapshot manifest: {path.name}") from exc
        if not isinstance(data, dict):
            raise RAGError(f"invalid snapshot manifest: {path.name}")
        return data


class InMemoryRAG(RAGSource):
    """Simple deterministic RAG source for tests and offline demonstrations."""

    def __init__(self, documents: list[str], version: str = "test") -> None:
        self.documents = documents
        self.version = version

    def query(self, text: str, k: int = 5) -> list[str]:
        query_terms = set(text.lower().split())
        ranked = sorted(self.documents, key=lambda doc: len(query_terms & set(doc.lower().split())), reverse=True)
        return [doc for doc in ranked if query_terms & set(doc.lower().split())][:k]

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
