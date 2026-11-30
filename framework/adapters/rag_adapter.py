"""Local snapshot retrieval adapters; query paths never call external services."""

from __future__ import annotations

import json
import os
from abc import ABC, abstractmethod
from pathlib import Path
from collections.abc import Mapping

from framework.adapters.local_embeddings import EMBEDDING_NAME, ExplicitHashEmbedding, NomicGGUFEmbedding


class RAGError(RuntimeError):
    """A local vector-store or snapshot metadata error."""


def _select_relevant_documents(query: str, documents: list[str]) -> list[str]:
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


class ScopedRAG(RAGSource):
    """Query only the collections explicitly granted to one agent."""

    def __init__(self, sources: Mapping[str, RAGSource]) -> None:
        if not sources:
            raise ValueError("a scoped RAG binding requires at least one source")
        self.sources = dict(sources)

    def query(self, text: str, k: int = 5) -> list[str]:
        documents = []
        per_source = max(1, k // len(self.sources))
        for source in self.sources.values():
            documents.extend(source.query(text, k=per_source))
        return documents[:k]

    def snapshot_info(self) -> dict[str, object]:
        return {"backend": "scoped", "sources": {name: source.snapshot_info() for name, source in self.sources.items()}}


class ChromaRAG(RAGSource):
    """Chroma persistent client rooted in one versioned local snapshot directory."""

    def __init__(self, collection_name: str, persist_dir: str | Path, explicit_hash: bool = False) -> None:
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
        explicit_hash = explicit_hash or os.environ.get("CYBER_AGENT_EMBEDDING_MODE") == "hash"
        embedding = ExplicitHashEmbedding() if explicit_hash else NomicGGUFEmbedding()
        if explicit_hash:
            if manifest.get("embedding") not in {EMBEDDING_NAME, embedding.name()}:
                raise RAGError("the source snapshot is not a Nomic snapshot and cannot be copied into the explicit hash index")
        elif manifest.get("embedding") != embedding.name():
            raise RAGError("snapshot embeddings are missing or incompatible; rebuild the snapshot with cyber-agent rag-refresh")
        self._active_manifest = {**manifest, "embedding": embedding.name(), **({"degraded": True} if explicit_hash else {})}
        source_collection = str(manifest.get("collection", collection_name))
        self.active_collection_name = (
            source_collection if manifest.get("embedding") == embedding.name()
            else f"{source_collection}__explicit_hash_v1"
        ) if explicit_hash else source_collection
        self.embedding = embedding
        # Query execution must not create or mutate collections.
        try:
            if explicit_hash and manifest.get("embedding") == embedding.name():
                self.collection = self._client.get_collection(self.active_collection_name, embedding_function=self.embedding)
            elif explicit_hash:
                self.collection = self._prepare_hash_collection(source_collection)
            else:
                self.collection = self._client.get_collection(self.active_collection_name, embedding_function=self.embedding)
        except RAGError:
            raise
        except Exception as exc:
            raise RAGError(f"local collection {self.active_collection_name!r} is unavailable") from exc

    def _prepare_hash_collection(self, source_name: str):
        try:
            source = self._client.get_collection(source_name)
            source_count = source.count()
            try:
                target = self._client.get_collection(self.active_collection_name)
                if target.count() == source_count:
                    return target
                self._client.delete_collection(self.active_collection_name)
            except Exception:
                pass
            target = self._client.create_collection(
                self.active_collection_name,
                metadata={"hnsw:space": "cosine", "embedding": self.embedding.name(), "degraded": True},
            )
            for offset in range(0, source_count, 128):
                batch = source.get(limit=128, offset=offset, include=["documents", "metadatas"])
                documents = batch.get("documents") or []
                if not documents:
                    continue
                target.add(
                    ids=batch.get("ids", []), documents=documents,
                    metadatas=batch.get("metadatas"),
                    embeddings=self.embedding.embed_documents([str(document or "") for document in documents]),
                )
            return target
        except Exception as exc:
            raise RAGError(f"Could not build the separate reduced hash index from {source_name!r}: {exc}") from exc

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
        return _select_relevant_documents(text, [str(document) for document in documents if document is not None])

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

    def __init__(self, source_name: str, reason: str, hash_fallback=None, nomic_fallback=None) -> None:
        self.source_name = source_name
        self.reason = reason
        self.hash_fallback = hash_fallback
        self.nomic_fallback = nomic_fallback
        self._hash_source: RAGSource | None = None
        self._nomic_source: RAGSource | None = None

    def query(self, text: str, k: int = 5) -> list[str]:
        if os.environ.get("CYBER_AGENT_EMBEDDING_MODE") == "hash" and self.hash_fallback is not None:
            if self._hash_source is None:
                self._hash_source = self.hash_fallback()
            return self._hash_source.query(text, k)
        if self.nomic_fallback is not None:
            if self._nomic_source is None:
                try:
                    self._nomic_source = self.nomic_fallback()
                except RAGError as exc:
                    self.reason = str(exc)
                    raise RAGError(f"local RAG source {self.source_name!r} is unavailable: {self.reason}") from exc
            return self._nomic_source.query(text, k)
        raise RAGError(f"local RAG source {self.source_name!r} is unavailable: {self.reason}")

    def snapshot_info(self) -> dict[str, object]:
        if os.environ.get("CYBER_AGENT_EMBEDDING_MODE") == "hash" and self.hash_fallback is not None:
            if self._hash_source is None:
                self._hash_source = self.hash_fallback()
            return self._hash_source.snapshot_info()
        if self._nomic_source is not None:
            return self._nomic_source.snapshot_info()
        return {"backend": "unavailable", "source": self.source_name, "version": "unavailable", "reason": self.reason}
