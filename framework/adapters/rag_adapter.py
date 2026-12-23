"""Local snapshot retrieval adapters; query paths never call external services."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import hashlib
import threading
from abc import ABC, abstractmethod
from pathlib import Path
from collections.abc import Callable, Mapping

from framework.adapters.local_embeddings import EMBEDDING_NAME, ExplicitHashEmbedding, NomicGGUFEmbedding


class RAGError(RuntimeError):
    """A local vector-store or snapshot metadata error."""


def _select_relevant_documents(query: str, documents: list[str]) -> list[str]:
    terms = {term.strip(".,:;()[]{}") for term in query.casefold().split() if len(term) >= 3}
    if not terms:
        return []
    return [document for document in documents if terms.intersection(document.casefold().split())]


def _annotate_kev_membership(document: str) -> str:
    """Make the authoritative CVE ID explicit without treating cross-references as KEV entries."""
    match = re.match(r"^(CISA Known Exploited Vulnerability:\s*CVE-\d{4}-\d{4,8})(?=\s)", document)
    if not match:
        return document
    primary_record = match.group(1)
    remainder = document[match.end():]
    note = (
        f" This source record confirms KEV membership for {primary_record.split(':', 1)[1].strip()} only; "
        "other CVE IDs mentioned in its fields are cross-references and do not establish KEV membership."
    )
    return f"{primary_record}{note}{remainder}"


class RAGSource(ABC):
    @abstractmethod
    def query(self, text: str, k: int = 5) -> list[str]:
        """Search a pre-populated local snapshot only."""

    @abstractmethod
    def snapshot_info(self) -> dict[str, object]:
        """Describe the static data version used for a response."""


class ScopedRAG(RAGSource):
    """Query each explicitly granted source for up to k results and interleave them."""

    def __init__(self, sources: Mapping[str, RAGSource]) -> None:
        if not sources:
            raise ValueError("a scoped RAG binding requires at least one source")
        self.sources = dict(sources)

    def query(self, text: str, k: int = 5) -> list[str]:
        source_documents: list[list[str]] = []
        failures: list[str] = []
        for source in self.sources.values():
            try:
                # k is a per-source budget: splitting it here under-fetches from
                # every backend (for example, K=5 queried only 3 per source).
                source_documents.append(source.query(text, k=k))
            except RAGError as exc:
                failures.append(str(exc))
                source_documents.append([])
        documents = [document for batch in source_documents for document in batch]
        if failures and not documents:
            raise RAGError("all scoped RAG sources are unavailable: " + "; ".join(failures))
        # Each backend already returns its own ranked results. Interleave those
        # rankings so registration order cannot consume the entire context before
        # another explicitly scoped knowledge source is represented.
        merged: list[str] = []
        seen: set[str] = set()
        for rank in range(max((len(batch) for batch in source_documents), default=0)):
            for batch in source_documents:
                if rank >= len(batch):
                    continue
                document = batch[rank]
                if document not in seen:
                    seen.add(document)
                    merged.append(document)
        return merged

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

    def _enrich_snapshot_citations(
        self,
        documents: list[str | None],
        metadatas: list[dict[str, object] | None] | None,
        record_ids: list[str | None] | None = None,
    ) -> list[str]:
        """Attach traceable snapshot citations to legacy CVE and ATT&CK records."""
        enriched: list[str] = []
        for index, raw_document in enumerate(documents):
            if raw_document is None:
                continue
            document = str(raw_document)
            metadata = metadatas[index] if metadatas and index < len(metadatas) else None
            if not isinstance(metadata, Mapping) or re.search(r"\[(?:archive|snapshot)-source:", document):
                enriched.append(document)
                continue

            source = str(metadata.get("source") or "")
            identifier = ""
            if source in {"CISA KEV", "Microsoft Security Blog"}:
                candidate = str(metadata.get("cve") or "").upper()
                if re.fullmatch(r"CVE-\d{4}-\d{4,8}", candidate):
                    identifier = candidate
            elif source == "MITRE ATT&CK Enterprise":
                candidate = str(metadata.get("external_id") or metadata.get("stix_id") or "")
                if re.fullmatch(r"(?:TA|T|M|G|S)\d{3,4}(?:\.\d{3})?|attack-pattern--[0-9a-f-]{36}", candidate, re.IGNORECASE):
                    identifier = candidate
            if not identifier and source in {"CISA KEV", "Microsoft Security Blog", "MITRE ATT&CK Enterprise"}:
                candidate = str(record_ids[index] or "") if record_ids and index < len(record_ids) else ""
                if re.fullmatch(r"[A-Za-z0-9._:-]{1,200}", candidate):
                    identifier = candidate

            manifest = getattr(self, "_active_manifest", {})
            version = str(manifest.get("version") or "") if isinstance(manifest, Mapping) else ""
            collection_name = str(getattr(self, "collection_name", "") or "")
            if not identifier or not version or not collection_name:
                enriched.append(document)
                continue

            collection = re.sub(r"[^A-Za-z0-9._-]+", "-", collection_name).strip("-_")
            source_token = re.sub(r"[^A-Za-z0-9._-]+", "-", source).strip("-_").lower()
            version_token = re.sub(r"[^A-Za-z0-9._+-]+", "-", version).strip("-_")
            citation = f"[snapshot-source:{collection}:{source_token}#{identifier}@{version_token}]"
            enriched.append(f"{document}\nSource citation: {citation}")
        return enriched

    def query(self, text: str, k: int = 5) -> list[str]:
        if not text.strip():
            return []
        if k < 1:
            raise ValueError("k must be positive")
        asks_for_technique = bool(re.search(r"\b(?:ATT&CK|technique)\b", text, re.IGNORECASE))
        asks_for_detection = asks_for_technique and bool(
            re.search(r"\b(?:detection|analytic|analytics|log source|monitoring)\b", text, re.IGNORECASE)
        )
        try:
            # Exact identifiers are authoritative keys in the imported ATT&CK and KEV
            # snapshots. Resolve them directly so a semantically similar record cannot
            # hide the requested CVE or technique lower in vector search results.
            identifiers = re.findall(r"\b(?:CVE-\d{4}-\d{4,8}|(?:T|M|DET)\d{3,4}(?:\.\d{3})?)\b", text, re.IGNORECASE)
            matched: list[str] = []
            for identifier in identifiers:
                exact = self.collection.get(ids=[identifier.upper()], include=["documents", "metadatas"])
                documents = exact.get("documents") or []
                metadatas = exact.get("metadatas") or []
                record_ids = exact.get("ids") or []
                enriched = self._enrich_snapshot_citations(documents, metadatas, record_ids)
                if enriched:
                    document = enriched[0]
                    if document not in matched:
                        matched.append(document)
                    if asks_for_detection and identifier.upper().startswith("T") and k > 1:
                        related = self.collection.get(
                            where={"record_type": "x-mitre-analytic"},
                            where_document={"$contains": f"Related ATT&CK techniques: {identifier.upper()}"},
                            include=["documents", "metadatas"],
                        )
                        related_documents = related.get("documents") or []
                        related_metadatas = related.get("metadatas") or []
                        matched.extend(
                            analytic for analytic in self._enrich_snapshot_citations(
                                related_documents, related_metadatas, related.get("ids") or [],
                            )
                            if analytic not in matched
                        )
            # Curated source aliases (for example, a vendor campaign name) are
            # authoritative labels, so resolve them before approximate vector search.
            for alias in re.findall(r"\b[A-Z][a-z]+[A-Z][A-Za-z0-9]*\b", text):
                exact_alias = self.collection.get(where={"alias": alias}, include=["documents", "metadatas"])
                documents = exact_alias.get("documents") or []
                if documents:
                    metadata = exact_alias.get("metadatas") or []
                    matched.extend(
                        document for document in self._enrich_snapshot_citations(
                            documents, metadata, exact_alias.get("ids") or [],
                        )
                        if document not in matched
                    )
                    related_ids = str(metadata[0].get("related_cves", "")).split(",") if metadata else []
                    related_ids = [identifier.strip().upper() for identifier in related_ids if identifier.strip()]
                    if related_ids:
                        related = self.collection.get(ids=related_ids, include=["documents", "metadatas"])
                        matched.extend(
                            document for document in self._enrich_snapshot_citations(
                                related.get("documents") or [], related.get("metadatas") or [], related.get("ids") or [],
                            ) if document not in matched
                        )
            if matched:
                return [_annotate_kev_membership(document) for document in matched[:k]]
            query_options: dict[str, object] = {"n_results": k}
            if asks_for_technique:
                # ATT&CK detection strategies (DET IDs) and analytics (AN IDs) can
                # outrank technique records. Keep technique questions scoped to ATT&CK
                # object types, and search a small candidate pool before applying k.
                instruction_words = {
                    "and", "attack", "att", "ck", "cite", "citation", "current",
                    "enterprise", "exact", "for", "from", "give",
                    "id", "in", "is", "its", "mitre", "name", "one", "point", "record",
                    "technique", "the", "what",
                }
                retrieval_noise = instruction_words | {"detection", "guidance", "analytic", "analytics", "log", "source", "sources", "monitoring"}
                terms = [
                    term.strip(".,:;!?()[]{}")
                    for term in re.findall(r"[\w.-]+", text)
                    if term.casefold().strip(".,:;!?()[]{}") not in retrieval_noise
                ]
                technique_query = " ".join(terms) or text
                query_embedding = self.embedding.embed_queries([technique_query])
                query_options["where"] = {"record_type": "attack-pattern"}
                query_options["n_results"] = max(k, 5)
                query_options["query_embeddings"] = query_embedding
                results = self.collection.query(**query_options)
                documents = results.get("documents", [[]])[0]
                metadatas = results.get("metadatas", [[]])[0]
                record_ids = results.get("ids", [[]])[0]
                if asks_for_detection:
                    technique_candidates = _select_relevant_documents(
                        text, [str(document) for document in documents if document is not None]
                    )
                    primary = (
                        technique_candidates[0]
                        if technique_candidates else (documents[0] if documents else None)
                    )
                    identifier_match = re.search(r"\bT\d{3,4}(?:\.\d{3})?\b", primary or "", re.IGNORECASE)
                    if primary and identifier_match and k > 1:
                        technique_id = identifier_match.group(0).upper()
                        analytics = self.collection.get(
                            where={"record_type": "x-mitre-analytic"},
                            where_document={"$contains": f"Related ATT&CK techniques: {technique_id}"},
                            include=["documents", "metadatas"],
                        )
                        documents = [primary] + self._enrich_snapshot_citations(
                            analytics.get("documents") or [], analytics.get("metadatas") or [], analytics.get("ids") or [],
                        )
                        metadatas = [None] * len(documents)
                        record_ids = [None] * len(documents)
                    elif primary:
                        documents = [primary]
                    else:
                        documents = []
            else:
                query_embedding = self.embedding.embed_queries([text])
                query_options["query_embeddings"] = query_embedding
                results = self.collection.query(**query_options)
                documents = results.get("documents", [[]])[0]
                metadatas = results.get("metadatas", [[]])[0]
                record_ids = results.get("ids", [[]])[0]
        except Exception as exc:
            raise RAGError(f"local Chroma query failed: {exc}") from exc
        candidates = self._enrich_snapshot_citations(documents, metadatas, record_ids)
        # Chroma has already ranked these candidates semantically. Requiring a
        # literal token overlap here drops valid synonym and paraphrase matches.
        return [_annotate_kev_membership(document) for document in candidates[:k]]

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


class StructuredJSONLRAG(RAGSource):
    """Exact-key and FTS5 retrieval for curated structured catalogs.

    This keeps CVE/KEV, template, wordlist, dataset, and tool-reference rows on
    a local keyword path instead of forcing catalog records through embeddings.
    The small curated JSONL is the durable source; the SQLite index is in memory.
    """

    _TERMS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{1,}")
    _IDENTIFIERS = re.compile(r"\b(?:CVE-\d{4}-\d{4,8}|(?:T|M|DET)\d{3,4}(?:\.\d{3})?)\b", re.IGNORECASE)
    # Only stable identifiers and paths use insertion-order exact lookup. Natural
    # language fields belong to FTS so their relevance is ranked by BM25.
    _EXACT_FIELDS = (
        "source_record_id", "source_chunk_id", "source_document_id", "canonical_source_id",
        "template_id", "edb_id", "cve_id", "cve_ids", "source_path", "source_relative_path",
    )

    def __init__(self, jsonl_path: str | Path) -> None:
        self.path = Path(jsonl_path)
        if not self.path.is_file():
            raise RAGError(f"structured RAG catalog does not exist: {self.path}")
        # The API constructs agents during startup, then serves retrieval from
        # worker threads. Share this immutable in-memory index safely there.
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._query_lock = threading.Lock()
        try:
            self._db.execute("CREATE TABLE records (row_id INTEGER PRIMARY KEY, record_id TEXT NOT NULL UNIQUE, document TEXT NOT NULL)")
            self._db.execute("CREATE VIRTUAL TABLE record_search USING fts5(document, tokenize='unicode61 remove_diacritics 2')")
        except sqlite3.OperationalError as exc:
            raise RAGError("structured catalog retrieval requires SQLite FTS5 support") from exc
        self._exact: dict[str, list[str]] = {}
        self._count = 0
        digest = hashlib.sha256()
        with self.path.open("rb") as raw_handle:
            for line_number, raw_line in enumerate(raw_handle, start=1):
                digest.update(raw_line)
                if not raw_line.strip():
                    continue
                try:
                    record = json.loads(raw_line)
                except json.JSONDecodeError as exc:
                    raise RAGError(f"invalid structured catalog JSONL at line {line_number}") from exc
                if not isinstance(record, dict) or not isinstance(record.get("id"), str) or not isinstance(record.get("document"), str):
                    raise RAGError(f"structured catalog line {line_number} does not match Leon's JSONL contract")
                metadata = record.get("metadata")
                if not isinstance(metadata, dict):
                    raise RAGError(f"structured catalog line {line_number} requires metadata")
                self._count += 1
                doc = record["document"]
                record_id = record["id"]
                try:
                    self._db.execute(
                        "INSERT INTO records(row_id, record_id, document) VALUES (?, ?, ?)",
                        (self._count, record_id, doc),
                    )
                except sqlite3.IntegrityError as exc:
                    raise RAGError(
                        f"duplicate structured catalog id at line {line_number}: {record_id}"
                    ) from exc
                self._db.execute("INSERT INTO record_search(rowid, document) VALUES (?, ?)", (self._count, doc))
                indexed_terms: set[str] = set()
                for field in self._EXACT_FIELDS:
                    value = metadata.get(field)
                    if value is None:
                        continue
                    values = value if isinstance(value, (list, tuple, set)) else (value,)
                    for raw_item in values:
                        item_text = str(raw_item)
                        exact_values = [item_text, *self._IDENTIFIERS.findall(item_text)]
                        for item in exact_values:
                            normalized = item.strip().casefold()
                            if len(normalized) >= 3 and normalized not in indexed_terms:
                                self._exact.setdefault(normalized, []).append(record_id)
                                indexed_terms.add(normalized)
                        for item in re.split(r"[,;\s]+", item_text):
                            normalized = item.strip().casefold()
                            if len(normalized) >= 3 and normalized not in indexed_terms:
                                self._exact.setdefault(normalized, []).append(record_id)
                                indexed_terms.add(normalized)
        self._db.commit()
        self._version = digest.hexdigest()

    def query(self, text: str, k: int = 5) -> list[str]:
        if not text.strip():
            return []
        if k < 1:
            raise ValueError("k must be positive")
        terms = list(dict.fromkeys(term.casefold() for term in self._TERMS.findall(text)))
        identifiers = {item.casefold() for item in self._IDENTIFIERS.findall(text)}
        exact_ids: list[str] = []
        exact_seen: set[str] = set()
        for term in dict.fromkeys((*terms, *identifiers)):
            for record_id in self._exact.get(term, ()):
                if record_id not in exact_seen:
                    exact_ids.append(record_id)
                    exact_seen.add(record_id)
                    if len(exact_ids) >= k:
                        break
            if len(exact_ids) >= k:
                break
        documents_by_id: dict[str, str] = {}
        for offset in range(0, len(exact_ids), 900):
            batch = exact_ids[offset:offset + 900]
            placeholders = ",".join("?" for _ in batch)
            with self._query_lock:
                rows = self._db.execute(
                    f"SELECT record_id, document FROM records WHERE record_id IN ({placeholders})",
                    batch,
                ).fetchall()
            documents_by_id.update(rows)
        selected = [documents_by_id[record_id] for record_id in exact_ids if record_id in documents_by_id]
        seen = set(exact_ids)
        if len(selected) >= k:
            return selected[:k]
        # Once a stable identifier resolves, adding broad FTS matches can fill
        # the remaining slots with unrelated records that merely share common
        # words from the surrounding question (for example, "catalog evidence").
        if identifiers and selected:
            return selected
        if not terms:
            return selected
        match = " OR ".join('"' + term.replace('"', '""') + '"' for term in terms[:24])
        with self._query_lock:
            rows = self._db.execute(
                "SELECT records.record_id, records.document FROM record_search "
                "JOIN records ON records.row_id = record_search.rowid "
                "WHERE record_search MATCH ? ORDER BY bm25(record_search) LIMIT ?",
                (match, max(k * 5, 20)),
            ).fetchall()
        for record_id, document in rows:
            if record_id not in seen:
                seen.add(record_id)
                selected.append(document)
                if len(selected) >= k:
                    break
        return selected

    def snapshot_info(self) -> dict[str, object]:
        return {"backend": "jsonl_fts5", "path": str(self.path), "version": self._version, "record_count": self._count}


class UnavailableRAG(RAGSource):
    """Visible startup-degraded RAG binding; it never substitutes live data."""

    def __init__(self, source_name: str, reason: str, hash_fallback=None, nomic_fallback=None) -> None:
        self.source_name = source_name
        self.reason = reason
        self.hash_fallback = hash_fallback
        self.nomic_fallback = nomic_fallback
        self._hash_source: RAGSource | None = None
        self._nomic_source: RAGSource | None = None
        self._source_lock = threading.Lock()

    def _get_source(self, name: str, factory: Callable[[], RAGSource]) -> RAGSource:
        source = getattr(self, name)
        if source is not None:
            return source
        with self._source_lock:
            source = getattr(self, name)
            if source is None:
                source = factory()
                setattr(self, name, source)
            return source

    def query(self, text: str, k: int = 5) -> list[str]:
        if os.environ.get("CYBER_AGENT_EMBEDDING_MODE") == "hash":
            if self.hash_fallback is None:
                raise RAGError(
                    f"local RAG source {self.source_name!r} is unavailable: "
                    "hash embedding fallback is unavailable"
                )
            return self._get_source("_hash_source", self.hash_fallback).query(text, k)
        if self.nomic_fallback is not None:
            try:
                source = self._get_source("_nomic_source", self.nomic_fallback)
            except RAGError as exc:
                self.reason = str(exc)
                raise RAGError(f"local RAG source {self.source_name!r} is unavailable: {self.reason}") from exc
            return source.query(text, k)
        raise RAGError(f"local RAG source {self.source_name!r} is unavailable: {self.reason}")

    def snapshot_info(self) -> dict[str, object]:
        if os.environ.get("CYBER_AGENT_EMBEDDING_MODE") == "hash":
            if self.hash_fallback is None:
                return {
                    "backend": "unavailable",
                    "source": self.source_name,
                    "version": "unavailable",
                    "reason": "hash embedding fallback is unavailable",
                }
            return self._get_source("_hash_source", self.hash_fallback).snapshot_info()
        if self._nomic_source is not None:
            return self._nomic_source.snapshot_info()
        return {"backend": "unavailable", "source": self.source_name, "version": "unavailable", "reason": self.reason}
