import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

from framework.adapters.rag_adapter import ChromaRAG
from framework.rag_refresh import load_jsonl_documents, refresh_chroma_snapshot, rollback_chroma_snapshot


class FakeCollection:
    def __init__(self, fail_add: bool = False) -> None:
        self.documents = []
        self.fail_add = fail_add
        self.batch_sizes = []

    def add(self, ids, documents, embeddings, metadatas) -> None:
        if self.fail_add:
            raise RuntimeError("add failed")
        self.batch_sizes.append(len(documents))
        self.documents.extend(zip(documents, embeddings))

    def query(self, query_embeddings, n_results):
        return {"documents": [[document for document, _ in self.documents[:n_results]]]}


class FakeClient:
    def __init__(self, fail_add: bool = False) -> None:
        self.collections = {"legacy": FakeCollection()}
        self.fail_add = fail_add

    def create_collection(self, name, **kwargs):
        collection = FakeCollection(self.fail_add)
        self.collections[name] = collection
        return collection

    def get_collection(self, name, **kwargs):
        return self.collections[name]

    def delete_collection(self, name):
        del self.collections[name]


class FakeEmbedding:
    batch_sizes = []

    def __init__(self):
        self.model_path = Path("nomic-fixture.gguf")

    def name(self):
        return "nomic-embed-text-v1.5-gguf"

    def embed_documents(self, documents):
        self.batch_sizes.append(len(documents))
        return [[float(index + 1)] for index, _ in enumerate(documents)]

    def embed_queries(self, queries):
        return [[1.0] for _ in queries]


class RAGRefreshTests(unittest.TestCase):
    def test_concurrent_refreshes_keep_each_superseded_snapshot_rollbackable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            persist = root / "store"
            persist.mkdir()
            old_manifest = {
                "collection": "legacy", "version": "v1",
                "embedding": "nomic-embed-text-v1.5-gguf",
            }
            (persist / "snapshot.json").write_text(json.dumps(old_manifest), encoding="utf-8")
            source = root / "snapshot.jsonl"
            source.write_text('{"id":"x","document":"new document"}\n', encoding="utf-8")
            client = FakeClient()
            chromadb = SimpleNamespace(PersistentClient=lambda path: client)
            both_indexing = Barrier(2)

            class ConcurrentEmbedding(FakeEmbedding):
                def embed_documents(self, documents):
                    both_indexing.wait(timeout=5)
                    return [[1.0] for _ in documents]

            with patch.dict("sys.modules", {"chromadb": chromadb}), \
                    patch("framework.rag_refresh.NomicGGUFEmbedding", ConcurrentEmbedding):
                with ThreadPoolExecutor(max_workers=2) as pool:
                    futures = [
                        pool.submit(refresh_chroma_snapshot, source, persist, "catalog", version)
                        for version in ("v2", "v3")
                    ]
                    for future in futures:
                        future.result(timeout=10)

            active = json.loads((persist / "snapshot.json").read_text(encoding="utf-8"))
            history = json.loads((persist / "snapshot_history.json").read_text(encoding="utf-8"))

        retained_versions = {item["version"] for item in history}
        self.assertIn(active["version"], {"v2", "v3"})
        self.assertIn("v1", retained_versions)
        self.assertEqual(retained_versions & {"v2", "v3"}, {"v2", "v3"} - {active["version"]})

    def test_refresh_embeds_and_writes_a_snapshot_in_bounded_batches(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "snapshot.jsonl"
            records = [
                {"id": f"record-{index}", "document": f"document {index}", "metadata": {}}
                for index in range(260)
            ]
            source.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
            client = FakeClient()
            chromadb = SimpleNamespace(PersistentClient=lambda path: client)
            FakeEmbedding.batch_sizes = []
            with patch.dict("sys.modules", {"chromadb": chromadb}), \
                    patch("framework.rag_refresh.NomicGGUFEmbedding", FakeEmbedding):
                manifest = refresh_chroma_snapshot(source, root / "store", "catalog", "v1")

            collection = client.collections[manifest["collection"]]

        self.assertEqual(FakeEmbedding.batch_sizes, [128, 128, 4])
        self.assertEqual(collection.batch_sizes, [128, 128, 4])
        self.assertEqual([document for document, _embedding in collection.documents], [record["document"] for record in records])

    def test_late_invalid_record_cleans_staging_collection_and_keeps_active_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            persist = root / "store"
            persist.mkdir()
            previous_manifest = '{"collection":"legacy","version":"v1"}'
            (persist / "snapshot.json").write_text(previous_manifest, encoding="utf-8")
            source = root / "snapshot.jsonl"
            records = [
                {"id": f"record-{index}", "document": f"document {index}", "metadata": {}}
                for index in range(128)
            ]
            records.append({"id": "record-0", "document": "duplicate", "metadata": {}})
            source.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
            client = FakeClient()
            chromadb = SimpleNamespace(PersistentClient=lambda path: client)
            FakeEmbedding.batch_sizes = []
            with patch.dict("sys.modules", {"chromadb": chromadb}), \
                    patch("framework.rag_refresh.NomicGGUFEmbedding", FakeEmbedding):
                with self.assertRaisesRegex(ValueError, "document ids must be unique"):
                    refresh_chroma_snapshot(source, persist, "catalog", "v2")
            self.assertEqual(FakeEmbedding.batch_sizes, [128])
            self.assertEqual(set(client.collections), {"legacy"})
            self.assertEqual((persist / "snapshot.json").read_text(encoding="utf-8"), previous_manifest)

    def test_reads_only_operator_prepared_local_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "snapshot.jsonl"
            source.write_text('{"id":"x","document":"local CVE record","metadata":{"source":"fixture"}}\n', encoding="utf-8")
            ids, documents, metadata = load_jsonl_documents(source)
        self.assertEqual(ids, ["x"])
        self.assertEqual(documents, ["local CVE record"])
        self.assertEqual(metadata[0]["source"], "fixture")

    def test_refresh_switches_snapshot_and_retains_previous_collection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            persist = root / "snapshot"
            persist.mkdir()
            (persist / "snapshot.json").write_text('{"collection":"legacy","version":"v1"}', encoding="utf-8")
            source = root / "snapshot.jsonl"
            source.write_text('{"id":"x","document":"new document"}\n', encoding="utf-8")
            client = FakeClient()
            chromadb = SimpleNamespace(PersistentClient=lambda path: client)
            with patch.dict("sys.modules", {"chromadb": chromadb}), \
                    patch("framework.rag_refresh.NomicGGUFEmbedding", FakeEmbedding), \
                    patch("framework.adapters.rag_adapter.NomicGGUFEmbedding", FakeEmbedding):
                manifest = refresh_chroma_snapshot(source, persist, "legacy", "v2")
                rag = ChromaRAG("legacy", persist)
            self.assertNotEqual(manifest["collection"], "legacy")
            self.assertEqual(manifest["embedding"], "nomic-embed-text-v1.5-gguf")
            self.assertIn("legacy", client.collections)
            history = json.loads((persist / "snapshot_history.json").read_text(encoding="utf-8"))
            self.assertEqual([item["version"] for item in history], ["v1"])
            self.assertEqual(rag.query("new"), ["new document"])
            self.assertEqual(rag.snapshot_info()["version"], "v2")

    def test_rollback_reactivates_retained_snapshot_without_deleting_collections(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            persist = root / "snapshot"
            persist.mkdir()
            source = root / "snapshot.jsonl"
            source.write_text('{"id":"x","document":"new document"}\n', encoding="utf-8")
            client = FakeClient()
            old_manifest = {"collection": "legacy", "version": "v1", "embedding": "nomic-embed-text-v1.5-gguf"}
            new_manifest = {"collection": "new_collection", "version": "v2", "embedding": "nomic-embed-text-v1.5-gguf"}
            (persist / "snapshot.json").write_text(json.dumps(new_manifest), encoding="utf-8")
            (persist / "snapshot_history.json").write_text(json.dumps([old_manifest]), encoding="utf-8")
            chromadb = SimpleNamespace(PersistentClient=lambda path: client)
            with patch.dict("sys.modules", {"chromadb": chromadb}):
                restored = rollback_chroma_snapshot(persist, "v1")
            self.assertEqual(restored, old_manifest)
            self.assertEqual(json.loads((persist / "snapshot.json").read_text(encoding="utf-8")), old_manifest)
            self.assertEqual(set(client.collections), {"legacy"})
            history = json.loads((persist / "snapshot_history.json").read_text(encoding="utf-8"))
            self.assertEqual({item["version"] for item in history}, {"v1", "v2"})

    def test_rollback_without_active_snapshot_does_not_create_snapshot_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            persist = Path(directory) / "missing-snapshot"
            chromadb = SimpleNamespace(PersistentClient=lambda path: self.fail("client should not be opened"))
            with patch.dict("sys.modules", {"chromadb": chromadb}):
                with self.assertRaisesRegex(RuntimeError, "no active RAG snapshot"):
                    rollback_chroma_snapshot(persist, "v1")
            self.assertFalse(persist.exists())

    def test_failed_refresh_keeps_the_active_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            persist = root / "snapshot"
            persist.mkdir()
            previous = {"collection": "legacy", "version": "v1"}
            (persist / "snapshot.json").write_text('{"collection":"legacy","version":"v1"}', encoding="utf-8")
            source = root / "snapshot.jsonl"
            source.write_text('{"id":"x","document":"new document"}\n', encoding="utf-8")
            client = FakeClient(fail_add=True)
            chromadb = SimpleNamespace(PersistentClient=lambda path: client)
            with patch.dict("sys.modules", {"chromadb": chromadb}), \
                    patch("framework.rag_refresh.NomicGGUFEmbedding", FakeEmbedding):
                with self.assertRaisesRegex(RuntimeError, "add failed"):
                    refresh_chroma_snapshot(source, persist, "legacy", "v2")
            self.assertEqual(json.loads((persist / "snapshot.json").read_text()), previous)
            self.assertEqual(set(client.collections), {"legacy"})


if __name__ == "__main__":
    unittest.main()
