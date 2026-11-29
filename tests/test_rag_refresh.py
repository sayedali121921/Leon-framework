import json
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

from framework.adapters.rag_adapter import ChromaRAG
from framework.rag_refresh import load_jsonl_documents, refresh_chroma_snapshot


class FakeCollection:
    def __init__(self, fail_add: bool = False) -> None:
        self.documents = []
        self.fail_add = fail_add

    def add(self, ids, documents, embeddings, metadatas) -> None:
        if self.fail_add:
            raise RuntimeError("add failed")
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
    def __init__(self):
        self.model_path = Path("nomic-fixture.gguf")

    def name(self):
        return "nomic-embed-text-v1.5-gguf"

    def embed_documents(self, documents):
        return [[float(index + 1)] for index, _ in enumerate(documents)]

    def embed_queries(self, queries):
        return [[1.0] for _ in queries]


class RAGRefreshTests(unittest.TestCase):
    def test_reads_only_operator_prepared_local_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "snapshot.jsonl"
            source.write_text('{"id":"x","document":"local CVE record","metadata":{"source":"fixture"}}\n', encoding="utf-8")
            ids, documents, metadata = load_jsonl_documents(source)
        self.assertEqual(ids, ["x"])
        self.assertEqual(documents, ["local CVE record"])
        self.assertEqual(metadata[0]["source"], "fixture")

    def test_refresh_switches_to_a_complete_versioned_collection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            persist = root / "snapshot"
            persist.mkdir()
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
            self.assertNotIn("legacy", client.collections)
            self.assertEqual(rag.query("new"), ["new document"])
            self.assertEqual(rag.snapshot_info()["version"], "v2")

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
