import unittest
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest

from framework.adapters.local_embeddings import ExplicitHashEmbedding, NomicGGUFEmbedding, resolve_model_path


class FakeModel:
    def __init__(self):
        self.inputs = []

    def create_embedding(self, inputs):
        self.inputs.extend(inputs)
        return {"data": [{"embedding": [3.0] + [4.0] + [0.0] * 766} for _ in inputs]}


class LocalEmbeddingTests(unittest.TestCase):
    def test_concurrent_cold_requests_load_one_embedding_model(self):
        pytest.importorskip("llama_cpp")
        from framework.adapters.local_embeddings import _load_embedding_model

        _load_embedding_model.cache_clear()
        calls = []
        start = threading.Barrier(8)

        def load_model(**kwargs):
            calls.append(kwargs)
            time.sleep(0.05)
            return FakeModel()

        try:
            with patch("llama_cpp.Llama", side_effect=load_model):
                def load():
                    start.wait(timeout=2)
                    return _load_embedding_model("concurrent-fixture.gguf", 2048)

                with ThreadPoolExecutor(max_workers=8) as pool:
                    models = list(pool.map(lambda _index: load(), range(8)))
        finally:
            _load_embedding_model.cache_clear()

        self.assertEqual(len(calls), 1)
        self.assertTrue(all(model is models[0] for model in models))

    def test_llama_batch_size_covers_the_embedding_context(self):
        pytest.importorskip("llama_cpp")
        from llama_cpp import Llama

        with patch("llama_cpp.Llama", return_value=object()) as llama:
            from framework.adapters.local_embeddings import _load_embedding_model

            _load_embedding_model.cache_clear()
            try:
                _load_embedding_model("fixture.gguf", 2048)
            finally:
                _load_embedding_model.cache_clear()

        llama.assert_called_once_with(
            model_path="fixture.gguf", embedding=True, n_ctx=2048,
            n_batch=2048, n_ubatch=2048, verbose=False,
        )

    def test_embedding_discovery_uses_platform_models_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            model_dir = Path(directory) / "models"
            model_dir.mkdir()
            expected = model_dir / "nomic-embed-text-v1.5.Q4_K_M.gguf"
            expected.touch()
            with patch.dict("os.environ", {}, clear=True), \
                    patch("framework.adapters.local_embeddings.models_dir", return_value=model_dir):
                self.assertEqual(resolve_model_path(), expected.resolve())

    def test_explicit_hash_embedding_is_stable_and_normalized(self):
        embedding = ExplicitHashEmbedding()
        first = embedding.embed_documents(["same words for a document"])[0]
        second = embedding.embed_queries(["same words for a document"])[0]
        self.assertEqual(first, second)
        self.assertEqual(len(first), 768)
        self.assertAlmostEqual(sum(value * value for value in first), 1.0)
        self.assertEqual(embedding.name(), "explicit-hash-v1")

    def test_documents_and_queries_use_nomic_task_prefixes_and_normalize(self):
        model = FakeModel()
        with patch("framework.adapters.local_embeddings.resolve_model_path", return_value="fixture.gguf"), \
                patch("framework.adapters.local_embeddings._load_embedding_model", return_value=model):
            embedding = NomicGGUFEmbedding(model_path="fixture.gguf")
            documents = embedding.embed_documents(["document"])
            queries = embedding.embed_queries(["query"])

        self.assertEqual(model.inputs, ["search_document: document", "search_query: query"])
        self.assertEqual(len(documents[0]), 768)
        self.assertEqual(documents[0][:2], [0.6, 0.8])
        self.assertEqual(sum(value * value for value in queries[0]), 1.0)

    def test_invalid_native_vector_fails_loudly(self):
        model = FakeModel()
        model.create_embedding = lambda inputs: {"data": [{"embedding": [1.0]}]}
        with patch("framework.adapters.local_embeddings.resolve_model_path", return_value="fixture.gguf"), \
                patch("framework.adapters.local_embeddings._load_embedding_model", return_value=model):
            with self.assertRaisesRegex(RuntimeError, "invalid embedding data"):
                NomicGGUFEmbedding(model_path="fixture.gguf").embed_queries(["query"])


if __name__ == "__main__":
    unittest.main()
