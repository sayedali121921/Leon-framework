import unittest
from unittest.mock import patch

from framework.adapters.local_embeddings import ExplicitHashEmbedding, NomicGGUFEmbedding


class FakeModel:
    def __init__(self):
        self.inputs = []

    def create_embedding(self, inputs):
        self.inputs.extend(inputs)
        return {"data": [{"embedding": [3.0] + [4.0] + [0.0] * 766} for _ in inputs]}


class LocalEmbeddingTests(unittest.TestCase):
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
