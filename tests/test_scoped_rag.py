import unittest

from framework.adapters import InMemoryRAG, RAGError, ScopedRAG, UnavailableRAG


class OrderedRAG(InMemoryRAG):
    def __init__(self, documents):
        super().__init__(documents)
        self.requested_k = []

    def query(self, text: str, k: int = 5) -> list[str]:
        self.requested_k.append(k)
        return self.documents[:k]


class ScopedRAGTests(unittest.TestCase):
    def test_k_is_requested_from_each_source_and_results_are_interleaved(self) -> None:
        vector = OrderedRAG(["vector-1", "vector-2", "vector-3"])
        catalog = OrderedRAG(["catalog-1", "catalog-2", "catalog-3"])

        results = ScopedRAG({"vector": vector, "catalog": catalog}).query("query", k=5)

        self.assertEqual(results, [
            "vector-1", "catalog-1", "vector-2", "catalog-2", "vector-3", "catalog-3",
        ])
        self.assertEqual(vector.requested_k, [5])
        self.assertEqual(catalog.requested_k, [5])

    def test_deduplicates_identical_documents_across_sources(self) -> None:
        vector = OrderedRAG(["shared", "vector-only"])
        catalog = OrderedRAG(["shared", "catalog-only"])

        results = ScopedRAG({"vector": vector, "catalog": catalog}).query("query", k=4)

        self.assertEqual(results, ["shared", "vector-only", "catalog-only"])

    def test_returns_available_sources_when_one_scoped_snapshot_is_missing(self) -> None:
        rag = ScopedRAG({
            "missing": UnavailableRAG("missing", "snapshot directory is absent"),
            "catalog": InMemoryRAG(["CVE-2025-12345 is in the local catalog"]),
        })

        self.assertEqual(rag.query("CVE-2025-12345", k=2), ["CVE-2025-12345 is in the local catalog"])

    def test_reports_error_when_every_scoped_source_is_missing(self) -> None:
        rag = ScopedRAG({"missing": UnavailableRAG("missing", "snapshot directory is absent")})

        with self.assertRaisesRegex(RAGError, "all scoped RAG sources are unavailable"):
            rag.query("anything")


if __name__ == "__main__":
    unittest.main()
