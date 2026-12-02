import unittest

from framework.adapters import InMemoryRAG, RAGError, ScopedRAG, UnavailableRAG


class ScopedRAGTests(unittest.TestCase):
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
