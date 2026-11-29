import unittest
from unittest.mock import patch

from framework.adapters import InMemoryRAG
from framework.adapters.rag_adapter import RAGError, UnavailableRAG


class InMemoryRAGTests(unittest.TestCase):
    def test_ranks_matching_documents_first_and_reports_snapshot_version(self) -> None:
        rag = InMemoryRAG(["MITRE T1059 command shell", "CVE sample"], version="fixture-v1")

        self.assertEqual(rag.query("MITRE shell")[0], "MITRE T1059 command shell")
        self.assertEqual(rag.snapshot_info()["version"], "fixture-v1")
        self.assertEqual(rag.snapshot_info()["record_count"], 2)

    def test_unavailable_rag_uses_hash_only_after_explicit_mode_is_set(self) -> None:
        source = InMemoryRAG(["fixture result"])
        rag = UnavailableRAG("fixture", "native embedding is unavailable", hash_fallback=lambda: source)
        with patch.dict("os.environ", {"CYBER_AGENT_EMBEDDING_MODE": ""}):
            with self.assertRaises(RAGError):
                rag.query("fixture")
        with patch.dict("os.environ", {"CYBER_AGENT_EMBEDDING_MODE": "hash"}):
            self.assertEqual(rag.query("fixture"), ["fixture result"])
            self.assertTrue(rag.snapshot_info()["version"])


if __name__ == "__main__":
    unittest.main()
