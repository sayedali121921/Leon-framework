import unittest

from framework.adapters import InMemoryRAG


class InMemoryRAGTests(unittest.TestCase):
    def test_ranks_matching_documents_first_and_reports_snapshot_version(self) -> None:
        rag = InMemoryRAG(["MITRE T1059 command shell", "CVE sample"], version="fixture-v1")

        self.assertEqual(rag.query("MITRE shell")[0], "MITRE T1059 command shell")
        self.assertEqual(rag.snapshot_info()["version"], "fixture-v1")
        self.assertEqual(rag.snapshot_info()["record_count"], 2)


if __name__ == "__main__":
    unittest.main()

