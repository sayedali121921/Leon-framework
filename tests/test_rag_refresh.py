import tempfile
import unittest
from pathlib import Path

from framework.rag_refresh import load_jsonl_documents


class RAGRefreshTests(unittest.TestCase):
    def test_reads_only_operator_prepared_local_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "snapshot.jsonl"
            source.write_text('{"id":"x","document":"local CVE record","metadata":{"source":"fixture"}}\n', encoding="utf-8")
            ids, documents, metadata = load_jsonl_documents(source)
        self.assertEqual(ids, ["x"])
        self.assertEqual(documents, ["local CVE record"])
        self.assertEqual(metadata[0]["source"], "fixture")


if __name__ == "__main__":
    unittest.main()

