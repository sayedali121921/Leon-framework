import json
import tempfile
from concurrent.futures import ThreadPoolExecutor
import unittest
from pathlib import Path

from framework.adapters import StructuredJSONLRAG
from framework.adapters.rag_adapter import RAGError


class StructuredJSONLRAGTests(unittest.TestCase):
    def _write_records(self, root: Path, records: list[dict]) -> Path:
        path = root / "catalog.jsonl"
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            for record in records:
                handle.write(json.dumps(record) + "\n")
        return path

    def test_exact_cve_lookup_precedes_keyword_results_and_carries_citation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write_records(Path(directory), [
                {"id": "cve-a", "document": "Source citation: [archive-source:cvelistV5:cves/a.json#CVE-2024-1000@0123456789abcdef0123456789abcdef01234567]\nCVE-2024-1000 affected product", "metadata": {"source_document_id": "cve-CVE-2024-1000", "source_record_id": "cve-CVE-2024-1000-record", "document_title": "CVE-2024-1000"}},
                {"id": "generic", "document": "General affected product overview", "metadata": {"source_record_id": "overview"}},
            ])
            rag = StructuredJSONLRAG(path)
            results = rag.query("CVE-2024-1000 affected product", k=2)
            self.assertIn("CVE-2024-1000", results[0])
            self.assertIn("[archive-source:cvelistV5", results[0])
            self.assertEqual(rag.snapshot_info()["record_count"], 2)

    def test_exact_identifier_does_not_get_padded_with_unrelated_keyword_hits(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            exact = {
                "id": "cve-record",
                "document": "Source citation: [archive-source:cvelistV5:cves/2025/CVE-2025-49704.json#record@0123456789abcdef0123456789abcdef01234567]\nCVE-2025-49704 SharePoint code injection.",
                "metadata": {"source_document_id": "cve-CVE-2025-49704", "cve_ids": ["CVE-2025-49704"]},
            }
            unrelated = [
                {"id": "other-cve", "document": "CVE-2024-9465 local catalog evidence for Expedition.", "metadata": {"source_document_id": "CVE-2024-9465"}},
                {"id": "template", "document": "Spring Boot catalog evidence and template details.", "metadata": {"source_record_id": "spring-boot-template"}},
            ]
            rag = StructuredJSONLRAG(self._write_records(Path(directory), [*unrelated, exact]))

            results = rag.query(
                "Summarize the local catalog evidence for CVE-2025-49704 and separate facts from applicability.",
                k=5,
            )

            self.assertEqual(results, [exact["document"]])

    def test_exact_index_stores_each_record_once_per_normalized_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            record = {
                "id": "cve-record",
                "document": "CVE-2025-49704 details",
                "metadata": {"cve_ids": ["CVE-2025-49704"]},
            }
            rag = StructuredJSONLRAG(self._write_records(Path(directory), [record]))

            self.assertEqual(rag._exact["cve-2025-49704"], ["cve-record"])

    def test_natural_language_terms_use_bm25_instead_of_metadata_insertion_order(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write_records(Path(directory), [
                {
                    "id": "generic-first",
                    "document": "Apache general reference",
                    "metadata": {"source_record_id": "generic-first", "title": "Apache overview"},
                },
                {
                    "id": "specific-second",
                    "document": "Apache httpd version details. Apache httpd configuration and release notes.",
                    "metadata": {"source_record_id": "specific-second", "title": "Apache httpd version"},
                },
            ])
            rag = StructuredJSONLRAG(path)

            results = rag.query("Apache httpd version", k=1)

            self.assertEqual(results, ["Apache httpd version details. Apache httpd configuration and release notes."])

    def test_empty_query_returns_no_results_and_nonpositive_k_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write_records(Path(directory), [{"id": "one", "document": "wordlist passwords", "metadata": {}}])
            rag = StructuredJSONLRAG(path)
            self.assertEqual(rag.query("  "), [])
            with self.assertRaises(ValueError):
                rag.query("passwords", k=0)

    def test_query_works_from_api_worker_thread(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write_records(Path(directory), [
                {"id": "apache", "document": "Apache httpd release reference", "metadata": {}},
            ])
            rag = StructuredJSONLRAG(path)

            with ThreadPoolExecutor(max_workers=1) as pool:
                results = pool.submit(rag.query, "Apache httpd", 1).result(timeout=5)

            self.assertEqual(results, ["Apache httpd release reference"])

    def test_invalid_contract_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.jsonl"
            path.write_text('{"id":"x","document":"bad"}\n', encoding="utf-8")
            with self.assertRaisesRegex(RAGError, "requires metadata"):
                StructuredJSONLRAG(path)

    def test_duplicate_record_ids_are_rejected_with_the_later_line_number(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            record = {"id": "same-id", "document": "record content", "metadata": {}}
            path = self._write_records(Path(directory), [record, record])

            with self.assertRaisesRegex(RAGError, r"duplicate structured catalog id at line 2: same-id"):
                StructuredJSONLRAG(path)


if __name__ == "__main__":
    unittest.main()
