import hashlib
import unittest

from framework.knowledge.archive_adapter import ArchiveSourceError, canonicalize_archive_record, validate_source_citations


class ArchiveAdapterTests(unittest.TestCase):
    def test_canonical_row_is_stable_and_preserves_provenance(self) -> None:
        source = {
            "chunk_id": "raw-chunk-1",
            "document_id": "raw-doc-1",
            "source_relative_path": "guides/web/example.md",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
            "content_type": "markdown_section",
            "content_hash": "a" * 64,
            "title": "Web Example",
            "section_title": "Prevention",
            "content": "Use parameterized queries.",
        }
        first = canonicalize_archive_record("ExampleRepo", source)
        second = canonicalize_archive_record("ExampleRepo", source)
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(first["metadata"]["source_content_hash"], "a" * 64)
        self.assertEqual(first["metadata"]["content_hash"], hashlib.sha256(source["content"].encode()).hexdigest())
        self.assertEqual(first["metadata"]["source_chunk_id"], "raw-chunk-1")
        self.assertNotIn(None, first["metadata"].values())
        self.assertIn("[archive-source:ExampleRepo:guides/web/example.md#raw-chunk-1@0123456789abcdef0123456789abcdef01234567]", first["document"])

    def test_duplicate_occurrences_receive_distinct_collision_safe_ids(self) -> None:
        record = {
            "chunk_id": "duplicate",
            "source_relative_path": "same.md",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
            "content_type": "markdown_section",
            "content": "same body",
        }
        first = canonicalize_archive_record("ExampleRepo", record, duplicate_ordinal=1)
        second = canonicalize_archive_record("ExampleRepo", record, duplicate_ordinal=2)
        self.assertNotEqual(first["id"], second["id"])

    def test_catalog_record_uses_structured_retrieval_and_never_includes_wordlist_entries(self) -> None:
        record = {
            "document_id": "wordlist-1",
            "source_repository": "SecLists",
            "source_relative_path": "Passwords/sample.txt",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
            "content_type": "wordlist_catalog",
            "filename": "sample.txt",
            "line_count": 100,
            "description": "Fixture catalog description",
            "raw_entries": ["secret-one", "secret-two"],
        }
        result = canonicalize_archive_record("SecLists", record)
        self.assertEqual(result["metadata"]["retrieval_path"], "structured_catalog")
        self.assertIn("Fixture catalog description", result["document"])
        self.assertNotIn("secret-one", result["document"])

    def test_missing_commit_or_path_is_rejected(self) -> None:
        with self.assertRaises(ArchiveSourceError):
            canonicalize_archive_record("ExampleRepo", {"chunk_id": "x", "content": "body"})

    def test_citation_validation_requires_a_retrieved_source(self) -> None:
        source = "Source citation: [archive-source:ExampleRepo:guide.md#chunk-1@0123456789abcdef0123456789abcdef01234567]"
        citation = "[archive-source:ExampleRepo:guide.md#chunk-1@0123456789abcdef0123456789abcdef01234567]"
        valid = validate_source_citations(f"Evidence {citation}", [source])
        self.assertEqual(valid["status"], "valid")
        self.assertEqual(valid["validation_type"], "citation_membership_only")
        self.assertEqual(valid["claim_entailment"], "not_assessed")
        self.assertEqual(validate_source_citations("Evidence", [source])["status"], "missing")
        self.assertEqual(validate_source_citations("Evidence [archive-source:Other:bad.md#id@0123456789abcdef0123456789abcdef01234567]", [source])["status"], "invalid")
        fabricated = "Evidence [archive-source:Other:bad.md#id@0123456789abcdef0123456789abcdef01234567]"
        self.assertEqual(validate_source_citations(fabricated, [])['status'], "invalid")


if __name__ == "__main__":
    unittest.main()
