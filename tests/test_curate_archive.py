import unittest
import json
import tempfile
from pathlib import Path

from framework.knowledge.curate_archive import _has_unclosed_fence, _is_selected, _markdown_blocks, _split_markdown, _structured_projection, expand_nuclei_metadata


class WordTokenizer:
    def tokenize(self, value: bytes, add_bos: bool = False) -> list[bytes]:
        return value.decode("utf-8").split()


class ArchiveCurationTests(unittest.TestCase):
    def test_structured_exploit_projection_drops_executable_fields(self) -> None:
        row = {
            "edb_id": "12345",
            "title": "Example advisory",
            "source_relative_path": "exploits/example.txt",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
            "source_repository": "ExploitDB",
            "content_hash": "a" * 64,
            "commands": ["do-not-copy"],
            "source_codes_field": "do-not-copy",
            "summary": "Metadata only summary.",
        }
        projected = _structured_projection("ExploitDB", row)
        self.assertNotIn("commands", projected)
        self.assertNotIn("source_codes_field", projected)
        self.assertIn("Metadata only summary.", projected["content"])

    def test_dataset_projection_drops_text_previews(self) -> None:
        row = {
            "dataset_id": "DS-1", "source_relative_path": "datasets/example.jsonl",
            "source_commit": "0123456789abcdef0123456789abcdef01234567",
            "source_repository": "Security-Datasets", "text_preview": "credential-like preview",
            "content_type": "dataset", "data_format": "jsonl",
        }
        projected = _structured_projection("Security-Datasets", row)
        self.assertNotIn("text_preview", projected)
        self.assertNotIn("credential-like preview", projected["content"])

    def test_rejects_cve_records_outside_curated_kev_selection(self) -> None:
        row = {"document_id": "CVE-2020-0001", "content": "CVE-2020-0001", "record_status": "PUBLISHED"}
        self.assertFalse(_is_selected("cvelistV5", row, {"CVE-2020-0002"}))
        self.assertTrue(_is_selected("cvelistV5", row, {"CVE-2020-0001"}))

    def test_nuclei_metadata_selection_includes_informational_templates(self) -> None:
        row = {"template_id": "informational-check", "severity": "info"}
        self.assertTrue(_is_selected("Nuclei-Templates", row, set()))

    def test_expanding_nuclei_uses_local_metadata_and_drops_request_bodies(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            slice_path = root / "selected.jsonl"
            slice_path.write_text(
                json.dumps({"repository": "KEV", "record": {"document_id": "CVE-2025-12345"}}) + "\n",
                encoding="utf-8",
            )
            metadata_path = root / "nuclei.jsonl"
            metadata_path.write_text(json.dumps({
                "template_id": "informational-check", "name": "Information disclosure check",
                "severity": "info", "source_relative_path": "http/info/check.yaml",
                "request": "must not be copied", "source_code": "must not be copied",
            }) + "\n", encoding="utf-8")
            result = expand_nuclei_metadata(slice_path, metadata_path)
            rows = [json.loads(line) for line in slice_path.read_text(encoding="utf-8").splitlines()]

        nuclei = next(row["record"] for row in rows if row["repository"] == "Nuclei-Templates")
        self.assertEqual(result["nuclei_metadata_records"], 1)
        self.assertEqual(nuclei["severity"], "info")
        self.assertNotIn("request", nuclei)
        self.assertNotIn("source_code", nuclei)
        self.assertTrue(any(row["repository"] == "KEV" for row in rows))

    def test_fence_check_recognizes_complete_and_split_blocks(self) -> None:
        self.assertFalse(_has_unclosed_fence("```python\nprint('x')\n```"))
        self.assertTrue(_has_unclosed_fence("```python\nprint('x')"))

    def test_markdown_chunking_keeps_code_blocks_atomic(self) -> None:
        content = "# Heading\n\n" + " ".join(["explanation"] * 35) + "\n\n```python\nprint('complete')\n```\n\n" + " ".join(["ending"] * 35)
        chunks = _split_markdown(content, WordTokenizer(), target_tokens=24, max_tokens=60)
        self.assertIsNotNone(chunks)
        self.assertGreater(len(chunks), 1)
        code_chunks = [chunk for chunk in chunks if "print('complete')" in chunk]
        self.assertEqual(len(code_chunks), 1)
        self.assertFalse(_has_unclosed_fence(code_chunks[0]))
        self.assertTrue(all(len(WordTokenizer().tokenize(chunk.encode())) <= 60 for chunk in chunks))


if __name__ == "__main__":
    unittest.main()
