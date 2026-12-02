import unittest

from framework.knowledge.evaluate_candidates import evaluate_candidate_retrieval


class CandidateEvaluationTests(unittest.TestCase):
    def test_reports_available_source_recall_without_claiming_gold_precision(self) -> None:
        commit = "a" * 40
        questions = [
            {
                "question": "question one",
                "domain": "domain one",
                "expected_source_repository": "HackTricks",
                "expected_document_or_topic": {
                    "source_relative_path": "src/example.md",
                    "document_or_chunk_id": "chunk-1",
                },
            },
            {
                "question": "question two",
                "domain": "domain two",
                "expected_source_repository": "Nuclei-Templates",
                "expected_document_or_topic": {
                    "source_relative_path": "http/missing.yaml",
                    "document_or_chunk_id": "template-missing",
                },
            },
        ]
        source_records = [{
            "repository": "HackTricks",
            "record": {"source_relative_path": "src/example.md", "chunk_id": "chunk-1"},
        }]
        document = f"Source citation: [archive-source:HackTricks:src/example.md#chunk-1@{commit}]\nEvidence"
        report = evaluate_candidate_retrieval(
            questions, source_records, lambda query, k: [document] if query == "question one" else [],
            source_commits={"HackTricks": commit},
        )

        self.assertEqual(report["expected_source_present_in_curated_slice"], 1)
        self.assertEqual(report["recall_against_candidate_references"]["5"], 0.5)
        self.assertEqual(report["citation_commit_correctness"], 1.0)
        self.assertIsNone(report["precision"])
        self.assertEqual(report["status"], "candidate_reference_probe_not_gold")


if __name__ == "__main__":
    unittest.main()
