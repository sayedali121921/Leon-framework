import unittest
import hashlib

from framework.knowledge.evaluate_candidates import (
    evaluate_candidate_retrieval, load_indexed_source_records, load_relevance_labels,
)
from pathlib import Path
import tempfile


class CandidateEvaluationTests(unittest.TestCase):
    def test_precision_candidate_window_matches_custom_retrieval_cutoff(self):
        commit = "e" * 40
        question = {
            "question_id": "q", "question": "known question", "domain": "test",
            "expected_source_repository": "HackTricks",
            "expected_document_or_topic": {"source_relative_path": "src/a.md", "document_or_chunk_id": "a"},
        }
        docs = [f"[archive-source:HackTricks:src/a.md#doc-{index}@{commit}] candidate" for index in range(3)]
        labels = [{
            "question_id": "q", "candidate_sha256": hashlib.sha256(doc.encode()).hexdigest(),
            "human_label": "relevant", "reviewer": "Awais Ali", "review_method": "human",
        } for doc in docs[:2]]

        report = evaluate_candidate_retrieval(
            [question], [], lambda _query, k: docs[:k], source_commits={"HackTricks": commit},
            ks=(1, 2), relevance_labels=labels,
        )

        self.assertEqual(report["precision_evaluation"]["k"], 2)
        self.assertEqual(report["precision_evaluation"]["candidate_count_for_reviewed_questions"], 2)

    def test_corrected_recall_denominator_excludes_unindexed_references(self):
        commit = "d" * 40
        questions = [
            {
                "question_id": "present", "question": "known question",
                "expected_source_repository": "HackTricks",
                "expected_document_or_topic": {"source_relative_path": "src/a.md", "document_or_chunk_id": "chunk-a"},
                "reference_validation": {"status": "all_expected_references_indexed"},
            },
            {
                "question_id": "absent", "question": "unavailable question",
                "expected_source_repository": [], "expected_document_or_topic": [],
                "reference_validation": {"status": "no_expected_references_indexed"},
            },
        ]
        rows = [{"repository": "HackTricks", "record": {"source_relative_path": "src/a.md", "chunk_id": "chunk-a"}}]
        doc = f"[archive-source:HackTricks:src/a.md#chunk-a@{commit}] relevant"

        report = evaluate_candidate_retrieval(
            questions, rows, lambda _q, _k: [doc], source_commits={"HackTricks": commit},
        )

        self.assertEqual(report["questions"], 2)
        self.assertEqual(report["evaluated_questions"], 1)
        self.assertEqual(report["excluded_questions_no_indexed_reference"], 1)
        self.assertEqual(report["recall_against_candidate_references"]["5"], 1.0)

    def test_indexed_reference_loader_uses_only_records_present_in_index_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            vector = Path(directory) / "vector.jsonl"
            structured = Path(directory) / "structured.jsonl"
            vector.write_text(
                '{"document":"[archive-source:HackTricks:src/a.md#chunk-a@' + "a" * 40 + ']",'
                '"metadata":{"source_repository":"HackTricks","source_relative_path":"src/a.md",'
                '"source_chunk_id":"chunk-a","source_document_id":"parent-a"}}\n',
                encoding="utf-8",
            )
            structured.write_text('', encoding="utf-8")
            rows = load_indexed_source_records(vector, structured)

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["repository"], "HackTricks")
        self.assertEqual(rows[0]["record"]["chunk_id"], "chunk-a")
        self.assertEqual(rows[0]["record"]["document_id"], "parent-a")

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

    def test_reports_parent_match_separately_from_chunk_reference_match(self) -> None:
        commit = "b" * 40
        question = {
            "question": "question about one template",
            "domain": "domain one",
            "expected_source_repository": "Nuclei-Templates",
            "expected_document_or_topic": {
                "source_relative_path": "http/example.yaml",
                "document_or_chunk_id": "template-example-http-1",
                "parent_document_id": "template-example",
            },
        }
        source_records = [{
            "repository": "Nuclei-Templates",
            "record": {
                "source_relative_path": "http/example.yaml",
                "document_id": "template-example",
                "chunk_id": "template-example-http-1",
            },
        }]
        parent_document = (
            f"[archive-source:Nuclei-Templates:http/example.yaml#template-example@{commit}]"
        )

        report = evaluate_candidate_retrieval(
            [question], source_records, lambda _query, _k: [parent_document],
            source_commits={"Nuclei-Templates": commit},
        )

        self.assertEqual(report["recall_against_candidate_references"]["5"], 0.0)
        self.assertEqual(report["parent_document_matches_at_k"]["5"], 1)
        self.assertEqual(report["recall_against_parent_documents"]["5"], 1.0)
        self.assertEqual(report["expected_parent_document_present_in_curated_slice"], 1)

    def test_parent_match_requires_expected_path_and_parent_id(self) -> None:
        commit = "c" * 40
        question = {
            "question": "question about one template",
            "domain": "domain one",
            "expected_source_repository": "Nuclei-Templates",
            "expected_document_or_topic": {
                "source_relative_path": "http/example.yaml",
                "document_or_chunk_id": "template-example-http-1",
                "parent_document_id": "template-example",
            },
        }
        source_records = [{
            "repository": "Nuclei-Templates",
            "record": {
                "source_relative_path": "http/example.yaml",
                "document_id": "template-example",
                "chunk_id": "template-example-http-1",
            },
        }]
        sibling_document = (
            f"[archive-source:Nuclei-Templates:http/example.yaml#different-parent@{commit}]"
        )

        report = evaluate_candidate_retrieval(
            [question], source_records, lambda _query, _k: [sibling_document],
            source_commits={"Nuclei-Templates": commit},
        )

        self.assertEqual(report["parent_document_matches_at_k"]["5"], 0)

    def test_precision_uses_explicit_human_labels_and_reports_sample_coverage(self):
        commit = "e" * 40
        question = {
            "question_id": "reviewed", "question": "known question", "domain": "test",
            "expected_source_repository": "HackTricks",
            "expected_document_or_topic": {"source_relative_path": "src/a.md", "document_or_chunk_id": "a"},
            "reference_validation": {"status": "all_expected_references_indexed"},
        }
        docs = [
            f"[archive-source:HackTricks:src/a.md#doc-{i}@{commit}] candidate {i}"
            for i in range(3)
        ]
        labels = [{
            "question_id": "reviewed", "candidate_sha256": hashlib.sha256(doc.encode()).hexdigest(),
            "human_label": label, "reviewer": "Awais Ali", "review_method": "human",
        } for doc, label in zip(docs, ("relevant", "partially_relevant", "not_relevant"), strict=True)]

        report = evaluate_candidate_retrieval(
            [question], [{"repository": "HackTricks", "record": {"source_relative_path": "src/a.md", "chunk_id": "a"}}],
            lambda _query, _k: docs, source_commits={"HackTricks": commit}, relevance_labels=labels,
        )

        self.assertAlmostEqual(report["precision"], 1 / 3)
        self.assertEqual(report["precision_evaluation"]["k"], 5)
        self.assertEqual(report["precision_evaluation"]["judged_candidate_count"], 3)
        self.assertEqual(report["precision_evaluation"]["relevant_count"], 1)
        self.assertEqual(report["precision_evaluation"]["partially_relevant_count"], 1)
        self.assertEqual(report["precision_evaluation"]["reviewed_question_count"], 1)
        self.assertEqual(report["precision_evaluation"]["candidate_coverage"], 1.0)

    def test_precision_rejects_assistant_reviewer_and_stale_candidate_labels(self):
        commit = "f" * 40
        doc = f"[archive-source:HackTricks:src/a.md#doc@{commit}] candidate"
        question = {
            "question_id": "reviewed", "question": "known question", "domain": "test",
            "expected_source_repository": "HackTricks",
            "expected_document_or_topic": {"source_relative_path": "src/a.md", "document_or_chunk_id": "a"},
        }
        base = {
            "question_id": "reviewed", "candidate_sha256": hashlib.sha256(doc.encode()).hexdigest(),
            "human_label": "relevant", "reviewer": "Codex assistant", "review_method": "human",
        }
        args = ([question], [], lambda _query, _k: [doc])
        with self.assertRaisesRegex(ValueError, "must be human-reviewed"):
            evaluate_candidate_retrieval(*args, source_commits={"HackTricks": commit}, relevance_labels=[base])
        stale = {**base, "reviewer": "Awais Ali", "candidate_sha256": "0" * 64}
        with self.assertRaisesRegex(ValueError, "do not match current top-K candidates"):
            evaluate_candidate_retrieval(*args, source_commits={"HackTricks": commit}, relevance_labels=[stale])

    def test_relevance_label_loader_skips_blank_rows_and_requires_human_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "labels.csv"
            path.write_text(
                "question_id,candidate_sha256,human_label,reviewer,review_method\n"
                "q1," + "a" * 64 + ",relevant,Awais Ali,human\n"
                "q2," + "b" * 64 + ",,,,\n",
                encoding="utf-8",
            )
            labels = load_relevance_labels(path)
            self.assertEqual(len(labels), 1)
            self.assertEqual(labels[0]["reviewer"], "Awais Ali")

            path.write_text(
                "question_id,candidate_sha256,human_label,reviewer,review_method\n"
                "q1," + "a" * 64 + ",relevant,Codex assistant,human\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "identify a human reviewer"):
                load_relevance_labels(path)


if __name__ == "__main__":
    unittest.main()
