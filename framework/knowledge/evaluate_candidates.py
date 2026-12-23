"""Run a non-gold exact-reference probe against the curated archive corpus."""

from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import statistics
import time
from typing import Any, Callable
from urllib.parse import unquote

from framework.adapters import ChromaRAG, ScopedRAG, StructuredJSONLRAG
from framework.config import load_config
from framework.knowledge.curate_archive import DATA_DIR


_CITATION = re.compile(r"\[archive-source:([^:]+):(.*?)#([^@]+)@([0-9a-f]{40})\]")


def load_indexed_source_records(*paths: str | Path) -> list[dict[str, Any]]:
    """Load reference metadata from the exact JSONL inputs used by the indexes."""
    records: list[dict[str, Any]] = []
    for path in paths:
        for line_number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            item = json.loads(line)
            metadata = item.get("metadata") or {}
            repository = metadata.get("source_repository")
            if not repository:
                raise ValueError(f"{path}:{line_number} is missing indexed source_repository metadata")
            records.append({
                "repository": str(repository),
                "record": {
                    **metadata,
                    "source_relative_path": metadata.get("source_relative_path"),
                    "chunk_id": metadata.get("source_chunk_id"),
                    "document_id": metadata.get("source_document_id"),
                    "dataset_id": metadata.get("source_record_id"),
                    "template_id": metadata.get("template_id"),
                },
            })
    return records


def load_relevance_labels(path: str | Path) -> list[dict[str, str]]:
    """Load nonblank human labels from the review CSV without accepting AI labels."""
    labels: list[dict[str, str]] = []
    with Path(path).open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        required = {"question_id", "candidate_sha256", "human_label", "reviewer", "review_method"}
        if not required.issubset(reader.fieldnames or ()):
            raise ValueError(f"relevance label CSV must include columns: {', '.join(sorted(required))}")
        for line_number, row in enumerate(reader, start=2):
            label = (row.get("human_label") or "").strip().casefold()
            if not label:
                continue
            reviewer = (row.get("reviewer") or "").strip()
            method = (row.get("review_method") or "").strip().casefold()
            if not reviewer or method != "human" or reviewer.casefold() in {"codex", "codex assistant", "chatgpt", "openai"}:
                raise ValueError(f"relevance label at CSV row {line_number} must identify a human reviewer")
            labels.append({
                "question_id": (row.get("question_id") or "").strip(),
                "candidate_sha256": (row.get("candidate_sha256") or "").strip().casefold(),
                "human_label": label,
                "reviewer": reviewer,
                "review_method": method,
            })
    return labels


def _expectations(question: dict[str, Any]) -> list[dict[str, Any]]:
    value = question.get("expected_document_or_topic", [])
    return value if isinstance(value, list) else [value]


def _repositories(question: dict[str, Any]) -> set[str]:
    value = question.get("expected_source_repository", [])
    return set(value if isinstance(value, list) else [value])


def _source_available(question: dict[str, Any], source_records: list[dict[str, Any]]) -> bool:
    repositories = _repositories(question)
    for expectation in _expectations(question):
        expected_path = expectation.get("source_relative_path")
        expected_id = expectation.get("document_or_chunk_id") or expectation.get("dataset_id")
        for envelope in source_records:
            if envelope.get("repository") not in repositories:
                continue
            record = envelope.get("record", {})
            if expected_path and record.get("source_relative_path") != expected_path:
                continue
            ids = {str(record.get(key, "")) for key in ("chunk_id", "document_id", "dataset_id", "template_id")}
            if (expected_id and expected_id in ids) or (expected_path and not expected_id):
                return True
            if expected_path and expected_path == record.get("source_relative_path") and not expectation.get("document_or_chunk_id"):
                return True
    return False


def _document_matches(question: dict[str, Any], document: str) -> bool:
    citations = list(_CITATION.finditer(document))
    if not citations:
        return False
    repositories = _repositories(question)
    expectations = _expectations(question)
    for citation in citations:
        repository, path, source_id, _commit = citation.groups()
        if repository not in repositories:
            continue
        path = unquote(path)
        source_id = unquote(source_id)
        for expectation in expectations:
            expected_path = expectation.get("source_relative_path")
            expected_id = expectation.get("document_or_chunk_id") or expectation.get("dataset_id")
            if expected_path and path != expected_path:
                continue
            if expected_id and source_id.split("#derived-", 1)[0] != expected_id:
                continue
            if expected_path or expected_id:
                return True
    return False


def _parent_document_ids(
    question: dict[str, Any], source_records: list[dict[str, Any]]
) -> dict[str, set[str]]:
    """Return selected parent document IDs keyed by (repository, path)."""
    expectations = _expectations(question)
    repositories = question.get("expected_source_repository", [])
    repositories = repositories if isinstance(repositories, list) else [repositories]
    expected_parents: dict[str, str | None] = {}
    for repository, expectation in zip(repositories, expectations):
        path = expectation.get("source_relative_path")
        if path:
            expected_parents[f"{repository}:{path}"] = (
                str(expectation["parent_document_id"])
                if expectation.get("parent_document_id") else None
            )
    parents: dict[str, set[str]] = defaultdict(set)
    for envelope in source_records:
        repository = envelope.get("repository")
        record = envelope.get("record", {})
        path = record.get("source_relative_path")
        parent_id = record.get("document_id")
        key = f"{repository}:{path}"
        expected_parent_id = expected_parents.get(key)
        if key in expected_parents and parent_id and (
            expected_parent_id is None or str(parent_id) == expected_parent_id
        ):
            parents[key].add(str(parent_id))
    return parents


def _document_matches_parent(
    document: str, parent_ids: dict[str, set[str]]
) -> bool:
    """Match a retrieved parent record for a chunk-level expected reference."""
    for citation in _CITATION.finditer(document):
        repository, path, source_id, _commit = citation.groups()
        key = f"{repository}:{unquote(path)}"
        if unquote(source_id) in parent_ids.get(key, set()):
            return True
    return False


def evaluate_candidate_retrieval(
    questions: list[dict[str, Any]],
    source_records: list[dict[str, Any]],
    retrieve: Callable[[str, int], list[str]],
    *,
    source_commits: dict[str, str],
    ks: tuple[int, ...] = (5, 10),
    relevance_labels: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    available = 0
    hits: Counter[int] = Counter()
    parent_available = 0
    parent_hits: Counter[int] = Counter()
    reciprocal_ranks: list[float] = []
    parent_reciprocal_ranks: list[float] = []
    latencies: list[float] = []
    correctness = 0
    citation_total = 0
    candidate_hashes: dict[str, set[str]] = {}
    candidate_counts: dict[str, int] = {}
    precision_k = min(5, max(ks))
    by_domain: dict[str, dict[str, int]] = defaultdict(lambda: {f"available@{k}": 0 for k in ks} | {f"hit@{k}": 0 for k in ks})

    for question in questions:
        domain = str(question.get("domain", "unknown"))
        source_present = _source_available(question, source_records)
        available += int(source_present)
        parent_ids = _parent_document_ids(question, source_records)
        parent_source_present = bool(parent_ids)
        parent_available += int(parent_source_present)
        by_domain[domain]["available_questions"] = by_domain[domain].get("available_questions", 0) + int(source_present)
        started = time.perf_counter()
        results = retrieve(str(question["question"]), max(ks))
        question_id = str(question.get("question_id", ""))
        selected_candidates = results[:precision_k]
        candidate_hashes[question_id] = {
            hashlib.sha256(str(document).encode("utf-8")).hexdigest() for document in selected_candidates
        }
        candidate_counts[question_id] = len(selected_candidates)
        latencies.append((time.perf_counter() - started) * 1000)
        for document in results:
            for match in _CITATION.finditer(document):
                citation_total += 1
                repository, _path, _source_id, commit = match.groups()
                correctness += int(source_commits.get(repository) == commit)
        rank = next((index for index, document in enumerate(results, start=1) if _document_matches(question, document)), None)
        parent_rank = next((
            index for index, document in enumerate(results, start=1)
            if _document_matches_parent(document, parent_ids)
        ), None)
        reciprocal_ranks.append(1 / rank if rank else 0.0)
        parent_reciprocal_ranks.append(1 / parent_rank if parent_rank else 0.0)
        for k in ks:
            hit = rank is not None and rank <= k
            parent_hit = parent_rank is not None and parent_rank <= k
            hits[k] += int(hit)
            parent_hits[k] += int(parent_hit)
            by_domain[domain][f"available@{k}"] += int(source_present)
            by_domain[domain][f"hit@{k}"] += int(hit)
            parent_available_key = f"parent_available@{k}"
            parent_hit_key = f"parent_hit@{k}"
            by_domain[domain][parent_available_key] = (
                by_domain[domain].get(parent_available_key, 0) + int(parent_source_present)
            )
            by_domain[domain][parent_hit_key] = (
                by_domain[domain].get(parent_hit_key, 0) + int(parent_hit)
            )

    total = len(questions)
    corrected_references = any("reference_validation" in question for question in questions)
    reference_denominator = available if corrected_references else total
    parent_denominator = parent_available if corrected_references else total
    question_by_id = {str(question.get("question_id", "")): question for question in questions}
    if relevance_labels is None:
        relevance_labels = []
    allowed_labels = {"relevant", "partially_relevant", "not_relevant"}
    judged: dict[tuple[str, str], dict[str, Any]] = {}
    for item in relevance_labels:
        question_id = str(item.get("question_id", "")).strip()
        digest = str(item.get("candidate_sha256", "")).strip().casefold()
        label = str(item.get("human_label", "")).strip().casefold()
        reviewer = str(item.get("reviewer", "")).strip()
        method = str(item.get("review_method", "")).strip().casefold()
        if label not in allowed_labels:
            raise ValueError(f"unsupported human relevance label: {label}")
        if not reviewer or method != "human" or reviewer.casefold() in {"codex", "codex assistant", "chatgpt", "openai"}:
            raise ValueError("relevance labels must be human-reviewed")
        key = (question_id, digest)
        if key in judged:
            raise ValueError(f"duplicate relevance label for question/candidate: {question_id}")
        judged[key] = item
    valid_question_ids = {
        question_id for question_id, question in question_by_id.items()
        if not corrected_references or _source_available(question, source_records)
    }
    stale = [
        question_id for question_id, digest in judged
        if question_id not in valid_question_ids or digest not in candidate_hashes.get(question_id, set())
    ]
    if stale:
        raise ValueError(
            "relevance labels do not match current top-K candidates: "
            + ", ".join(sorted(set(stale))[:10])
        )
    reviewed_question_ids = {question_id for question_id, _digest in judged}
    relevant_count = sum(item["human_label"] == "relevant" for item in judged.values())
    partial_count = sum(item["human_label"] == "partially_relevant" for item in judged.values())
    not_relevant_count = sum(item["human_label"] == "not_relevant" for item in judged.values())
    reviewable_candidates = sum(candidate_counts[question_id] for question_id in reviewed_question_ids)
    precision = relevant_count / len(judged) if judged else None
    precision_evaluation = {
        "k": precision_k,
        "method": "strict_precision_relevant_only; partially_relevant reported separately",
        "relevant_count": relevant_count,
        "partially_relevant_count": partial_count,
        "not_relevant_count": not_relevant_count,
        "judged_candidate_count": len(judged),
        "unjudged_candidate_count": max(0, reviewable_candidates - len(judged)),
        "candidate_count_for_reviewed_questions": reviewable_candidates,
        "candidate_coverage": len(judged) / reviewable_candidates if reviewable_candidates else None,
        "reviewed_question_count": len(reviewed_question_ids),
        "reviewable_question_count": reference_denominator,
        "reviewed_question_coverage": (
            len(reviewed_question_ids) / reference_denominator if reference_denominator else None
        ),
        "reviewers": sorted({str(item["reviewer"]).strip() for item in judged.values()}),
    }
    return {
        "status": "partially_reference_validated_candidate_probe" if corrected_references else "candidate_reference_probe_not_gold",
        "relevance_review": "not_completed; archive guide requires independent review before interpreting as retrieval quality",
        "parent_document_match_definition": (
            "same expected repository and path, with a citation ID equal to the explicit "
            "parent_document_id resolved from the pinned archive and present in the selected slice; "
            "diagnostic document-level match, not chunk-level relevance or entailment"
        ),
        "questions": total,
        "evaluated_questions": reference_denominator,
        "excluded_questions_no_indexed_reference": total - reference_denominator,
        "expected_source_present_in_curated_slice": available,
        "expected_source_absent_from_curated_slice": total - available,
        "expected_source_present_in_indexed_corpus": available,
        "expected_source_absent_from_indexed_corpus": total - available,
        "expected_parent_document_present_in_curated_slice": parent_available,
        "expected_parent_document_absent_from_curated_slice": total - parent_available,
        "recall_against_candidate_references": {
            str(k): hits[k] / reference_denominator if reference_denominator else 0.0 for k in ks
        },
        "recall_against_all_questions": {str(k): hits[k] / total if total else 0.0 for k in ks},
        "recall_on_available_candidate_sources": {
            str(k): hits[k] / available if available else 0.0 for k in ks
        },
        "mrr": statistics.mean(reciprocal_ranks) if reciprocal_ranks else 0.0,
        "parent_document_matches_at_k": {str(k): parent_hits[k] for k in ks},
        "recall_against_parent_documents": {
            str(k): parent_hits[k] / parent_denominator if parent_denominator else 0.0 for k in ks
        },
        "recall_on_available_parent_documents": {
            str(k): parent_hits[k] / parent_available if parent_available else 0.0 for k in ks
        },
        "parent_document_mrr": (
            statistics.mean(parent_reciprocal_ranks) if parent_reciprocal_ranks else 0.0
        ),
        "precision": precision,
        "precision_evaluation": precision_evaluation,
        "citation_commit_correctness": correctness / citation_total if citation_total else None,
        "citation_count": citation_total,
        "latency_ms": {
            "mean": statistics.mean(latencies) if latencies else 0.0,
            "p50": statistics.median(latencies) if latencies else 0.0,
        },
        "domains": dict(sorted(by_domain.items())),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-dir", type=Path, default=Path(__file__).resolve().parents[1] / "config")
    parser.add_argument("--questions", type=Path, default=Path(__file__).with_name("archive_audit") / "retrieval_questions_corrected.jsonl")
    parser.add_argument("--indexed-vector", type=Path, default=DATA_DIR / "curated_vector_pilot.jsonl")
    parser.add_argument("--indexed-structured", type=Path, default=DATA_DIR / "curated_structured_catalog.jsonl")
    parser.add_argument("--output", type=Path, default=Path(__file__).with_name("data") / "candidate_retrieval_probe_corrected.json")
    parser.add_argument("--relevance-labels", type=Path)
    args = parser.parse_args()

    config = load_config(args.config_dir)
    vector_config = config.rag_sources["pentest_docs"]
    catalog_config = config.rag_sources["pentest_catalog"]
    sources = ScopedRAG({
        "pentest_docs": ChromaRAG(vector_config.collection, vector_config.path),
        "pentest_catalog": StructuredJSONLRAG(catalog_config.path),
    })
    questions = [json.loads(line) for line in args.questions.read_text(encoding="utf-8").splitlines() if line.strip()]
    source_records = load_indexed_source_records(args.indexed_vector, args.indexed_structured)
    lock = json.loads((Path(__file__).with_name("archive_audit") / "source_lock.json").read_text(encoding="utf-8"))
    commits = {item["name"]: item["source_commit"] for item in lock["repositories"]}
    labels = load_relevance_labels(args.relevance_labels) if args.relevance_labels else None
    report = evaluate_candidate_retrieval(
        questions, source_records, sources.query, source_commits=commits, relevance_labels=labels,
    )
    vector_snapshot = sources.sources["pentest_docs"].snapshot_info()
    vector_snapshot.pop("path", None)
    report["vector_snapshot"] = vector_snapshot
    structured_snapshot = sources.sources["pentest_catalog"].snapshot_info()
    structured_snapshot["path"] = "framework/knowledge/data/curated_structured_catalog.jsonl"
    report["structured_catalog"] = structured_snapshot
    report["evaluation_reference_corpus"] = {
        "vector_path": str(args.indexed_vector),
        "vector_records": sum(1 for line in args.indexed_vector.read_text(encoding="utf-8").splitlines() if line.strip()),
        "structured_path": str(args.indexed_structured),
        "structured_records": sum(1 for line in args.indexed_structured.read_text(encoding="utf-8").splitlines() if line.strip()),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
