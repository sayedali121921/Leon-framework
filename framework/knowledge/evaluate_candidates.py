"""Run a non-gold exact-reference probe against the curated archive corpus."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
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


def evaluate_candidate_retrieval(
    questions: list[dict[str, Any]],
    source_records: list[dict[str, Any]],
    retrieve: Callable[[str, int], list[str]],
    *,
    source_commits: dict[str, str],
    ks: tuple[int, ...] = (5, 10),
) -> dict[str, Any]:
    available = 0
    hits: Counter[int] = Counter()
    reciprocal_ranks: list[float] = []
    latencies: list[float] = []
    correctness = 0
    citation_total = 0
    by_domain: dict[str, dict[str, int]] = defaultdict(lambda: {f"available@{k}": 0 for k in ks} | {f"hit@{k}": 0 for k in ks})

    for question in questions:
        domain = str(question.get("domain", "unknown"))
        source_present = _source_available(question, source_records)
        available += int(source_present)
        by_domain[domain]["available_questions"] = by_domain[domain].get("available_questions", 0) + int(source_present)
        started = time.perf_counter()
        results = retrieve(str(question["question"]), max(ks))
        latencies.append((time.perf_counter() - started) * 1000)
        for document in results:
            for match in _CITATION.finditer(document):
                citation_total += 1
                repository, _path, _source_id, commit = match.groups()
                correctness += int(source_commits.get(repository) == commit)
        rank = next((index for index, document in enumerate(results, start=1) if _document_matches(question, document)), None)
        reciprocal_ranks.append(1 / rank if rank else 0.0)
        for k in ks:
            hit = rank is not None and rank <= k
            hits[k] += int(hit)
            by_domain[domain][f"available@{k}"] += int(source_present)
            by_domain[domain][f"hit@{k}"] += int(hit)

    total = len(questions)
    return {
        "status": "candidate_reference_probe_not_gold",
        "relevance_review": "not_completed; archive guide requires independent review before interpreting as retrieval quality",
        "questions": total,
        "expected_source_present_in_curated_slice": available,
        "expected_source_absent_from_curated_slice": total - available,
        "recall_against_candidate_references": {str(k): hits[k] / total if total else 0.0 for k in ks},
        "recall_on_available_candidate_sources": {
            str(k): hits[k] / available if available else 0.0 for k in ks
        },
        "mrr": statistics.mean(reciprocal_ranks) if reciprocal_ranks else 0.0,
        "precision": None,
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
    parser.add_argument("--questions", type=Path, default=Path(__file__).with_name("archive_audit") / "retrieval_questions.jsonl")
    parser.add_argument("--source-slice", type=Path, default=DATA_DIR / "selected_source_records.jsonl")
    parser.add_argument("--output", type=Path, default=Path(__file__).with_name("data") / "candidate_retrieval_probe.json")
    args = parser.parse_args()

    config = load_config(args.config_dir)
    vector_config = config.rag_sources["pentest_docs"]
    catalog_config = config.rag_sources["pentest_catalog"]
    sources = ScopedRAG({
        "pentest_docs": ChromaRAG(vector_config.collection, vector_config.path),
        "pentest_catalog": StructuredJSONLRAG(catalog_config.path),
    })
    questions = [json.loads(line) for line in args.questions.read_text(encoding="utf-8").splitlines() if line.strip()]
    source_records = [json.loads(line) for line in args.source_slice.read_text(encoding="utf-8").splitlines() if line.strip()]
    lock = json.loads((Path(__file__).with_name("archive_audit") / "source_lock.json").read_text(encoding="utf-8"))
    commits = {item["name"]: item["source_commit"] for item in lock["repositories"]}
    report = evaluate_candidate_retrieval(questions, source_records, sources.query, source_commits=commits)
    vector_snapshot = sources.sources["pentest_docs"].snapshot_info()
    vector_snapshot.pop("path", None)
    report["vector_snapshot"] = vector_snapshot
    structured_snapshot = sources.sources["pentest_catalog"].snapshot_info()
    structured_snapshot["path"] = "framework/knowledge/data/curated_structured_catalog.jsonl"
    report["structured_catalog"] = structured_snapshot
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
