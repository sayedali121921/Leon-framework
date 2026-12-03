# Pentest Archive to Leon RAG Readiness

**Assessment date:** 2026-12-03

**Status:** Integrated, bounded pilot operational; broad retrieval readiness is not established.

## Phase 1 and Phase 2 reconciliation

The Phase 1/2 archive audit was reconstructed from its manifests, validation outputs, repository reports, checkpoints, source catalogues and evaluation guide. The historical figures are archive audit results, not Leon ingestion counts. The reports account for all 13 source repositories. Phase 2 classified the archive `READY_WITH_WARNINGS`; the selected records are pinned to the repository commits in `archive_audit/source_lock.json`.

Phase 2 recounted 1,144,192 rows across overlapping catalogs and verified 1,049,216 hash-bearing rows with no mismatches; 1,730 records lacked hashes. It recorded 1,171 repeated ExploitDB chunk IDs and supplied a derived collision map. The 110 evaluation questions reference 117 resolvable paths, but the archive guide explicitly requires relevance review before using them as strict gold labels.

Inherited source gaps remain: 17 missing HackTricks paths, five missing PayloadsAllTheThings paths, 547 absent ExploitDB tracked paths and 551 metadata-only ExploitDB records, the pinned how2heap glibc submodule, 149 CTF Wiki PDFs with weak or empty extraction, opaque/large Security-Datasets artifacts, and 319 ancillary Nuclei files outside the template catalog. Full near-duplicate analysis and OCR/forensic extraction remain incomplete. These were preserved and classified rather than silently represented as complete.

The CVE catalog used for the pilot is the corrected v3 catalogue: 894,969 retrieval chunks, covering 436,021 CVEs and 3,791 delta events, with zero parse errors in the final output. This supersedes stale initial error counts in the audit history; it does not mean all 894,969 rows were embedded.

## What Leon now consumes

The normalizer copied 33,576 sanitized rows from all 13 source catalogs into `data/selected_source_records.jsonl` (SHA-256 `78b1bd7d9bb27f868461704437be55b0243e586653c24999af55a25289f74549`). It uses the local Nomic tokenizer to measure document input length, keeps the `search_document:` prefix budget within 700 tokens, and gives chunk content a 550-token target. Identifiers are deterministic and collision-safe across source repository, pinned commit, relative path, source ID, normalized body hash and duplicate ordinal. All emitted IDs are unique.

| State | Contents | Verified count |
| --- | --- | ---: |
| Audited | Phase 1/2 source catalogs | 13 repositories; overlapping archive row counts above |
| Selected and copied | Sanitized source-record slice | 33,576 rows |
| Normalized for vector search | Explanatory/code material from five repositories | 3,695 chunks |
| Normalized for structured search | CVE/KEV and catalog/reference data | 31,446 records |
| Live vector snapshot | Leon `pentest_docs`, version `archive-pilot-20261202-4de727a3409a019f` | 3,695 Chroma records; manifest and collection counts agree |
| Live structured search | Leon `pentest_catalog`, local JSONL + in-memory FTS5 | 31,446 records |
| Directly retrieved during verification | OWASP SQL injection passages, exact CVE `CVE-2026-125160`, Nuclei ID `cs141-default-login`, GTFOBins query | All returned provenance citations |

The 14,586 Nuclei rows are metadata only; request/template bodies are removed. SecLists and Security-Datasets are catalog-only. ExploitDB is metadata-only. PDFs, wordlist contents, opaque event previews, archived LOLBAS and raw payload/template/code bodies are excluded. Vector output SHA-256 is `4de727a3409a019f9095e73d5e5e3d25d12a46f8a86b68f419cf740c5075a627`; structured output SHA-256 is `baf2b118b48a57b545086f5cd739960cc15e2c34f8ef71aa05052dace5bccc13`.

Normalization excluded 501 records with an indivisible oversized block and 94 records with unbalanced code fences. These omissions are explicit; code blocks were not split just to force those records into the index.

## Retrieval probe

The saved pre-adjudication baseline ran all 110 archive candidate questions through the configured Chroma and structured sources, at K=10. At that time, only 24/110 exact expected source references were found in the 33,576-row slice. After source interleaving, it returned an exact candidate-reference match in 12/110 queries at K=5 and 15/110 at K=10; the references had not been independently reviewed. Candidate MRR was 0.0555. Mean query latency was 36.9 ms and median 32.8 ms on that run; this is a small, warm local probe, not a production performance benchmark. Citation commit pins were correct for all 1,090 citations emitted. These are candidate-reference diagnostics, not judged relevance metrics.

These figures show that the current candidate evaluator and selection do not demonstrate broad retrieval quality. They are not gold Recall@K or Precision@K. Precision is not calculated; answer faithfulness and context completeness have not been judged. The evaluation guide requires independent relevance review of at least 20 questions and a second reviewer, and specifies broader ranking, context and answer metrics. Hybrid/reranking changes are deferred until that review and a reproducible baseline identify a concrete retrieval failure pattern.

A pinned-archive crosswalk now records a `parent_document_id` for all 117 expected source references in the 110-question set; the original chunk/dataset IDs remain unchanged. Six prompts or rubrics were clarified against their cited evidence, including two Security-Datasets ZIP entries marked `cataloged_only`. On the revised wording, exact candidate-reference matches are 10/110 at K=5 and 15/110 at K=10. Parent-document matches are 23/110 at both K values, with 46/110 expected parent documents represented in the selected slice (23/46 matched). This follow-up is saved at `agent_workspace/handoff/rag_candidate_probe_repaired_labels_2026-12-03.json`; the earlier granularity report and December 2 per-question failure analysis use the previous question wording. These remain diagnostic matches, not judged relevance or evidence entailment.

After moving natural-language fields out of insertion-order exact lookup and into BM25 ranking, the same 110 questions were rerun against the unchanged curated snapshots. The current worktree probe reports 11/110 exact candidate-reference matches at K=5 and 15/110 at K=10; parent-document matches are 23/110 at K=5 and 24/110 at K=10 (46 expected parents available). This is a small diagnostic change, not evidence of a broad retrieval improvement; question relevance remains unreviewed. Full output is saved locally as `agent_workspace/handoff/rag_candidate_probe_current_worktree_2026-12-03.json`.

## Reliability and citations

- Each archive passage contains repository, source-relative path, source record ID and source commit citation text.
- Agent citation validation requires citations to resolve to documents in that turn's retrieved set; missing/unknown references set `review_required` and are included in audit metadata. This proves source membership, not claim entailment.
- In the existing scan pipeline, recon no longer retrieves background passages before a granted Nmap step has produced evidence. Later agents build their retrieval query from successful, normalized open-service product/version fields, ignoring earlier model-written hypotheses. The query source and SHA-256 are recorded in agent audit details and the structured report. This narrows the observed Apache trace path; it does not improve general retrieval quality or prove citation entailment.
- Snapshot refresh creates a new collection and swaps the manifest atomically; previous manifests and collections are retained. Rollback resolves a retained version and atomically reactivates it. Existing CVE and MITRE snapshots were not changed. Unit regression tests cover refresh/rollback failure and retention behavior.
- Structured data uses exact keys and local SQLite FTS5, not dense embeddings. No network access or source code execution is part of ingestion, refresh, or query.
- Existing per-agent source scopes are extended with the curated documentation/catalog sources. Retrieval degrades to available scoped sources when another source reports a RAG error.

## Validation

- Historical focused evaluator, normalization, scoped retrieval, citation, structured catalog, bootstrap and refresh tests (2026-12-02): **32 passed** in 2.16 seconds.
- Earlier full suite before retrieval-query changes: with `CYBER_AGENT_MODELS_DIR` set, **242 tests run, 236 passed, 6 skipped, 36 subtests passed** in 10.270 seconds; with it unset, **242 tests run, 236 passed, 6 skipped, 36 subtests passed** in 10.143 seconds. The config resolver gives explicit `models_dir` precedence in both states.
- Latest Windows CPython 3.12.10 run after the retrieval-query and citation fixture checks: `python -m unittest discover -s tests -q` — **250 tests run, 244 passed, 6 skipped**. The fixture covers normalized scan facts, query-source auditing, retrieved citation resolution, and review status; it does not establish semantic entailment. `python -m pip check`, `python -m compileall -q framework ui tests`, and `git diff --check` succeeded.
- Live Chroma manifest count matched the actual collection count: **3,695**. Direct vector and structured lookup smoke checks returned source-cited results.

## Deferred work and reasons

1. Independent human review of the 110-question set (at least 20 stratified questions and a second reviewer), followed by formal relevance labels, judged Precision@K, source-set recall, context completeness and answer faithfulness. Needed to establish meaningful retrieval quality; cannot be claimed from source-path candidate matching.
2. Retrieval improvements such as hybrid ranking, reranking, synonym handling and source-diversity tuning. Defer until reviewed failure cases justify the added complexity; current candidate-reference results are weak and the expected labels are not yet validated.
3. Source-gap remediation, PDF OCR, missing tracked files/submodule material, complete ExploitDB content, Security-Datasets artifact parsers, and corpus-wide near-duplicate reconciliation. These require separate source acquisition/curation and are not included in this bounded pilot.
4. Full tokenizer-aware preservation/reassembly for the 595 excluded malformed/oversized records and adversarial tests for every source adapter. Current chunking safely excludes them and records the counts.
5. A user-facing source drill-down for structured records and review workflow for citation entailment. Existing citation validation confirms retrieval membership but does not verify semantic support for each generated claim.

## Operational reproduction

Normalize the checked-in slice with the same local Nomic GGUF using the command in `README.md`, refresh `pentest_docs` with the version shown above, then run `python -m framework.knowledge.evaluate_candidates`. The Chroma data is user-local under the configured application data directory and is not committed. The checked-in JSONL and reports allow the snapshot to be reconstructed without modifying the external archives.

## Saved scan observation replay - 2026-12-03

The saved API trace was replayed from its normalized Nmap result through the current `vuln_triage` and `report_writer` agents. The replay reused the current local CVE and structured-catalog snapshots, derived the query `Apache httpd` from open-service facts, and ran with tool execution disabled and a scripted model backend. Both stages returned successfully and each exact citation resolved to a record retrieved in that stage. The two prior port-open verification results were carried forward from the saved trace, not repeated.

The replay audit is in `agent_workspace/handoff/rag_trace_replay_audit.sqlite`; its event hash chain verified. The structured replay artifact is `agent_workspace/handoff/rag_trace_replay_2026-12-03.json`. This confirms pipeline/RAG/citation wiring against current snapshots. It does not evaluate a live model, prove citation entailment or CVE applicability, retest the target, or demonstrate an accepted CTF investigation.
