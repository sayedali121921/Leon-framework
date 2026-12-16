# Retrieval evaluation guide

## Evaluation set

`retrieval_questions.jsonl` contains source-grounded questions with seven single-source questions per taxonomy domain (105 total), plus five cross-document questions (110 total after topicality review). Every expected source includes repository, title/topic, source-relative path, a stable document/chunk or dataset ID, and `parent_document_id` resolved from the pinned source record. Keep the chunk ID and parent document ID distinct: either may be the retrieval unit depending on the index. `expected_answer_points` includes concise source evidence taken from the actual catalog record; it is a rubric aid, not a prewritten assistant answer. Archive-reference resolution does not establish relevance; review the evidence snippets before using any question as a strict gold label.

Do not leak the evidence/rubric field into the query. Evaluate the question field alone. The set mixes semantic, exact-keyword, code, structured lookup, interpretation, and cross-document tasks. Cross-document entries use arrays in `expected_source_repository` and `expected_document_or_topic`. Some expected sources are deliberately type-specific (for example, CVE and dataset rows).

## Metrics

For each question, retrieve the top K unique records after collapse-by-parent, while retaining the original ranked rows for analysis.

- **Recall@K:** fraction of questions with at least one expected source document/topic in the top K. Also report source-set recall when a question has multiple valid complementary sources.
- **Parent-document match:** a diagnostic match requiring repository, source path, and the expected `parent_document_id`. Report separately from exact document/chunk-ID matches; it does not establish chunk relevance or entailment.
- **MRR:** mean reciprocal rank of the first relevant result: `1 / rank`; zero if none appears in the tested cutoff.
- **Precision@K:** relevant results among the top K divided by K. Use judged relevant/partially relevant/not relevant labels; do not count every chunk from one parent as separate relevant evidence.
- **Source correctness:** fraction of returned records with accurate repository, relative path, commit, document/chunk ID, and content hash resolvable back to the source catalog.
- **Context completeness:** human rating of whether the retrieved parent/child context includes necessary heading, prerequisites, example, version/identifier, and limitation without unrelated spillover. Score 0?2 per applicable item, and report per content type.
- **Answer faithfulness:** independently judge whether each answer claim is entailed by retrieved evidence, whether uncertainty/version caveats are preserved, and whether citations resolve. Score supported / partially supported / unsupported; report unsupported-claim rate.

## Procedure

1. Freeze a versioned corpus snapshot and record source commit, schema version, and content hashes.
2. Run each query against (a) BM25, (b) vector, and (c) hybrid retrieval. Keep all settings, tokenization, filters, and candidate counts fixed.
3. Use query-type routing for exact CVE/EDB/template IDs, commands, wordlists, logs, and technique prose. Do not force catalog queries through dense vector search.
4. Measure Recall@5/10, MRR@10, Precision@5/10, source correctness, context completeness, and faithfulness. Report results by domain and content type, not only an overall mean.
5. Compare reranking on/off and source-diversity constraints on the same frozen candidates. Include latency and peak RAM/VRAM.
6. Have a second reviewer judge a stratified subset (at least 20% and at least 20 queries); resolve disagreements and document the rubric.
7. Use the failure cases to adjust query routing/chunking and rerun the same set. Keep a held-out set for tuning.

## Suggested initial gates (tune after baseline)

- Recall@10 >= 0.90 overall and >= 0.80 in every domain.
- MRR@10 >= 0.65 overall.
- Source correctness >= 0.99.
- Context completeness >= 0.85 of applicable checklist points.
- Unsupported answer claims <= 0.05 on the reviewed sample.

These are proposed acceptance targets, not results. Phase 2 has not run retrieval or answer-generation tests; no performance claim is made. The current set is a first gold-candidate set and needs human relevance review before formal acceptance.
