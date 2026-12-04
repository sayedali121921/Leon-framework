# Curated Pentest Knowledge in Project Leon

This directory contains a bounded, reproducible pilot from the separately audited 13-repository Pentest Knowledge Archive. It extends Leon's existing Nomic GGUF + Chroma + local JSONL architecture. It does not copy or execute source repository code.

## What is included

- `archive_audit/`: canonical metadata contract, source commit lock, collision map, 110 candidate questions and evaluation guide. `source_metadata/` contains the audited Nuclei metadata catalog copied into this repository before it was processed.
- `data/selected_source_records.jsonl`: sanitized source slice from all 13 repositories. Its source commits and SHA-256 are recorded in `data/extract_report.json`.
- `data/curated_vector_pilot.jsonl`: 3,695 prose/code chunks from OWASP Cheat Sheets, HackTricks, PayloadsAllTheThings, CTF Wiki Markdown and how2heap, embedded into Leon's `pentest_docs` Chroma snapshot.
- `data/curated_structured_catalog.jsonl`: 31,446 exact-key/FTS records for CVE/KEV, ExploitDB metadata, Nuclei metadata, SecLists catalog entries, Security-Datasets catalog entries, GTFOBins and LOLBAS. These use SQLite FTS5 in memory and are not embedded.
- `data/*report.json`: reproducible extraction, normalization and candidate-reference probe outputs.

Every returned archive document starts with an `archive-source` citation containing the repository, encoded relative path, source record ID and pinned source commit. Leon checks that answer citations are present in the retrieved set. This check establishes citation membership and provenance, not that every answer claim is entailed by the cited text.

## Reproduce the curated data

The checked-in source slice and copied Nuclei catalog are the inputs used by this project; external archive paths are not required to regenerate normalized outputs.

```powershell
.venv\Scripts\python.exe -m framework.knowledge.curate_archive normalize `
  --model C:\path\to\nomic-embed-text-v1.5.Q4_K_M.gguf `
  --max-tokens 700 --target-tokens 550
```

The actual model path is machine-specific and is intentionally not committed. The tokenizer is used for counting only. Normalization preserves complete fenced code blocks and structures where possible. It excludes 501 records with indivisible blocks over the token limit and 94 with unbalanced fences; these are in the report and have not been repaired in source archives.

To recreate the source slice from the archive catalogs, first copy the desired audited metadata into a local project directory, then use `extract`. For the all-template-metadata Nuclei slice, `expand-nuclei --metadata-file framework/knowledge/archive_audit/source_metadata/Nuclei-Templates_metadata.jsonl` reads only that local audited copy and does not retain request/template bodies.

## Refresh and query

Refresh an explicitly selected local source after reviewing its JSONL and version label:

```powershell
.venv\Scripts\python.exe -m framework.cli refresh-rag `
  --source pentest_docs `
  --file framework/knowledge/data/curated_vector_pilot.jsonl `
  --version archive-pilot-20261202-4de727a3409a019f
```

The refresh creates a new Chroma collection, atomically updates the active manifest, and retains the previous collection and manifest for rollback. Do not remove the local snapshot directory or its history when rolling back. The structured catalog is loaded from its checked-in JSONL and indexed in memory on application startup; its SHA-256 is its version.

Run the 110-question source-reference probe with:

```powershell
.venv\Scripts\python.exe -m framework.knowledge.evaluate_candidates
```

This is explicitly a candidate-reference probe, not a gold relevance benchmark. The expected source material has not received the independent review required by `archive_audit/evaluation_guide.md`; precision and answer faithfulness are therefore not reported. Do not tune on these questions and treat the present measurements as proof of general retrieval quality.

The default output path, `data/candidate_retrieval_probe.json`, contains an earlier checked-in baseline and is not the latest run. The latest recorded metrics are in [READINESS.md](READINESS.md). To preserve the baseline when rerunning the probe, pass `--output` with a new file path and review the result before replacing any checked-in report.

The report keeps exact expected-reference matches separate from parent-document matches. Each expected source retains its archive `document_or_chunk_id` and now carries a `parent_document_id` crosswalk resolved against the pinned source catalogs. A parent match requires the expected repository, path and parent ID. This helps expose chunk-ID versus parent-ID differences without rewriting question labels. Parent matches remain diagnostic: they do not establish chunk relevance, evidence entailment, or answer quality.

## Verified state and limitations

See [READINESS.md](READINESS.md) for the verified archive reconciliation, actual indexed record counts, live retrieval checks, test results, evaluation limits and deferred source gaps. Audited records, ingested records and records observed in successful retrieval are separate states; only the latter are operational retrieval evidence.
