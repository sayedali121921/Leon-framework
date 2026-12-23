# Retrieval relevance review

Review each retrieved candidate against its question and the expected source evidence. The file contains the live top five candidates for 20 questions whose expected references were all verified in the active Chroma collection or structured catalog.

For each row, enter exactly one value in `human_label`: `relevant`, `partially_relevant`, or `not_relevant`. Judge whether the candidate contributes evidence toward answering the question. Do not label a record relevant only because it shares the expected repository or document. Use `rationale` for a short evidence-based explanation. Fill `reviewer` with the human reviewer name and `review_method` with `human`. Leave existing candidate, question, and hash fields unchanged.

Precision@5 will count only `relevant` labels as relevant. Partial labels are reported separately. Blank labels are excluded. Labels are matched to the current retrieval result by question ID and candidate SHA-256; stale or modified candidates are rejected.
