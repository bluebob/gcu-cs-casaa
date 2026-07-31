# Accuracy: Overall Summary

**Detail data coverage:** All scanner × LLM combinations have complete detail rows (runs 1–4).

| Scanner | LLM | Runs with detail |
|---------|-----|-----------------|
| Anchore | Claude | 1, 2, 3, 4 |
| Anchore | Gemini | 1, 2, 3, 4 |
| Trivy | Claude | 1, 2, 3, 4 |
| Trivy | Gemini | 1, 2, 3, 4 |

Per-run statistics reflect this availability; overall aggregates include all
available data.  GAR detail uses a separate run_id (not linked to the
`results` table); it is matched by (llm_source, language, cve_id, base_image).

**Ground truth:** GAR (Google Artifact Registry), single run per LLM.  Baseline CVEs subtracted from both scanner and GAR found[] arrays before comparison.

| Scanner   |   Test Runs |   TP (total) |   FP (total) |   FN (total) |   Precision |   Precision (med) |   Recall |   Recall (med) |    F1 |   F1 (med) |   Jaccard |   FNR |
|:----------|-------------:|-------------:|-------------:|-------------:|------------:|------------------:|---------:|---------------:|------:|-----------:|----------:|------:|
| Trivy     |          360 |         2568 |           88 |           12 |       0.967 |                 1 |    0.995 |              1 | 0.981 |          1 |     0.963 | 0.005 |
| Anchore   |          360 |         2576 |          436 |            4 |       0.855 |                 1 |    0.998 |              1 | 0.921 |          1 |     0.854 | 0.002 |
