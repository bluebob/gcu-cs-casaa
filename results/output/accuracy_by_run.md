# Accuracy by Run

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

| Scanner   | LLM    |   Run |   N |   Precision |   Precision med |   Precision σ |   Recall |   Recall med |   Recall σ |   F1 |   F1 med |   F1 σ |   Jaccard |   FNR |
|:----------|:-------|------:|----:|------------:|----------------:|--------------:|---------:|-------------:|-----------:|-----:|---------:|-------:|----------:|------:|
| Trivy     | Claude |     1 |  45 |        0.95 |               1 |          0.16 |        1 |            1 |       0    | 0.96 |        1 |   0.16 |      0.95 |     0 |
| Trivy     | Claude |     2 |  45 |        0.95 |               1 |          0.16 |        1 |            1 |       0    | 0.96 |        1 |   0.16 |      0.95 |     0 |
| Trivy     | Claude |     3 |  45 |        0.95 |               1 |          0.16 |        1 |            1 |       0    | 0.96 |        1 |   0.16 |      0.95 |     0 |
| Trivy     | Claude |     4 |  45 |        0.95 |               1 |          0.16 |        1 |            1 |       0    | 0.96 |        1 |   0.16 |      0.95 |     0 |
| Trivy     | Gemini |     1 |  45 |        0.99 |               1 |          0.02 |        1 |            1 |       0.01 | 1    |        1 |   0.01 |      0.99 |     0 |
| Trivy     | Gemini |     2 |  45 |        0.99 |               1 |          0.02 |        1 |            1 |       0.01 | 1    |        1 |   0.01 |      0.99 |     0 |
| Trivy     | Gemini |     3 |  45 |        0.99 |               1 |          0.02 |        1 |            1 |       0.01 | 1    |        1 |   0.01 |      0.99 |     0 |
| Trivy     | Gemini |     4 |  45 |        0.99 |               1 |          0.02 |        1 |            1 |       0.01 | 1    |        1 |   0.01 |      0.99 |     0 |
| Anchore   | Claude |     1 |  45 |        0.77 |               1 |          0.35 |        1 |            1 |       0    | 0.81 |        1 |   0.31 |      0.77 |     0 |
| Anchore   | Claude |     2 |  45 |        0.77 |               1 |          0.35 |        1 |            1 |       0    | 0.81 |        1 |   0.31 |      0.77 |     0 |
| Anchore   | Claude |     3 |  45 |        0.77 |               1 |          0.35 |        1 |            1 |       0    | 0.81 |        1 |   0.31 |      0.77 |     0 |
| Anchore   | Claude |     4 |  45 |        0.77 |               1 |          0.35 |        1 |            1 |       0    | 0.81 |        1 |   0.31 |      0.77 |     0 |
| Anchore   | Gemini |     1 |  45 |        1    |               1 |          0    |        1 |            1 |       0    | 1    |        1 |   0    |      1    |     0 |
| Anchore   | Gemini |     2 |  45 |        1    |               1 |          0    |        1 |            1 |       0    | 1    |        1 |   0    |      1    |     0 |
| Anchore   | Gemini |     3 |  45 |        1    |               1 |          0    |        1 |            1 |       0    | 1    |        1 |   0    |      1    |     0 |
| Anchore   | Gemini |     4 |  45 |        1    |               1 |          0    |        1 |            1 |       0    | 1    |        1 |   0    |      1    |     0 |
