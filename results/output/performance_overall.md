# Scanner Performance: Overall Statistics

**Data:** Trivy and Anchore, runs 1–4, non-baseline scans only.

**Statistical note:** Wilcoxon signed-rank test, paired by (language, CVE ID, LLM source, run). Rank-biserial r > 0 → Trivy values larger; r < 0 → Anchore values larger. |r| < 0.3 small, 0.3–0.5 medium, > 0.5 large.

| Metric                             | Scanner          | N         |    Mean |   Median |   Std Dev |    IQR | Min       | Max     |   Outliers |
|:-----------------------------------|:-----------------|:----------|--------:|---------:|----------:|-------:|:----------|:--------|-----------:|
| Scan Duration (s)                  | Trivy            | 360       |   30.17 |       30 |      0.38 |   0    | 30.00     | 31.00   |         61 |
| Scan Duration (s)                  | Anchore          | 360       |   40.38 |       40 |      1.82 |   0    | 40.00     | 51.00   |         27 |
| ↳ Wilcoxon (Scan Duration (s))     | Trivy vs Anchore | 360 pairs |         |          |           |        | p=< 0.001 | r=1.000 |            |
| CPU Peak (millicores)              | Trivy            | 360       |   13.88 |        4 |     27.44 |   2    | 0.00      | 146.00  |         73 |
| CPU Peak (millicores)              | Anchore          | 360       | 1256.31 |     1179 |    270.52 | 247.75 | 707.00    | 2254.00 |         49 |
| ↳ Wilcoxon (CPU Peak (millicores)) | Trivy vs Anchore | 360 pairs |         |          |           |        | p=< 0.001 | r=1.000 |            |
| Memory Peak (MiB)                  | Trivy            | 360       |  154.44 |      153 |      4.37 |   4    | 150.00    | 180.00  |         18 |
| Memory Peak (MiB)                  | Anchore          | 360       | 1890.91 |     1855 |    198.27 | 204.5  | 1253.00   | 2478.00 |         20 |
| ↳ Wilcoxon (Memory Peak (MiB))     | Trivy vs Anchore | 360 pairs |         |          |           |        | p=< 0.001 | r=1.000 |            |
