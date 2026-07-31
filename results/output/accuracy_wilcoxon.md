# Wilcoxon Signed-Rank Test: Trivy vs Anchore

Paired by (llm_source, language, cve_id, run_seq).  r > 0 → Trivy metric higher; r < 0 → Anchore metric higher.

| Metric    | W stat   | p-value   | r (effect)   |   N pairs |
|:----------|:---------|:----------|:-------------|----------:|
| F1        | 1176.0   | < 0.001   | 0.495        |       236 |
| Precision | 990.0    | < 0.001   | 0.537        |       236 |
| Recall    | —        | n/a       | —            |       236 |
