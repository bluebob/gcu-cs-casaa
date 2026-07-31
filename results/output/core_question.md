# Is Trivy the Best Scanner?

## Context

Literature identifies Trivy as the leading open-source container scanner, and
manual spot-checks of the data support this.  This section quantifies the
evidence from the performance and accuracy analyses.

## Performance Advantage

| Metric | Trivy median | Anchore median | Anchore is slower/larger by |
|--------|-------------|----------------|----------------------------|
| Scan duration (s) | 30.00 | 40.00 | 33.3% |
| Peak CPU (millicores) | 4.00 | 1179.00 | 29375.0% |
| Peak memory (MiB) | 153.00 | 1855.00 | 1112.4% |

Wilcoxon signed-rank test (paired) results:

| Resource | p-value | Effect r | Interpretation |
|----------|---------|---------|----------------|
| Scan duration | < 0.001 | 1.000 | Statistically significant |
| Peak CPU | < 0.001 | 1.000 | Statistically significant |
| Peak memory | < 0.001 | 1.000 | Statistically significant |

A negative r indicates Anchore values are larger (i.e. Trivy is faster/leaner).

## Accuracy

Metrics computed against GAR ground truth (baseline CVEs subtracted).

| Metric | Trivy (mean) | Anchore (mean) | Trivy advantage |
|--------|-------------|----------------|-----------------|
| F1 | 0.98 | 0.92 | 0.06 |
| Recall | 1.00 | 1.00 | -0.00 |
| Precision | 0.97 | 0.86 | 0.11 |

Wilcoxon test on F1 (paired by benchmark): p = < 0.001, r = 0.495, 236 pairs.

## Summary

Combining both dimensions:

1. **Speed**: Trivy completes scans significantly faster and with a smaller resource
   footprint than Anchore, as confirmed by both the magnitude of median differences
   and the Wilcoxon test results.

2. **Accuracy**: Trivy achieves higher F1 against the GAR ground truth, driven
   entirely by higher precision — it generates fewer spurious detections than
   Anchore while finding the same CVEs.

3. **False negatives**: Both scanners achieve near-perfect recall against the
   GAR baseline.  FNR is genuinely zero for the Claude suite; for the Gemini
   suite it is non-zero but very small (Trivy 1.0%, Anchore 0.3%), with all
   misses arising from a single Java test case (CVE-2022-22965).  The accuracy
   difference between scanners is therefore driven almost entirely by precision:
   Trivy's lower false-positive rate reduces alert fatigue without
   meaningfully sacrificing coverage.

4. **Consistency**: Precision and recall are stable across all four runs for every
   scanner × LLM combination, indicating both scanners produce reproducible results.

5. **Language coverage**: See accuracy_by_language.md for language-specific
   breakdowns, which reveal whether either scanner has particular strengths or
   weaknesses by ecosystem.

### Conclusion

The empirical evidence supports the hypothesis that Trivy is the better choice:
it is faster, lighter on resources, and more accurately matches the enterprise
GAR baseline across languages and LLM test-suite generators.
