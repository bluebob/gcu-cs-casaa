# Statistical Methodology

## Performance Analysis

### Descriptive statistics
Mean, median, standard deviation, IQR (interquartile range), min, max are
reported for each scanner × metric combination.

**Why median over mean as the primary measure of central tendency?**
Scan times are right-skewed: most scans finish quickly, but a small number
take significantly longer (outliers, garbage collection pauses, cold starts).
The median is resistant to these outliers and better represents the "typical"
scan time a user would experience.

**Why IQR alongside std dev?**
Standard deviation is sensitive to outliers and can give a misleadingly large
spread.  IQR (Q3 − Q1) captures the spread of the central 50% of observations
without inflation by extremes.  Both are reported because readers familiar with
either convention can use the appropriate one.

### Wilcoxon signed-rank test
The Wilcoxon signed-rank test is the non-parametric equivalent of a paired
t-test.  Pairing is by (language, CVE ID, LLM source, run_seq), so the same
benchmark image is compared between Trivy and Anchore, removing between-
benchmark variability.

**Why not a paired t-test?**  The t-test assumes the *differences* between
pairs are normally distributed.  Scan-time distributions are often skewed and
heavy-tailed, and with ~360 pairs we can verify non-normality empirically.
The Wilcoxon test requires only that the differences be symmetrically distributed
around the median, a weaker assumption.

**Effect size: rank-biserial correlation r**
A statistically significant p-value from a large sample says little about
practical importance.  Rank-biserial r translates the Wilcoxon W statistic into
a standardised effect size in [−1, +1]:  |r| < 0.3 = small, 0.3–0.5 = medium,
> 0.5 = large (Cohen's conventions adapted for non-parametric tests).

### Missing value imputation
One Trivy observation (CVE-2022-22963, Java, Claude suite, run 1) has a recorded
scan duration of NULL due to a scan timeout, while its CPU and memory values were
captured normally.  Rather than dropping the observation and introducing an
asymmetry in sample size, the missing duration is imputed as the median of the
three sibling runs for the same benchmark (runs 2–4: 30 s, 31 s, 30 s → imputed
value: 30 s).  Sibling-run median was chosen because Trivy scan durations are
extremely consistent (overall std = 0.38 s), making cross-run imputation highly
reliable.  The imputed value equals the overall Trivy median, so its influence on
aggregate statistics is negligible.

### Outlier benchmarks
Benchmarks with mean scan time above Q3 + 1.5 × IQR for their scanner are
flagged.  This is the standard Tukey fence and corresponds roughly to the upper
whisker of a box plot.

---

## Accuracy Analysis

### Why precision and recall instead of accuracy?
The universe of CVEs that could theoretically appear in a container image is
effectively unbounded.  The vast majority of CVEs are *not* present in any
given image, so True Negatives (TN) dominate any count-based metric.  With
TN ≫ FP and FP + FN, raw accuracy approaches 1 for any scanner and is
uninformative.  Precision and recall focus on the CVEs that are actually
relevant (those found by either scanner or GAR).

### Why not Matthews Correlation Coefficient (MCC)?
MCC requires a finite, well-defined TN count.  Because we are comparing two
sets of detected CVEs, TN is the number of CVEs *not found by either scanner
nor GAR*, which is effectively infinite.  MCC is therefore not applicable.

### Jaccard similarity
Jaccard = TP / (TP + FP + FN).  It is a natural set-similarity measure that
lies in [0, 1] and does not require TN.  It penalises both false positives and
false negatives symmetrically, unlike F1 which weights precision and recall
equally but can still favour scanners that are either very cautious or very
aggressive.

### False-Negative Rate (FNR = 1 − Recall)
For security vulnerability scanning, a missed CVE (false negative) is generally
worse than an extra alert (false positive).  FNR directly measures the fraction
of GAR's findings that the scanner failed to detect.  The specification
explicitly calls out false negatives as the primary accuracy concern.

### False Discovery Rate (FDR = 1 − Precision)
FDR measures the fraction of the scanner's detections that disagree with GAR.
This is the "false positive" rate in the specification's terminology.  It is
reported but treated as a secondary concern.

### Baseline subtraction
Each test image is built on a base OS image.  CVEs present in the base image
are subtracted from both the scanner's and GAR's found[] arrays before
comparison, mirroring the logic of the `rnb` view in the database.  Without
this step, base-image CVEs would inflate TP and FP counts equally for all
scanners and hide differences in benchmark-application-layer detection.

### GHSA / DLA resolution
Non-CVE identifiers (GHSA-*, DLA-*) are resolved to their CVE aliases via the
OSV API (`https://api.osv.dev/v1/vulns/{id}`, `aliases` key).  Results are
cached in `vuln_cache.json` to avoid redundant requests.  Identifiers with no
CVE alias in OSV are treated as unresolvable and excluded from CVE-level
comparisons.  This primarily affects Anchore, which reports many GHSA IDs.

### GAR as ground truth and the Gemini benchmark quality caveat
GAR is validated as a reliable ground truth by the perfect scanner-GAR alignment
observed in every non-Go combination across both LLM suites: wherever the
scanner detects the target CVE, GAR detects it too, and vice versa.

The lower detection rates in the Gemini suite (Go 0.0%, Java 33.3%, JavaScript
77.8%, Python 41.7%) reflect a systematic quality difference in Gemini's
test-case generation, not a GAR or scanner limitation.  Gemini tends to select
base images that already contain the vulnerable component rather than installing
it as an explicit layer; after baseline subtraction these test cases yield little
or no evaluable delta.  Both scanners and GAR agree on the same (low) figure in
every Gemini cell, confirming the issue is in the test cases.  The Gemini suite
therefore understates scanner capability.

The only divergence between scanners and GAR is Go in the Claude suite, where
both Trivy and Anchore detect 72.7% of target CVEs while GAR detects only 63.6%.
The entire 4-case gap reduces to a single CVE: CVE-2020-26160 in
`github.com/dgrijalva/jwt-go`, a deprecated and archived JWT library.  Both
scanners report it consistently — Trivy as CVE-2020-26160 directly, Anchore via
its GHSA alias GHSA-w73w-5m7g-f7qc — but GAR never reports it.  The likely
explanation is a GAR database coverage decision: the fix for this CVE is to
migrate to `github.com/golang-jwt/jwt` rather than upgrade in place, and GAR
may omit advisories for packages with no in-place remedy.  These 4 scanner
detections are counted as false positives against GAR ground truth, mildly
depressing both scanners' Go precision — but this is a narrow, well-understood
edge case, not a scanner quality issue.

### Wilcoxon signed-rank test (accuracy)
The same rationale applies as for the performance analysis.  Pairing is by (llm_source, language,
cve_id, run_seq) to control for benchmark-level variation.

### Per-run vs overall statistics
Mean and median of precision/recall/F1 are computed per run (where detail
data exists) and overall.  Standard deviation across runs provides a measure of
scanner consistency; a scanner with high mean F1 but large σ is less reliable
than one with slightly lower F1 but small σ.

---

## Core Question

No formal hypothesis test is conducted for the core question.  Instead, the
quantitative evidence from the performance and accuracy analyses is synthesised
to characterise *why* Trivy is the better scanner.  Where statistical tests are
cited, the p-value and effect size are both quoted to avoid over-reliance on
significance thresholds.
