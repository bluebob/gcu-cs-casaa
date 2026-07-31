# Rerun Reminder

## Status: ALL RERUNS COMPLETE AND DATA VERIFIED — 2026-06-05

All scanner × LLM × run combinations have complete detail data (runs 1–4
for every combination) and the analysis scripts are fully clean. Last verified
2026-06-05 09:43.

| Scanner | LLM    | Runs with detail |
|---------|--------|-----------------|
| Trivy   | Claude | 1, 2, 3, 4      |
| Trivy   | Gemini | 1, 2, 3, 4      |
| Anchore | Claude | 1, 2, 3, 4      |
| Anchore | Gemini | 1, 2, 3, 4      |

### Completed reruns (for the record)

The following runs were missing `detail` rows due to a bug and were rerun:

- anchore / gemini / run 1
- trivy / claude / runs 1, 2, 3
- anchore / claude / runs 1, 2, 3
- trivy / gemini / run 1 (partial — was 68 rows, rerun to 69)

### Fixes applied 2026-06-05

During a specification compliance review the following issues were found and fixed:

1. **Duplicate run_id for trivy/gemini run 1.** The original partial run
   (`7589cee1-0fbf-4cff-88c5-70819679a0a5`) was never deleted before the rerun,
   leaving two run_ids mapped to run_seq=1. This caused the accuracy analysis to
   double-count 45 test cases, inflating Trivy's total from 360 to 405. The stale
   run_id was moved to `recycle_results` / `recycle_detail` (not deleted — back-out
   is possible by moving it back). Trivy precision corrected from 0.97 → 0.96.

2. **Hardcoded data-coverage note in `analyze.py`.** The coverage table in
   `accuracy_by_run.md` and `accuracy_summary.md` was a static string written
   when runs were still missing. It now queries the database dynamically.

3. **Hardcoded (wrong) three-way commentary in `analyze.py`.** The prose above
   the target-CVE three-way table contained figures from a pre-fix dataset
   (cited 18–25% GAR Go rate; actual is 63.6%). Commentary is now generated
   dynamically from `target_df`.

4. **Stale consistency note in `core_question.md`.** Referenced "Trivy/Gemini
   runs 1–4" as the only combination with multiple runs. Updated to reflect that
   all combinations now have runs 1–4.

## Check code

User can run this in PGAdmin4 to check the data quality:

```sql
WITH results_summary AS (
  SELECT
    run_id,
    run_seq,
    llm_source,
    scanner,
    COUNT(*) as actual_count
  FROM results
  GROUP BY run_id, run_seq, llm_source, scanner
),
details_summary AS (
  SELECT
    run_id,
    llm_source,
    scanner,
    COUNT(*) as expected_count
  FROM detail
  GROUP BY run_id, llm_source, scanner
)
SELECT
  r.run_seq,
  r.run_id,
  r.llm_source,
  r.scanner,
  r.actual_count,
  COALESCE(d.expected_count, 0) AS expected_count,
  CASE
      WHEN COALESCE(d.expected_count, 0) = 0 and r.scanner!='gar' THEN '⭐️ Missing'
	  WHEN COALESCE(d.expected_count, 0) = 0 and r.scanner='gar' THEN '. Skipped'
    WHEN r.actual_count = COALESCE(d.expected_count, 0) THEN '✅ Complete'
    ELSE '❌ INCOMPLETE'
  END AS status
FROM results_summary r
LEFT JOIN details_summary d
  ON r.run_id = d.run_id
  AND r.llm_source = d.llm_source
  AND r.scanner = d.scanner
ORDER BY r.run_seq asc, r.llm_source, r.scanner ASC;
```



---

## Why we are doing this

The `detail` table (which holds the list of found CVEs per scan) was not
populated for the claude suite runs 1–3 or anchore/gemini run 1. Without
detail data, accuracy analysis (precision, recall, F1) cannot be computed
for those runs. After the reruns, every scanner/LLM combination will have
4 runs with complete data in both tables, giving a fully consistent and
comparable dataset.

---

## How to rerun the analysis once all tests are complete

1. Start a Claude Code session **from this directory**:
   ```
   /home/rcr08/Claude/automation/windmill/stats
   ```
   (The directory matters — session memory is scoped to it.)

2. Say:
   > "The test data has been refreshed — please rerun the scanner statistical analysis."

3. Claude will run:
   ```bash
   uv run python analyze.py --skip-osv
   ```
   The `--skip-osv` flag skips the OSV/GHSA API calls since the cache
   (`vuln_cache.json`) is already fully populated. The rerun should take
   seconds.

4. All outputs will be refreshed in the `output/` subdirectory —
   11 markdown files and 7 PNG charts, ready for Word.

---

## Note on Gemini benchmark quality — a systematic test-generation limitation

The lower target-CVE detection rates in the Gemini suite are a **test-generation
quality issue, not a scanner or GAR limitation**.  The key evidence is that scanners
and GAR agree exactly in every Gemini cell — all three are detecting the same (low)
number of target CVEs:

| Language | Claude (scanner = GAR) | Gemini (scanner = GAR) |
|----------|------------------------|------------------------|
| Go       | 72.7%                  | 0.0%                   |
| Java     | 100.0%                 | 33.3%                  |
| JavaScript | 100.0%               | 77.8%                  |
| Python   | 81.8%                  | 41.7%                  |

The root cause is consistent across languages: Gemini tends to select base images
that already contain the vulnerable version of the target component rather than
explicitly installing it as an additional layer.  After baseline subtraction, these
test cases produce little or no evaluable delta — the introduced vulnerability is
indistinguishable from noise already present in the base image.

**Go is the extreme and fully confirmed case:** Gemini's Go Dockerfiles consist of
nothing beyond `FROM golang:x.y.z-alpine`, targeting Go standard library CVEs
(CVE-2022-23806, CVE-2022-27664) that are baked into the base image.  The test
image is literally identical to the baseline.  All three scanners confirm `delta = 0`
for every single Gemini Go test case.  Claude's Go Dockerfiles by contrast target
third-party library CVEs (gorilla/websocket, gogo/protobuf, yaml.v3, go-git) and
explicitly `go get` the vulnerable package, producing a clean non-zero delta.

**Implication for the paper:** The Gemini suite understates scanner capability.
Both Trivy and Anchore perform better than the Gemini detection rates suggest.
The appropriate framing is a qualitative difference in LLM test-generation strategy,
not a finding about scanner quality.

The `target_cve_three_way.md` report and `target_cve_three_way.png` chart show the
full three-way comparison with per-language commentary.

---

## Note on Go divergence — a single deprecated-package CVE that GAR misses

The only place scanners diverge from GAR is Go in the Claude suite, where
both Trivy and Anchore detect 72.7% while GAR detects only 63.6%.
The entire gap traces to a **single CVE**:

| CVE | Package | Status |
|-----|---------|--------|
| CVE-2020-26160 | `github.com/dgrijalva/jwt-go` | Deprecated / archived |

Both scanners detect it consistently across all 4 runs:
- Trivy reports it directly as `CVE-2020-26160`
- Anchore reports it as `GHSA-w73w-5m7g-f7qc` (resolved to CVE-2020-26160 via OSV)
- GAR never reports it

This is a **GAR database coverage decision**, not a scanner quality issue.  The
canonical fix for `dgrijalva/jwt-go` is to migrate to `github.com/golang-jwt/jwt`
— there is no patched version to upgrade to.  GAR appears to omit advisories for
packages where the only remedy is a migration rather than a version bump.

**Implication for the paper:** Both scanners' 4 detections of CVE-2020-26160 are
counted as false positives against GAR ground truth, mildly depressing Go
precision for both.  This is a narrow, well-understood edge case.  The paper
should note it briefly: the scanners are detecting a real vulnerability; GAR has
made a defensible choice to omit it because the package is unmaintained.

---

## Note on Anchore performance figures — caveat for the paper

The extreme resource numbers for Anchore (median 1179 millicores CPU vs Trivy's
4, median 1855 MiB memory vs Trivy's 153) are likely explained by a structural
difference in how the two scanners are deployed in this benchmark rather than
being an intrinsic property of the scanners themselves:

- **Trivy** is embedded in Harbor as a persistent service — it is always warm,
  shares Harbor's image layer cache, and simply accepts a scan request to an
  already-running process.
- **Anchore/Grype** is not built into Harbor, so the benchmark has to spin up
  a fresh Grype instance for each scan. The CPU spike and memory peak reflect
  instance startup, vulnerability database load, and runtime initialisation —
  not steady-state scanning cost.

In a production deployment you would run Grype as a persistent Kubernetes
service (likely fronted by a pubsub queue) and pass scan requests to it, much
as Harbor does internally with Trivy. Under that architecture the startup
overhead would be removed and the resource gap would likely be considerably
narrower.

This should be noted as a methodology caveat in the paper: the Anchore
performance figures represent cold-start cost, not the cost of a
properly-deployed persistent service.

---

## Note on Wilcoxon accuracy results — updated after GAR data fix

The GAR found_list data was reprocessed on 2026-05-29 to correct a pagination
bug that truncated results at 20 items. The corrected Wilcoxon results are:

| Metric    | W stat | p-value | r (effect) | N pairs |
|-----------|--------|---------|------------|---------|
| F1        | 1176   | < 0.001 | 0.495      | 232     |
| Precision | 990    | < 0.001 | 0.537      | 236     |
| Recall    | —      | n/a     | —          | 232     |

**Trivy is now significantly better than Anchore on both F1 and precision**
(p < 0.001, medium-large effect). Both scanners achieve near-perfect recall
(mean 1.00) so recall is not rankable. The previous finding of "essentially
tied" (F1 p = 0.541) was an artefact of the truncated GAR data and should
be disregarded.

The paper should present Trivy as the stronger scanner on accuracy as well
as performance: higher precision (0.96 vs 0.85) means fewer false positives,
which matters in a security context where alert fatigue is a real cost.

---

## Output files reference

All files are generated by running:

```bash
cd /home/rcr08/Claude/automation/windmill/stats
uv run python analyze.py --skip-osv
```

### Markdown reports

| File | Summary |
|------|---------|
| `output/performance_overall.md` | Overall Trivy vs Anchore descriptive stats and Wilcoxon test for scan duration, CPU, and memory |
| `output/performance_by_language.md` | Per-language breakdown of the same performance metrics |
| `output/performance_outliers.md` | Individual benchmarks flagged as outliers (scan time above Q3 + 1.5×IQR) |
| `output/accuracy_summary.md` | Overall precision, recall, F1, Jaccard, and FNR for Trivy vs Anchore against GAR ground truth |
| `output/accuracy_by_llm.md` | Accuracy metrics split by scanner × LLM source (Claude vs Gemini test suite) |
| `output/accuracy_by_run.md` | Per-run accuracy statistics showing consistency across runs 1–4 |
| `output/accuracy_by_language.md` | Accuracy metrics broken down by programming language |
| `output/accuracy_target_cve.md` | Detection rate of the specific target CVE named in each test case, by scanner/LLM/language |
| `output/target_cve_three_way.md` | Three-way target-CVE detection comparison (Trivy, Anchore, GAR) with commentary on GAR's Go weakness |
| `output/accuracy_wilcoxon.md` | Paired Wilcoxon signed-rank test comparing Trivy vs Anchore on F1, precision, and recall |
| `output/core_question.md` | Synthesis answer to "Is Trivy the best scanner?" combining Q1 and Q2 evidence |
| `output/methodology.md` | Statistical methods description suitable for inclusion in the paper |
| `output/analyze.log` | Full run log from the most recent execution |

### Charts (PNG)

| File | Summary |
|------|---------|
| `output/performance_duration.png` | Box plot of scan duration distributions for Trivy vs Anchore |
| `output/performance_resources.png` | Box plots of peak CPU and peak memory for Trivy vs Anchore |
| `output/performance_by_language.png` | Per-language scan duration box plots for both scanners |
| `output/accuracy_precision_recall.png` | Precision and recall bar chart by scanner and LLM source |
| `output/accuracy_by_language.png` | F1 scores by language and scanner |
| `output/accuracy_target_cve.png` | Target-CVE detection rates by scanner, LLM, and language |
| `output/target_cve_three_way.png` | Grouped bar chart: Trivy vs Anchore vs GAR target-CVE detection, split by Claude and Gemini suite |
| `output/accuracy_scatter.png` | Scatter plot of precision vs recall per test case, coloured by scanner |
