"""
Q2: Scanner Accuracy Analysis

Measures how closely Trivy and Anchore match GAR (Google Artifact Registry),
which is treated as ground truth.

Key concepts
────────────
  - True Positive  (TP): CVE found by both scanner and GAR for the same test image.
  - False Positive (FP): CVE found by scanner but NOT by GAR.
  - False Negative (FN): CVE in GAR's results but NOT found by scanner.
  - True Negative is NOT defined here: the universe of all CVEs not present in an
    image is effectively infinite, making TN-based metrics (accuracy, MCC,
    specificity) inappropriate.

Metrics chosen
──────────────
  precision  = TP / (TP + FP)
    → proportion of scanner's detections that agree with GAR
  recall     = TP / (TP + FN)
    → proportion of GAR's findings that the scanner also detected
  f1         = harmonic mean of precision and recall
    → balanced single-number summary; preferred over accuracy for imbalanced sets
  jaccard    = TP / (TP + FP + FN)
    → set-similarity measure; natural for comparing two CVE lists
  fnr        = FN / (FN + TP) = 1 - recall
    → false-negative rate; critical for security scanners (missed CVEs matter most)
  fdr        = FP / (FP + TP) = 1 - precision
    → false-discovery rate; secondary concern per specification

Target-CVE detection (Q2 false-negative definition)
────────────────────────────────────────────────────
  A secondary false-negative check asks: does the found[] array contain the
  specific CVE named in the test image (the cve_id column)?  This is independent
  of GAR and tests whether the scanner at least finds the CVE it was designed to
  exercise.

Baseline subtraction
────────────────────
  Each test image is built on a base OS image.  CVEs present in the base image
  are subtracted from both the scanner's and GAR's found[] arrays before
  comparison, mirroring the rnb view in the database.  This ensures we measure
  only CVEs introduced by the benchmark application layer.

Data coverage limitations (documented)
────────────────────────────────────────
  Not all scanner/LLM/run combinations have detail rows:
    trivy/claude    – run 4 only
    anchore/claude  – run 4 only
    anchore/gemini  – runs 2, 3, 4
    trivy/gemini    – runs 1, 2, 3, 4
  Per-run statistics are computed where data exists; gaps are noted in output.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from typing import Optional

import numpy as np
import pandas as pd
from scipy import stats as scipy_stats

from ghsa_resolver import GHSAResolver

log = logging.getLogger(__name__)

# ── SQL queries ──────────────────────────────────────────────────────────────

DETAIL_TEST_QUERY = """
SELECT
    d.scanner,
    d.llm_source,
    d.language,
    d.cve_id,
    d.base_image,
    d.found,
    d.notes,
    d.run_id,
    r.run_seq
FROM detail d
JOIN (
    SELECT DISTINCT run_id, run_seq
    FROM results
    WHERE run_seq != 99
) r ON d.run_id = r.run_id
WHERE d.is_baseline = false
  AND d.scanner IN ('trivy', 'anchore')
ORDER BY d.scanner, d.llm_source, r.run_seq, d.language, d.cve_id
"""

GAR_TEST_QUERY = """
SELECT
    d.scanner,
    d.llm_source,
    d.language,
    d.cve_id,
    d.base_image,
    d.found,
    d.run_id
FROM detail d
WHERE d.is_baseline = false
  AND d.scanner = 'gar'
ORDER BY d.llm_source, d.language, d.cve_id
"""

BASELINE_QUERY = """
SELECT
    d.scanner,
    d.llm_source,
    d.base_image,
    d.run_id,
    d.found
FROM detail d
WHERE d.is_baseline = true
"""


def load_detail_data(conn) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Return (scanner_detail, gar_detail, baselines) DataFrames."""
    with conn.cursor() as cur:
        cur.execute(DETAIL_TEST_QUERY)
        scanner_rows = cur.fetchall()
        scanner_cols = [d[0] for d in cur.description]

        cur.execute(GAR_TEST_QUERY)
        gar_rows = cur.fetchall()
        gar_cols = [d[0] for d in cur.description]

        cur.execute(BASELINE_QUERY)
        base_rows = cur.fetchall()
        base_cols = [d[0] for d in cur.description]

    scanner_df = pd.DataFrame(scanner_rows, columns=scanner_cols)
    gar_df = pd.DataFrame(gar_rows, columns=gar_cols)
    base_df = pd.DataFrame(base_rows, columns=base_cols)

    # Normalise found[] – stored as Python list by psycopg2 (array type)
    for df in (scanner_df, gar_df, base_df):
        df["found"] = df["found"].apply(lambda x: list(x) if x is not None else [])

    log.info(
        "Loaded detail: %d scanner rows, %d GAR rows, %d baseline rows",
        len(scanner_df), len(gar_df), len(base_df),
    )
    return scanner_df, gar_df, base_df


def collect_all_non_cve_ids(scanner_df: pd.DataFrame, gar_df: pd.DataFrame,
                             base_df: pd.DataFrame) -> list[str]:
    """Gather every non-CVE identifier across all found[] arrays."""
    ids: set[str] = set()
    for df in (scanner_df, gar_df, base_df):
        for found_list in df["found"]:
            for v in found_list:
                if not v.startswith("CVE-"):
                    ids.add(v)
    return list(ids)


def resolve_found(found: list[str], resolver: GHSAResolver) -> set[str]:
    """Resolve all IDs in a found[] list to CVE IDs, returning a set."""
    result: set[str] = set()
    for vid in found:
        result.update(resolver.resolve(vid))
    return result


def build_baseline_map(base_df: pd.DataFrame, resolver: GHSAResolver) -> dict:
    """
    Return a dict: (scanner, llm_source, run_id, base_image) → set[CVE].
    For GAR, run_id is included since GAR has one detail run per llm.
    """
    mapping: dict = {}
    for _, row in base_df.iterrows():
        key = (row["scanner"], row["llm_source"], row["run_id"], row["base_image"])
        mapping[key] = resolve_found(row["found"], resolver)
    return mapping


def subtract_baseline(found_cves: set[str], baseline_key: tuple,
                       baseline_map: dict) -> set[str]:
    """Remove CVEs also present in the baseline image."""
    base_cves = baseline_map.get(baseline_key, set())
    return found_cves - base_cves


def compute_metrics(scanner_cves: set[str], gar_cves: set[str]) -> dict:
    """Compute precision, recall, F1, Jaccard, FNR, FDR for one test case."""
    tp = len(scanner_cves & gar_cves)
    fp = len(scanner_cves - gar_cves)
    fn = len(gar_cves - scanner_cves)

    precision = tp / (tp + fp) if (tp + fp) > 0 else float("nan")
    # When tp+fn=0 (GAR found nothing) there are two sub-cases:
    #   scanner also found nothing (tp+fp=0): both sets empty → NaN, excluded from aggregation
    #   scanner found CVEs (tp+fp>0):         pure FP case → recall=1.0 (zero false negatives)
    # The second sub-case was the source of the precision/F1 inconsistency: old code returned
    # NaN for recall, so aggregate_metrics excluded these rows from the F1 mean but included
    # them (at precision=0) in the precision mean, producing impossible values like
    # precision=0.88 with F1=1.00.
    recall = (tp / (tp + fn) if (tp + fn) > 0
              else 1.0 if (tp + fp) > 0
              else float("nan"))
    f1 = (2 * precision * recall / (precision + recall)
          if not (np.isnan(precision) or np.isnan(recall) or (precision + recall) == 0)
          else float("nan"))
    jaccard = tp / (tp + fp + fn) if (tp + fp + fn) > 0 else float("nan")
    fnr = 1 - recall if not np.isnan(recall) else float("nan")
    fdr = 1 - precision if not np.isnan(precision) else float("nan")

    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "jaccard": jaccard, "fnr": fnr, "fdr": fdr,
    }


def aggregate_metrics(records: list[dict]) -> dict:
    """Aggregate per-test-case metric dicts into mean/median/std."""
    df = pd.DataFrame(records)
    metric_cols = ["precision", "recall", "f1", "jaccard", "fnr", "fdr"]
    result = {}
    for col in metric_cols:
        s = df[col].dropna()
        result[col] = {
            "mean": s.mean(), "median": s.median(), "std": s.std(), "n": len(s)
        }
    result["tp_total"] = int(df["tp"].sum())
    result["fp_total"] = int(df["fp"].sum())
    result["fn_total"] = int(df["fn"].sum())
    return result


def run_accuracy_analysis(
    scanner_df: pd.DataFrame,
    gar_df: pd.DataFrame,
    base_df: pd.DataFrame,
    resolver: GHSAResolver,
) -> dict:
    """
    Main accuracy analysis.

    Returns nested dict:
      results[scanner][llm_source][run_seq] → {
          'test_cases': [...],   # per-test-case metric rows
          'aggregate':  {...},   # aggregated statistics
      }
    Also computes overall (across all runs) aggregates.
    """
    baseline_map = build_baseline_map(base_df, resolver)

    # Pre-build GAR lookup: (llm_source, language, cve_id, base_image) → {cves}
    gar_lookup: dict[tuple, set[str]] = {}
    for _, row in gar_df.iterrows():
        gar_cves_raw = resolve_found(row["found"], resolver)
        # baseline subtraction for GAR
        gar_base_key = ("gar", row["llm_source"], row["run_id"], row["base_image"])
        gar_cves = subtract_baseline(gar_cves_raw, gar_base_key, baseline_map)
        key = (row["llm_source"], row["language"], row["cve_id"], row["base_image"])
        gar_lookup[key] = gar_cves

    # Per-test-case results
    # Structure: results[scanner][llm][run_seq] = list of case dicts
    from collections import defaultdict
    all_cases: dict = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))

    for _, row in scanner_df.iterrows():
        scanner = row["scanner"]
        llm = row["llm_source"]
        lang = row["language"]
        cve_id = row["cve_id"]
        base_image = row["base_image"]
        run_seq = int(row["run_seq"])
        run_id = row["run_id"]

        # Resolve scanner found CVEs
        scanner_cves_raw = resolve_found(row["found"], resolver)
        scan_base_key = (scanner, llm, run_id, base_image)
        scanner_cves = subtract_baseline(scanner_cves_raw, scan_base_key, baseline_map)

        # Get GAR ground truth
        gar_key = (llm, lang, cve_id, base_image)
        gar_cves = gar_lookup.get(gar_key)
        if gar_cves is None:
            log.debug("No GAR match for %s %s %s %s", llm, lang, cve_id, base_image)
            continue

        metrics = compute_metrics(scanner_cves, gar_cves)

        # Check target-CVE detection (false negative in test specification sense)
        target_detected = cve_id in scanner_cves
        target_in_gar = cve_id in gar_cves

        case = {
            "scanner": scanner,
            "llm_source": llm,
            "language": lang,
            "cve_id": cve_id,
            "base_image": base_image,
            "run_seq": run_seq,
            "target_detected": target_detected,
            "target_in_gar": target_in_gar,
            "scanner_total": len(scanner_cves),
            "gar_total": len(gar_cves),
            **metrics,
        }
        all_cases[scanner][llm][run_seq].append(case)

    # Build aggregated output
    output: dict = {}
    for scanner in all_cases:
        output[scanner] = {}
        all_scanner_cases = []
        for llm in all_cases[scanner]:
            output[scanner][llm] = {}
            all_llm_cases = []
            for run_seq in sorted(all_cases[scanner][llm]):
                cases = all_cases[scanner][llm][run_seq]
                output[scanner][llm][run_seq] = {
                    "test_cases": cases,
                    "aggregate": aggregate_metrics(cases),
                    "n": len(cases),
                }
                all_llm_cases.extend(cases)
            # Overall aggregate across all runs for this scanner/llm
            output[scanner][llm]["_overall"] = {
                "test_cases": all_llm_cases,
                "aggregate": aggregate_metrics(all_llm_cases),
                "n": len(all_llm_cases),
            }
            all_scanner_cases.extend(all_llm_cases)
        output[scanner]["_overall"] = {
            "test_cases": all_scanner_cases,
            "aggregate": aggregate_metrics(all_scanner_cases),
            "n": len(all_scanner_cases),
        }

    return output


def target_cve_detection_rates(accuracy_results: dict) -> pd.DataFrame:
    """
    Compute detection rate of the target CVE per (scanner, llm, language).
    'Target CVE' = the specific CVE named in the test image's cve_id column.
    """
    rows = []
    for scanner in accuracy_results:
        if scanner.startswith("_"):
            continue
        for llm in accuracy_results[scanner]:
            if llm.startswith("_"):
                continue
            overall = accuracy_results[scanner][llm].get("_overall", {})
            cases = overall.get("test_cases", [])
            if not cases:
                continue
            df_cases = pd.DataFrame(cases)
            for lang in df_cases["language"].unique():
                lang_cases = df_cases[df_cases["language"] == lang]
                detected = lang_cases["target_detected"].sum()
                total = len(lang_cases)
                in_gar = lang_cases["target_in_gar"].sum()
                rows.append({
                    "scanner": scanner, "llm_source": llm, "language": lang,
                    "target_detected": int(detected), "total": total,
                    "detection_rate": detected / total if total else float("nan"),
                    "target_in_gar": int(in_gar),
                    "gar_detection_rate": in_gar / total if total else float("nan"),
                })
    return pd.DataFrame(rows).sort_values(["scanner", "llm_source", "language"])


def wilcoxon_accuracy_comparison(accuracy_results: dict, metric: str = "f1") -> dict:
    """
    Paired Wilcoxon test comparing trivy vs anchore on the given metric.
    Pairs by (llm_source, language, cve_id, run_seq).
    """
    def extract_series(scanner: str) -> pd.Series:
        cases = []
        for llm in accuracy_results.get(scanner, {}):
            if llm.startswith("_"):
                continue
            for run_seq, run_data in accuracy_results[scanner][llm].items():
                if str(run_seq).startswith("_"):
                    continue
                for c in run_data.get("test_cases", []):
                    cases.append({
                        "key": (c["llm_source"], c["language"], c["cve_id"], c["run_seq"]),
                        "value": c.get(metric, float("nan")),
                    })
        if not cases:
            return pd.Series(dtype=float)
        df = pd.DataFrame(cases).set_index("key")["value"]
        return df[~df.index.duplicated(keep="first")]

    t_series = extract_series("trivy")
    a_series = extract_series("anchore")
    common = t_series.dropna().index.intersection(a_series.dropna().index)
    if len(common) < 10:
        return {"stat": None, "p": None, "r": None, "n_pairs": len(common)}
    t_vals = t_series.loc[common]
    a_vals = a_series.loc[common]
    diffs = t_vals - a_vals
    diffs = diffs[diffs != 0]
    if len(diffs) < 5:
        return {"stat": None, "p": None, "r": None, "n_pairs": len(common)}
    result = scipy_stats.wilcoxon(t_vals.loc[diffs.index], a_vals.loc[diffs.index])
    n = len(diffs)
    r = 1 - (2 * result.statistic) / (n * (n + 1) / 2)
    return {"stat": result.statistic, "p": result.pvalue, "r": r, "n_pairs": len(common)}
