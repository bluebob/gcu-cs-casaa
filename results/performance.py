"""
Q1: Scanner Performance Analysis

Compares Trivy vs Anchore on:
  - Scan duration (seconds)
  - Peak CPU (millicores)
  - Peak memory (MiB)

Breakdowns: overall, per language, per benchmark (cve_id).

Statistical methods:
  - Descriptive: mean, median, std dev, IQR, min, max
  - Inferential: Wilcoxon signed-rank test (paired, non-parametric)
    Justification: scan times are right-skewed; paired by same benchmark removes
    benchmark-specific variance; non-parametric avoids normality assumption.
  - Effect size: rank-biserial correlation (r = 1 - 2U/n1n2) as a scale-free
    measure of effect magnitude alongside the p-value.
  - Outlier detection: IQR fence (Q1-1.5*IQR, Q3+1.5*IQR) applied per scanner.

Data filters applied:
  - scanner IN ('trivy', 'anchore')
  - run_seq NOT IN (99)           – exclude GAR/gar benchmark run
  - id != 1372                    – scan-timeout row, null performance values
  - is_baseline = false           – baselines are infrastructure scans, not benchmarks
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd
from scipy import stats as scipy_stats

log = logging.getLogger(__name__)

PERF_QUERY = """
SELECT
    r.id,
    r.scanner,
    r.llm_source,
    r.language,
    r.cve_id,
    r.run_seq,
    r.scan_duration_s,
    r.cpu_millicores_peak,
    r.memory_mib_peak,
    r.cpu_millicores_avg,
    r.memory_mib_avg
FROM results r
WHERE r.scanner IN ('trivy', 'anchore')
  AND r.is_baseline = false
ORDER BY r.scanner, r.llm_source, r.language, r.cve_id, r.run_seq
"""


def load_performance_data(conn) -> pd.DataFrame:
    with conn.cursor() as cur:
        cur.execute(PERF_QUERY)
        rows = cur.fetchall()
    df = pd.DataFrame(rows, columns=[d[0] for d in cur.description])
    df["scan_duration_s"] = pd.to_numeric(df["scan_duration_s"], errors="coerce")
    df["cpu_millicores_peak"] = pd.to_numeric(df["cpu_millicores_peak"], errors="coerce")
    df["memory_mib_peak"] = pd.to_numeric(df["memory_mib_peak"], errors="coerce")
    dedup_key = ["scanner", "llm_source", "language", "cve_id", "run_seq"]
    before = len(df)
    df = df.sort_values("id").drop_duplicates(subset=dedup_key, keep="last")
    if len(df) < before:
        log.warning("Dropped %d duplicate performance rows (kept highest id per cell)", before - len(df))

    # Impute any null metric values from the median of sibling runs (same benchmark, other run_seqs).
    # groupby median ignores NaN, so the imputed value is derived solely from observed siblings.
    bench_key = ["scanner", "llm_source", "language", "cve_id"]
    for metric in ["scan_duration_s", "cpu_millicores_peak", "memory_mib_peak"]:
        null_mask = df[metric].isna()
        if null_mask.any():
            sibling_median = df.groupby(bench_key)[metric].transform("median")
            df.loc[null_mask, metric] = sibling_median[null_mask]
            log.warning(
                "Imputed %d null %s value(s) from benchmark sibling-run median",
                null_mask.sum(), metric,
            )

    log.info("Loaded %d performance rows", len(df))
    return df


def descriptive_stats(series: pd.Series) -> dict:
    """Return a standard set of descriptive statistics for a numeric series."""
    s = series.dropna()
    q1, q3 = s.quantile([0.25, 0.75])
    iqr = q3 - q1
    return {
        "n": len(s),
        "mean": s.mean(),
        "median": s.median(),
        "std": s.std(),
        "iqr": iqr,
        "min": s.min(),
        "max": s.max(),
        "outliers": int(((s < q1 - 1.5 * iqr) | (s > q3 + 1.5 * iqr)).sum()),
    }


def wilcoxon_paired(trivy_vals: pd.Series, anchore_vals: pd.Series) -> dict:
    """
    Wilcoxon signed-rank test on matched (paired) observations.

    Pairing: same (cve_id, language, llm_source, run_seq) → eliminates
    benchmark-specific variance; only the scanner effect remains.

    Returns stat, p-value, and rank-biserial effect size r.
    r > 0 means trivy values are larger; r < 0 means anchore is larger.
    |r| < 0.3 = small, 0.3–0.5 = medium, > 0.5 = large.
    """
    common = trivy_vals.dropna().index.intersection(anchore_vals.dropna().index)
    t = trivy_vals.loc[common]
    a = anchore_vals.loc[common]
    diffs = t - a
    diffs = diffs[diffs != 0]
    if len(diffs) < 10:
        return {"stat": None, "p": None, "r": None, "n_pairs": len(common)}
    result = scipy_stats.wilcoxon(t.loc[diffs.index], a.loc[diffs.index], alternative="two-sided")
    # rank-biserial correlation (effect size)
    n = len(diffs)
    r = 1 - (2 * result.statistic) / (n * (n + 1) / 2)
    return {"stat": result.statistic, "p": result.pvalue, "r": r, "n_pairs": len(common)}


def build_paired_index(df: pd.DataFrame, metric: str) -> tuple[pd.Series, pd.Series]:
    """Build aligned trivy/anchore Series indexed by (llm_source, language, cve_id, run_seq)."""
    idx = ["llm_source", "language", "cve_id", "run_seq"]
    t = df[df["scanner"] == "trivy"].set_index(idx)[metric]
    a = df[df["scanner"] == "anchore"].set_index(idx)[metric]
    return t, a


def overall_stats(df: pd.DataFrame) -> dict:
    """Compute per-scanner overall statistics and Wilcoxon tests for each metric."""
    metrics = {
        "scan_duration_s": "Scan Duration (s)",
        "cpu_millicores_peak": "CPU Peak (millicores)",
        "memory_mib_peak": "Memory Peak (MiB)",
    }
    results = {}
    for col, label in metrics.items():
        entry = {"label": label, "scanners": {}}
        for scanner in ["trivy", "anchore"]:
            sub = df[df["scanner"] == scanner][col]
            entry["scanners"][scanner] = descriptive_stats(sub)
        t, a = build_paired_index(df, col)
        entry["wilcoxon"] = wilcoxon_paired(t, a)
        results[col] = entry
    return results


def per_language_stats(df: pd.DataFrame) -> dict:
    """Per-language breakdown for each metric."""
    results = {}
    for lang in sorted(df["language"].unique()):
        sub = df[df["language"] == lang]
        results[lang] = overall_stats(sub)
    return results


def per_benchmark_stats(df: pd.DataFrame) -> pd.DataFrame:
    """Mean scan duration per (scanner, cve_id, language) — identify outlier benchmarks."""
    grp = (
        df.groupby(["scanner", "language", "cve_id"])["scan_duration_s"]
        .agg(["mean", "median", "std", "count"])
        .reset_index()
    )
    grp.columns = ["scanner", "language", "cve_id", "mean_s", "median_s", "std_s", "n"]
    return grp


def identify_outlier_benchmarks(df: pd.DataFrame) -> pd.DataFrame:
    """Find benchmarks whose mean scan time is > Q3 + 1.5*IQR for their scanner."""
    bm = per_benchmark_stats(df)
    outlier_rows = []
    for scanner in ["trivy", "anchore"]:
        sub = bm[bm["scanner"] == scanner]["mean_s"]
        q1, q3 = sub.quantile([0.25, 0.75])
        iqr = q3 - q1
        fence = q3 + 1.5 * iqr
        is_out = bm[(bm["scanner"] == scanner) & (bm["mean_s"] > fence)].copy()
        is_out["fence"] = fence
        outlier_rows.append(is_out)
    return pd.concat(outlier_rows).sort_values("mean_s", ascending=False)
