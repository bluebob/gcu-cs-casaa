"""
Report generation: markdown tables and PNG charts.

All charts are saved as PNG (300 dpi) for Word compatibility.
Markdown tables use pipe-delimited format and are saved as .md files.
"""

from __future__ import annotations

import logging
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
import seaborn as sns
from tabulate import tabulate

log = logging.getLogger(__name__)

sns.set_theme(style="whitegrid", font_scale=1.1)
PALETTE = {"trivy": "#2196F3", "anchore": "#FF9800", "gar": "#4CAF50"}
LANG_COLORS = {"go": "#00BCD4", "java": "#E91E63", "javascript": "#FFC107", "python": "#4CAF50"}


def _save_fig(fig: plt.Figure, path: Path):
    fig.savefig(path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    log.info("Saved chart: %s", path.name)


def _write_md(path: Path, content: str):
    path.write_text(content)
    log.info("Saved report: %s", path.name)


def _fmt_p(p) -> str:
    if p is None or (isinstance(p, float) and np.isnan(p)):
        return "n/a"
    if p < 0.001:
        return "< 0.001"
    return f"{p:.4f}"


def _fmt(v, decimals=2) -> str:
    if v is None or (isinstance(v, float) and np.isnan(v)):
        return "—"
    return f"{v:.{decimals}f}"


def _agg_compute(tp: int, fp: int, fn: int) -> dict:
    """Compute aggregate precision, recall, F1, Jaccard, FNR from totals."""
    precision = tp / (tp + fp) if (tp + fp) > 0 else float("nan")
    recall    = tp / (tp + fn) if (tp + fn) > 0 else float("nan")
    f1 = (2 * precision * recall / (precision + recall)
          if not (np.isnan(precision) or np.isnan(recall) or (precision + recall) == 0)
          else float("nan"))
    jaccard = tp / (tp + fp + fn) if (tp + fp + fn) > 0 else float("nan")
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    return {"precision": precision, "recall": recall, "f1": f1,
            "jaccard": jaccard, "fnr": fnr}


# ── Performance reports ───────────────────────────────────────────────────────

def performance_overall_table(overall: dict) -> str:
    """Markdown table: per-scanner descriptive stats for each metric."""
    rows = []
    for col, entry in overall.items():
        label = entry["label"]
        for scanner in ["trivy", "anchore"]:
            s = entry["scanners"][scanner]
            rows.append({
                "Metric": label,
                "Scanner": scanner.capitalize(),
                "N": s["n"],
                "Mean": _fmt(s["mean"]),
                "Median": _fmt(s["median"]),
                "Std Dev": _fmt(s["std"]),
                "IQR": _fmt(s["iqr"]),
                "Min": _fmt(s["min"]),
                "Max": _fmt(s["max"]),
                "Outliers": s["outliers"],
            })
        w = entry["wilcoxon"]
        rows.append({
            "Metric": f"↳ Wilcoxon ({label})",
            "Scanner": "Trivy vs Anchore",
            "N": f"{w['n_pairs']} pairs",
            "Mean": "",
            "Median": "",
            "Std Dev": "",
            "IQR": "",
            "Min": f"p={_fmt_p(w['p'])}",
            "Max": f"r={_fmt(w['r'],3)}",
            "Outliers": "",
        })
    return tabulate(rows, headers="keys", tablefmt="pipe")


def performance_by_language_table(by_lang: dict) -> str:
    """Markdown table: per-language scan-duration stats."""
    rows = []
    for lang, metrics in sorted(by_lang.items()):
        entry = metrics["scan_duration_s"]
        for scanner in ["trivy", "anchore"]:
            s = entry["scanners"][scanner]
            rows.append({
                "Language": lang,
                "Scanner": scanner.capitalize(),
                "N": s["n"],
                "Mean (s)": _fmt(s["mean"]),
                "Median (s)": _fmt(s["median"]),
                "Std Dev": _fmt(s["std"]),
                "IQR": _fmt(s["iqr"]),
                "Max (s)": _fmt(s["max"]),
            })
        w = entry["wilcoxon"]
        rows.append({
            "Language": lang,
            "Scanner": "Wilcoxon p / r",
            "N": f"{w['n_pairs']} pairs",
            "Mean (s)": "",
            "Median (s)": "",
            "Std Dev": "",
            "IQR": "",
            "Max (s)": f"p={_fmt_p(w['p'])}, r={_fmt(w['r'],3)}",
        })
    return tabulate(rows, headers="keys", tablefmt="pipe")


def performance_outliers_table(outliers_df: pd.DataFrame) -> str:
    if outliers_df.empty:
        return "_No outlier benchmarks detected._"
    display = outliers_df[["scanner", "language", "cve_id", "mean_s", "median_s", "n", "fence"]].copy()
    display.columns = ["Scanner", "Language", "CVE ID", "Mean (s)", "Median (s)", "N runs", "Fence (s)"]
    display["Mean (s)"] = display["Mean (s)"].map(lambda v: _fmt(v))
    display["Median (s)"] = display["Median (s)"].map(lambda v: _fmt(v))
    display["Fence (s)"] = display["Fence (s)"].map(lambda v: _fmt(v))
    return tabulate(display, headers="keys", tablefmt="pipe", showindex=False)


def chart_performance_boxplot_duration(df: pd.DataFrame, out_dir: Path):
    """Box plots: scan duration by scanner and by language×scanner."""
    fig, axes = plt.subplots(1, 2, figsize=(14, 6))

    # Overall
    ax = axes[0]
    data = [df[df["scanner"] == s]["scan_duration_s"].dropna() for s in ["trivy", "anchore"]]
    bp = ax.boxplot(data, labels=["Trivy", "Anchore"], patch_artist=True,
                    medianprops={"color": "black", "linewidth": 2})
    for patch, color in zip(bp["boxes"], [PALETTE["trivy"], PALETTE["anchore"]]):
        patch.set_facecolor(color)
        patch.set_alpha(0.7)
    ax.set_title("Scan Duration — Overall")
    ax.set_ylabel("Duration (s)")
    ax.yaxis.set_major_formatter(mticker.FormatStrFormatter("%.0f"))

    # By language
    ax = axes[1]
    langs = sorted(df["language"].unique())
    scanners = ["trivy", "anchore"]
    width = 0.35
    x = np.arange(len(langs))
    for i, scanner in enumerate(scanners):
        medians = [df[(df["scanner"] == scanner) & (df["language"] == l)]["scan_duration_s"].median()
                   for l in langs]
        ax.bar(x + i * width - width / 2, medians, width, label=scanner.capitalize(),
               color=PALETTE[scanner], alpha=0.8)
    ax.set_xticks(x)
    ax.set_xticklabels([l.capitalize() for l in langs])
    ax.set_title("Median Scan Duration by Language")
    ax.set_ylabel("Median Duration (s)")
    ax.legend()

    fig.suptitle("Scanner Scan Duration Comparison", fontweight="bold")
    fig.tight_layout()
    _save_fig(fig, out_dir / "performance_duration.png")


def chart_performance_resources(df: pd.DataFrame, out_dir: Path):
    """Box plots: CPU peak and memory peak by scanner."""
    fig, axes = plt.subplots(1, 2, figsize=(12, 6))

    for ax, col, unit, title in [
        (axes[0], "cpu_millicores_peak", "millicores", "Peak CPU"),
        (axes[1], "memory_mib_peak", "MiB", "Peak Memory"),
    ]:
        data = [df[df["scanner"] == s][col].dropna() for s in ["trivy", "anchore"]]
        bp = ax.boxplot(data, labels=["Trivy", "Anchore"], patch_artist=True,
                        medianprops={"color": "black", "linewidth": 2})
        for patch, color in zip(bp["boxes"], [PALETTE["trivy"], PALETTE["anchore"]]):
            patch.set_facecolor(color)
            patch.set_alpha(0.7)
        ax.set_title(f"{title} by Scanner")
        ax.set_ylabel(unit)

    fig.suptitle("Scanner Resource Usage (Peak Values)", fontweight="bold")
    fig.tight_layout()
    _save_fig(fig, out_dir / "performance_resources.png")


def chart_performance_by_language_box(df: pd.DataFrame, out_dir: Path):
    """Faceted box plots of scan duration per language."""
    langs = sorted(df["language"].unique())
    fig, axes = plt.subplots(1, len(langs), figsize=(4 * len(langs), 5), sharey=False)
    if len(langs) == 1:
        axes = [axes]
    for ax, lang in zip(axes, langs):
        sub = df[df["language"] == lang]
        data = [sub[sub["scanner"] == s]["scan_duration_s"].dropna() for s in ["trivy", "anchore"]]
        bp = ax.boxplot(data, labels=["Trivy", "Anchore"], patch_artist=True,
                        medianprops={"color": "black", "linewidth": 2})
        for patch, color in zip(bp["boxes"], [PALETTE["trivy"], PALETTE["anchore"]]):
            patch.set_facecolor(color)
            patch.set_alpha(0.7)
        ax.set_title(lang.capitalize())
        ax.set_ylabel("Duration (s)")
    fig.suptitle("Scan Duration by Language and Scanner", fontweight="bold")
    fig.tight_layout()
    _save_fig(fig, out_dir / "performance_by_language.png")


# ── Accuracy reports ──────────────────────────────────────────────────────────

def accuracy_summary_table(accuracy_results: dict) -> str:
    """Overall aggregated metrics per scanner."""
    rows = []
    for scanner in ["trivy", "anchore"]:
        if scanner not in accuracy_results:
            continue
        agg = accuracy_results[scanner]["_overall"]["aggregate"]
        n = accuracy_results[scanner]["_overall"]["n"]
        m = _agg_compute(agg["tp_total"], agg["fp_total"], agg["fn_total"])
        rows.append({
            "Scanner": scanner.capitalize(),
            "Test Runs": n,
            "TP (total)": agg["tp_total"],
            "FP (total)": agg["fp_total"],
            "FN (total)": agg["fn_total"],
            "Precision": _fmt(m["precision"], 3),
            "Precision (med)": _fmt(agg["precision"]["median"]),
            "Recall": _fmt(m["recall"], 3),
            "Recall (med)": _fmt(agg["recall"]["median"]),
            "F1": _fmt(m["f1"], 3),
            "F1 (med)": _fmt(agg["f1"]["median"]),
            "Jaccard": _fmt(m["jaccard"], 3),
            "FNR": _fmt(m["fnr"], 3),
        })
    return tabulate(rows, headers="keys", tablefmt="pipe")


def accuracy_by_llm_table(accuracy_results: dict) -> str:
    """Aggregated metrics broken down by scanner × LLM."""
    rows = []
    for scanner in ["trivy", "anchore"]:
        if scanner not in accuracy_results:
            continue
        for llm in sorted(k for k in accuracy_results[scanner] if not k.startswith("_")):
            overall = accuracy_results[scanner][llm].get("_overall", {})
            if not overall:
                continue
            agg = overall["aggregate"]
            n = overall["n"]
            m = _agg_compute(agg["tp_total"], agg["fp_total"], agg["fn_total"])
            rows.append({
                "Scanner": scanner.capitalize(),
                "LLM": llm.capitalize(),
                "Test Runs": n,
                "TP": agg["tp_total"],
                "FP": agg["fp_total"],
                "FN": agg["fn_total"],
                "Precision": _fmt(m["precision"], 3),
                "Recall": _fmt(m["recall"], 3),
                "F1": _fmt(m["f1"], 3),
                "Jaccard": _fmt(m["jaccard"], 3),
                "FNR": _fmt(m["fnr"], 3),
            })
    return tabulate(rows, headers="keys", tablefmt="pipe")


def accuracy_by_run_summary_table(accuracy_results: dict) -> str:
    """One row per scanner × LLM: aggregate metrics from run 1, per-case σ."""
    rows = []
    for scanner in ["trivy", "anchore"]:
        if scanner not in accuracy_results:
            continue
        for llm in sorted(k for k in accuracy_results[scanner] if not k.startswith("_")):
            # All runs are identical; take the first available run
            run_seq = min(k for k in accuracy_results[scanner][llm] if not str(k).startswith("_"))
            run_data = accuracy_results[scanner][llm][run_seq]
            agg = run_data["aggregate"]
            n = run_data["n"]
            m = _agg_compute(agg["tp_total"], agg["fp_total"], agg["fn_total"])
            rows.append({
                "Scanner": scanner.capitalize(),
                "LLM": llm.capitalize(),
                "N": n,
                "Precision": _fmt(m["precision"], 3),
                "Precision σ": _fmt(agg["precision"]["std"]),
                "Recall": _fmt(m["recall"], 3),
                "Recall σ": _fmt(agg["recall"]["std"]),
                "F1": _fmt(m["f1"], 3),
                "F1 σ": _fmt(agg["f1"]["std"]),
                "Jaccard": _fmt(m["jaccard"], 3),
                "FNR": _fmt(m["fnr"], 3),
            })
    return tabulate(rows, headers="keys", tablefmt="pipe")


def accuracy_by_run_table(accuracy_results: dict) -> str:
    """Per-run aggregated metrics (where data exists)."""
    rows = []
    for scanner in ["trivy", "anchore"]:
        if scanner not in accuracy_results:
            continue
        for llm in sorted(k for k in accuracy_results[scanner] if not k.startswith("_")):
            for run_seq in sorted(k for k in accuracy_results[scanner][llm] if not str(k).startswith("_")):
                run_data = accuracy_results[scanner][llm][run_seq]
                agg = run_data["aggregate"]
                rows.append({
                    "Scanner": scanner.capitalize(),
                    "LLM": llm.capitalize(),
                    "Run": run_seq,
                    "N": run_data["n"],
                    "Precision": _fmt(agg["precision"]["mean"]),
                    "Precision med": _fmt(agg["precision"]["median"]),
                    "Precision σ": _fmt(agg["precision"]["std"]),
                    "Recall": _fmt(agg["recall"]["mean"]),
                    "Recall med": _fmt(agg["recall"]["median"]),
                    "Recall σ": _fmt(agg["recall"]["std"]),
                    "F1": _fmt(agg["f1"]["mean"]),
                    "F1 med": _fmt(agg["f1"]["median"]),
                    "F1 σ": _fmt(agg["f1"]["std"]),
                    "Jaccard": _fmt(agg["jaccard"]["mean"]),
                    "FNR": _fmt(agg["fnr"]["mean"]),
                })
    return tabulate(rows, headers="keys", tablefmt="pipe")


def accuracy_by_language_table(accuracy_results: dict) -> str:
    """Metrics per scanner × language (aggregated across all runs/llms)."""
    cases_by_scanner_lang: dict = {}
    for scanner in ["trivy", "anchore"]:
        if scanner not in accuracy_results:
            continue
        for c in accuracy_results[scanner]["_overall"].get("test_cases", []):
            key = (scanner, c["language"])
            cases_by_scanner_lang.setdefault(key, []).append(c)

    rows = []
    for (scanner, lang), cases in sorted(cases_by_scanner_lang.items()):
        agg = accuracy_results[scanner]["_overall"]["aggregate"]
        # recompute for this subset
        from accuracy import aggregate_metrics
        sub_agg = aggregate_metrics(cases)
        rows.append({
            "Scanner": scanner.capitalize(),
            "Language": lang.capitalize(),
            "N": len(cases),
            "Precision": _fmt(sub_agg["precision"]["mean"]),
            "Recall": _fmt(sub_agg["recall"]["mean"]),
            "F1": _fmt(sub_agg["f1"]["mean"]),
            "Jaccard": _fmt(sub_agg["jaccard"]["mean"]),
            "FNR": _fmt(sub_agg["fnr"]["mean"]),
        })
    return tabulate(rows, headers="keys", tablefmt="pipe")


def target_cve_table(target_df: pd.DataFrame) -> str:
    display = target_df.rename(columns={
        "scanner": "Scanner",
        "llm_source": "LLM",
        "language": "Language",
        "target_detected": "Scanner Detected",
        "total": "Total Tests",
        "detection_rate": "Detection Rate",
        "target_in_gar": "In GAR",
        "gar_detection_rate": "GAR Rate",
    })
    display["Scanner"] = display["Scanner"].str.capitalize()
    display["LLM"] = display["LLM"].str.capitalize()
    display["Language"] = display["Language"].str.capitalize()
    display["Detection Rate"] = display["Detection Rate"].map(lambda v: f"{v:.1%}")
    display["GAR Rate"] = display["GAR Rate"].map(lambda v: f"{v:.1%}")
    return tabulate(display, headers="keys", tablefmt="pipe", showindex=False)


def chart_accuracy_precision_recall(accuracy_results: dict, out_dir: Path):
    """Bar chart: precision and recall side by side per scanner."""
    metrics_data = []
    for scanner in ["trivy", "anchore"]:
        if scanner not in accuracy_results:
            continue
        agg = accuracy_results[scanner]["_overall"]["aggregate"]
        m = _agg_compute(agg["tp_total"], agg["fp_total"], agg["fn_total"])
        metrics_data.append({
            "Scanner": scanner.capitalize(),
            "Precision": m["precision"],
            "Recall": m["recall"],
            "F1": m["f1"],
            "Jaccard": m["jaccard"],
        })
    df = pd.DataFrame(metrics_data)
    fig, ax = plt.subplots(figsize=(10, 6))
    bar_metrics = ["Precision", "Recall", "F1", "Jaccard"]
    x = np.arange(len(bar_metrics))
    width = 0.35
    for i, row in df.iterrows():
        scanner = row["Scanner"].lower()
        vals = [row[m] for m in bar_metrics]
        ax.bar(x + (i - 0.5) * width, vals, width, label=row["Scanner"],
               color=PALETTE[scanner], alpha=0.85)
    ax.set_xticks(x)
    ax.set_xticklabels(bar_metrics)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Score")
    ax.set_title("Accuracy Metrics: Trivy vs Anchore vs GAR Ground Truth", fontweight="bold")
    ax.legend()
    ax.yaxis.set_major_formatter(mticker.PercentFormatter(xmax=1))
    fig.tight_layout()
    _save_fig(fig, out_dir / "accuracy_precision_recall.png")


def chart_accuracy_by_language(accuracy_results: dict, out_dir: Path):
    """Grouped bar chart: F1 score per scanner × language."""
    from accuracy import aggregate_metrics
    rows = []
    for scanner in ["trivy", "anchore"]:
        if scanner not in accuracy_results:
            continue
        cases_by_lang: dict = {}
        for c in accuracy_results[scanner]["_overall"].get("test_cases", []):
            cases_by_lang.setdefault(c["language"], []).append(c)
        for lang, cases in cases_by_lang.items():
            agg = aggregate_metrics(cases)
            rows.append({"Scanner": scanner.capitalize(), "Language": lang.capitalize(),
                         "F1": agg["f1"]["mean"], "Recall": agg["recall"]["mean"],
                         "Precision": agg["precision"]["mean"]})
    df = pd.DataFrame(rows)
    langs = sorted(df["Language"].unique())
    x = np.arange(len(langs))
    width = 0.35
    fig, axes = plt.subplots(1, 3, figsize=(15, 5))
    for ax, metric in zip(axes, ["F1", "Precision", "Recall"]):
        for i, scanner in enumerate(["Trivy", "Anchore"]):
            sub = df[df["Scanner"] == scanner]
            vals = [sub[sub["Language"] == l][metric].values[0]
                    if not sub[sub["Language"] == l].empty else 0
                    for l in langs]
            ax.bar(x + (i - 0.5) * width, vals, width, label=scanner,
                   color=PALETTE[scanner.lower()], alpha=0.85)
        ax.set_xticks(x)
        ax.set_xticklabels(langs)
        ax.set_ylim(0, 1.05)
        ax.set_title(metric)
        ax.set_ylabel("Score")
        ax.yaxis.set_major_formatter(mticker.PercentFormatter(xmax=1))
        ax.legend()
    fig.suptitle("Accuracy by Language", fontweight="bold")
    fig.tight_layout()
    _save_fig(fig, out_dir / "accuracy_by_language.png")


def chart_target_cve_detection(target_df: pd.DataFrame, out_dir: Path):
    """Bar chart: target-CVE detection rate per scanner × language."""
    fig, ax = plt.subplots(figsize=(10, 6))
    scanners = target_df["scanner"].unique()
    langs = sorted(target_df["language"].unique())
    x = np.arange(len(langs))
    width = 0.35
    for i, scanner in enumerate(["trivy", "anchore"]):
        sub = target_df[target_df["scanner"] == scanner]
        rates = []
        for lang in langs:
            row = sub[sub["language"] == lang]
            rates.append(row["detection_rate"].values[0] if not row.empty else 0)
        ax.bar(x + (i - 0.5) * width, rates, width,
               label=scanner.capitalize(), color=PALETTE[scanner], alpha=0.85)
    ax.set_xticks(x)
    ax.set_xticklabels([l.capitalize() for l in langs])
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Target CVE Detection Rate")
    ax.set_title("Target-CVE Detection Rate by Scanner and Language", fontweight="bold")
    ax.legend()
    ax.yaxis.set_major_formatter(mticker.PercentFormatter(xmax=1))
    fig.tight_layout()
    _save_fig(fig, out_dir / "accuracy_target_cve.png")


def chart_target_cve_three_way(target_df: pd.DataFrame, out_dir: Path):
    """
    Grouped bar chart: target-CVE detection rate for Trivy, Anchore, and GAR,
    split into Claude (left) and Gemini (right) subplots.
    """
    langs = sorted(target_df["language"].unique())
    x = np.arange(len(langs))
    width = 0.25
    offsets = [-1, 0, 1]
    scanners = [("trivy", "Trivy"), ("anchore", "Anchore"), ("gar", "GAR")]

    fig, axes = plt.subplots(1, 2, figsize=(14, 6), sharey=True)
    for ax, llm in zip(axes, ["claude", "gemini"]):
        sub = target_df[target_df["llm_source"] == llm]
        # For GAR we read gar_detection_rate from any scanner row (same value)
        gar_rates = {}
        for lang in langs:
            row = sub[sub["language"] == lang]
            gar_rates[lang] = row["gar_detection_rate"].values[0] if not row.empty else 0

        for offset, (scanner_key, scanner_label) in zip(offsets, scanners):
            rates = []
            for lang in langs:
                if scanner_key == "gar":
                    rates.append(gar_rates[lang])
                else:
                    row = sub[(sub["scanner"] == scanner_key) & (sub["language"] == lang)]
                    rates.append(row["detection_rate"].values[0] if not row.empty else 0)
            ax.bar(x + offset * width, rates, width,
                   label=scanner_label, color=PALETTE[scanner_key], alpha=0.85)

        ax.set_xticks(x)
        ax.set_xticklabels([l.capitalize() for l in langs])
        ax.set_ylim(0, 1.1)
        ax.set_ylabel("Target CVE Detection Rate")
        ax.set_title(f"{llm.capitalize()} suite")
        ax.yaxis.set_major_formatter(mticker.PercentFormatter(xmax=1))
        ax.legend()

    fig.suptitle("Target CVE Detection Rate: Trivy vs Anchore vs GAR", fontweight="bold")
    fig.tight_layout()
    _save_fig(fig, out_dir / "target_cve_three_way.png")


def chart_precision_recall_scatter(accuracy_results: dict, out_dir: Path):
    """Scatter plot: precision vs recall per test case, coloured by scanner."""
    from accuracy import aggregate_metrics
    fig, axes = plt.subplots(1, 2, figsize=(14, 6))
    for ax, llm in zip(axes, ["claude", "gemini"]):
        for scanner in ["trivy", "anchore"]:
            if scanner not in accuracy_results:
                continue
            llm_data = accuracy_results[scanner].get(llm, {})
            cases = llm_data.get("_overall", {}).get("test_cases", [])
            if not cases:
                continue
            df_c = pd.DataFrame(cases)
            ax.scatter(df_c["recall"], df_c["precision"], alpha=0.4, s=15,
                       color=PALETTE[scanner], label=scanner.capitalize())
        ax.set_xlim(-0.05, 1.05)
        ax.set_ylim(-0.05, 1.05)
        ax.set_xlabel("Recall")
        ax.set_ylabel("Precision")
        ax.set_title(f"Precision vs Recall — {llm.capitalize()} suite")
        ax.plot([0, 1], [0, 1], "k--", alpha=0.2)
        ax.legend()
    fig.suptitle("Per-Test-Case Precision vs Recall", fontweight="bold")
    fig.tight_layout()
    _save_fig(fig, out_dir / "accuracy_scatter.png")
