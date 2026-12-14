"""Matplotlib/Seaborn forensic visualizations and automated report generation."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import threading
from typing import Iterable

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator
import numpy as np
import pandas as pd

from src.analyzer import AnalysisSummary

try:
    import seaborn as sns

    HAS_SEABORN = True
except ImportError:
    HAS_SEABORN = False


PALETTE = {
    "navy": "#1B365D",
    "emerald": "#0B7248",
    "amber": "#F07B00",
    "crimson": "#C0392B",
    "slate": "#5D6D7E",
    "teal": "#148F77",
    "purple": "#7D3C98",
    "blue": "#2874A6",
    "bg": "#FAFBFC",
    "grid": "#E5E8EC",
}

_PLOT_LOCK = threading.RLock()


def _configure_style() -> None:
    """Apply clean publication-quality chart styling."""
    if HAS_SEABORN:
        sns.set_theme(style="whitegrid", context="notebook")
    else:
        plt.style.use("ggplot")

    plt.rcParams.update(
        {
            "figure.facecolor": "white",
            "axes.facecolor": PALETTE["bg"],
            "axes.edgecolor": "#CBD5E1",
            "axes.linewidth": 0.9,
            "grid.color": PALETTE["grid"],
            "grid.linestyle": "--",
            "grid.linewidth": 0.7,
            "font.sans-serif": ["DejaVu Sans", "Segoe UI", "Arial"],
            "axes.titleweight": "bold",
        }
    )


def _format_bytes(num_bytes: int) -> str:
    """Format byte size into human-readable units."""
    if num_bytes < 0:
        return "N/A"
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{int(size)} B" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


def _render_empty_notice(ax: plt.Axes, title: str, message: str) -> None:
    """Draw a clean placeholder message inside an empty chart panel."""
    ax.set_title(title, fontsize=12, pad=12, color=PALETTE["navy"])
    ax.text(
        0.5,
        0.5,
        message,
        ha="center",
        va="center",
        fontsize=11,
        color=PALETTE["slate"],
        transform=ax.transAxes,
        bbox=dict(boxstyle="round,pad=0.6", facecolor="#F1F5F9", edgecolor="#CBD5E1"),
    )
    ax.set_xticks([])
    ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_visible(False)


def plot_mismatch_bar_chart(
    summary: AnalysisSummary,
    output_path: str | Path,
) -> Path:
    """Generate a dual-panel bar chart of mismatches by claimed and true file types."""
    with _PLOT_LOCK:
        _configure_style()
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)

        fig, axes = plt.subplots(1, 2, figsize=(14, 6), dpi=160)
        fig.suptitle(
            "FileSign Forensic Analysis — Extension Mismatches by Type",
            fontsize=15,
            fontweight="bold",
            color=PALETTE["navy"],
            y=0.98,
        )

        by_claimed = summary.mismatches_by_claimed_type
        by_real = summary.mismatches_by_real_type

        # Left subplot: Mismatches by Claimed (Cover) Type
        ax_left = axes[0]
        if by_claimed.empty:
            _render_empty_notice(
                ax_left,
                "Disguises Used (Claimed Type)",
                "No mismatched files detected.",
            )
        else:
            data_left = by_claimed.head(12).sort_values("mismatch_count", ascending=True)
            bars = ax_left.barh(
                data_left["claimed_type"],
                data_left["mismatch_count"],
                color=PALETTE["amber"],
                edgecolor="#B85D00",
                height=0.62,
            )
            ax_left.set_title("Cover Types Used to Hide Files (Claimed)", fontsize=12, pad=10, color=PALETTE["navy"])
            ax_left.set_xlabel("Number of Disguised Files", fontsize=10)
            ax_left.set_ylabel("Claimed File Type", fontsize=10)
            max_val = int(data_left["mismatch_count"].max())
            ax_left.set_xlim(0, max_val * 1.28 + 0.5)
            ax_left.xaxis.set_major_locator(MaxNLocator(integer=True))
            ax_left.xaxis.grid(True, alpha=0.7)
            ax_left.yaxis.grid(False)
            for bar, (_, row) in zip(bars, data_left.iterrows()):
                ax_left.text(
                    bar.get_width() + max(0.12, max_val * 0.02),
                    bar.get_y() + bar.get_height() / 2,
                    f"{int(row['mismatch_count'])} ({row['percentage']:.1f}%)",
                    va="center",
                    ha="left",
                    fontsize=9,
                    fontweight="bold",
                    color="#334155",
                )

        # Right subplot: Mismatches by True Detected Type
        ax_right = axes[1]
        if by_real.empty:
            _render_empty_notice(
                ax_right,
                "True Hidden Payloads (Detected Type)",
                "No mismatched files detected.",
            )
        else:
            data_right = by_real.head(12).sort_values("mismatch_count", ascending=True)
            bars = ax_right.barh(
                data_right["detected_type"],
                data_right["mismatch_count"],
                color=PALETTE["crimson"],
                edgecolor="#8E281E",
                height=0.62,
            )
            ax_right.set_title("True File Types Found Underneath (Detected)", fontsize=12, pad=10, color=PALETTE["navy"])
            ax_right.set_xlabel("Number of Disguised Files", fontsize=10)
            ax_right.set_ylabel("True File Type", fontsize=10)
            max_val = int(data_right["mismatch_count"].max())
            ax_right.set_xlim(0, max_val * 1.28 + 0.5)
            ax_right.xaxis.set_major_locator(MaxNLocator(integer=True))
            ax_right.xaxis.grid(True, alpha=0.7)
            ax_right.yaxis.grid(False)
            for bar, (_, row) in zip(bars, data_right.iterrows()):
                ax_right.text(
                    bar.get_width() + max(0.12, max_val * 0.02),
                    bar.get_y() + bar.get_height() / 2,
                    f"{int(row['mismatch_count'])} ({row['percentage']:.1f}%)",
                    va="center",
                    ha="left",
                    fontsize=9,
                    fontweight="bold",
                    color="#334155",
                )

        plt.tight_layout(rect=[0, 0, 1, 0.93])
        fig.savefig(dest, dpi=160, bbox_inches="tight")
        plt.close(fig)
        return dest.resolve()


def plot_real_vs_claimed_chart(
    summary: AnalysisSummary,
    output_path: str | Path,
) -> Path:
    """Generate a grouped bar chart comparing Claimed vs Real file type counts."""
    with _PLOT_LOCK:
        _configure_style()
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)

        comp = summary.real_vs_claimed_comparison.copy()
        fig, ax = plt.subplots(figsize=(13, 6.2), dpi=160)

        if comp.empty:
            _render_empty_notice(
                ax,
                "Real vs Claimed File Type Comparison",
                "No scanned file data available to compare.",
            )
        else:
            comp = comp.head(14)
            x = np.arange(len(comp))
            width = 0.38

            bars_claimed = ax.bar(
                x - width / 2,
                comp["claimed_count"],
                width,
                label="Claimed Type (by Extension)",
                color=PALETTE["amber"],
                edgecolor="#B85D00",
                alpha=0.92,
            )
            bars_real = ax.bar(
                x + width / 2,
                comp["real_count"],
                width,
                label="True Type (by Magic Bytes)",
                color=PALETTE["emerald"],
                edgecolor="#074F31",
                alpha=0.92,
            )

            ax.set_title(
                "Real vs Claimed File Type Comparison (Extension Spoofing Divergence)",
                fontsize=14,
                pad=14,
                color=PALETTE["navy"],
            )
            ax.set_xlabel("File Type", fontsize=11)
            ax.set_ylabel("File Count", fontsize=11)
            ax.set_xticks(x)
            ax.set_xticklabels(comp["file_type"], rotation=30, ha="right", fontsize=9.5)
            max_y = max(int(comp["claimed_count"].max()), int(comp["real_count"].max()), 1)
            ax.set_ylim(0, max_y * 1.18 + 0.5)
            ax.yaxis.set_major_locator(MaxNLocator(integer=True))
            ax.yaxis.grid(True, alpha=0.7)
            ax.xaxis.grid(False)
            ax.legend(frameon=True, facecolor="white", edgecolor="#CBD5E1", fontsize=10)

            for bar in bars_claimed:
                val = int(bar.get_height())
                if val > 0:
                    ax.text(
                        bar.get_x() + bar.get_width() / 2,
                        val + max(0.08, max_y * 0.015),
                        str(val),
                        ha="center",
                        va="bottom",
                        fontsize=8.5,
                        color="#7C2D12",
                        fontweight="bold",
                    )
            for bar in bars_real:
                val = int(bar.get_height())
                if val > 0:
                    ax.text(
                        bar.get_x() + bar.get_width() / 2,
                        val + max(0.08, max_y * 0.015),
                        str(val),
                        ha="center",
                        va="bottom",
                        fontsize=8.5,
                        color="#064E3B",
                        fontweight="bold",
                    )

        plt.tight_layout()
        fig.savefig(dest, dpi=160, bbox_inches="tight")
        plt.close(fig)
        return dest.resolve()


def plot_file_type_pie_chart(
    summary: AnalysisSummary,
    output_path: str | Path,
) -> Path:
    """Generate a clean pie/donut chart showing overall detected file type composition."""
    with _PLOT_LOCK:
        _configure_style()
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)

        dist = summary.detected_type_distribution.copy()
        fig, ax = plt.subplots(figsize=(10, 7), dpi=160)

        if dist.empty:
            _render_empty_notice(
                ax,
                "True Detected File Type Distribution",
                "No files available for distribution chart.",
            )
        else:
            # Collapse rare tail types beyond top 8 into a clearly labeled OTHER slice.
            if len(dist) > 9:
                top = dist.iloc[:8].copy()
                tail = dist.iloc[8:]
                other_count = int(tail["file_count"].sum())
                other_pct = round(other_count / max(summary.total_files, 1) * 100.0, 2)
                other_label = f"OTHER ({len(tail)} types)"
                other_row = pd.DataFrame(
                    [{"detected_type": other_label, "file_count": other_count, "percentage": other_pct}]
                )
                dist_plot = pd.concat([top, other_row], ignore_index=True)
            else:
                dist_plot = dist

            distinct_colors = [
                "#2E86AB",
                "#0B7248",
                "#F07B00",
                "#C0392B",
                "#7D3C98",
                "#148F77",
                "#D4AC0D",
                "#5D6D7E",
                "#94A3B8",
            ]
            if len(dist_plot) <= len(distinct_colors):
                colors = distinct_colors[: len(dist_plot)]
            else:
                colors = plt.get_cmap("tab20")(np.linspace(0.0, 0.95, len(dist_plot)))
            wedges, _, autotexts = ax.pie(
                dist_plot["file_count"],
                labels=None,
                autopct=lambda pct: f"{pct:.1f}%" if pct >= 3.0 else "",
                startangle=140,
                pctdistance=0.78,
                colors=colors,
                wedgeprops=dict(width=0.52, edgecolor="white", linewidth=2),
            )
            for txt in autotexts:
                txt.set_fontsize(9)
                txt.set_fontweight("bold")
                txt.set_color("white")

            # Center annotation inside donut
            ax.text(
                0,
                0.05,
                f"{summary.total_files}",
                ha="center",
                va="center",
                fontsize=22,
                fontweight="bold",
                color=PALETTE["navy"],
            )
            ax.text(
                0,
                -0.14,
                "Total Files",
                ha="center",
                va="center",
                fontsize=10,
                color=PALETTE["slate"],
            )

            legend_labels = [
                f"{row['detected_type']} — {int(row['file_count'])} ({row['percentage']:.1f}%)"
                for _, row in dist_plot.iterrows()
            ]
            ax.legend(
                wedges,
                legend_labels,
                title="Detected True Types",
                loc="center left",
                bbox_to_anchor=(1.0, 0.5),
                frameon=True,
                facecolor="white",
                edgecolor="#CBD5E1",
                fontsize=9.5,
            )
            ax.set_title(
                "FileSign — True File Type Composition (by Magic Signature)",
                fontsize=14,
                pad=16,
                color=PALETTE["navy"],
            )

        plt.tight_layout()
        fig.savefig(dest, dpi=160, bbox_inches="tight")
        plt.close(fig)
        return dest.resolve()


def plot_top_folders_chart(
    summary: AnalysisSummary,
    output_path: str | Path,
) -> Path:
    """Generate a horizontal bar chart ranking folders with the most disguised files."""
    with _PLOT_LOCK:
        _configure_style()
        dest = Path(output_path)
        dest.parent.mkdir(parents=True, exist_ok=True)

        folders = summary.top_folders.copy()
        fig, ax = plt.subplots(figsize=(11, 5.5), dpi=160)

        if folders.empty:
            _render_empty_notice(
                ax,
                "Folders with the Most Disguised Files",
                "No folders contained disguised files.",
            )
        else:
            ordered = folders.sort_values(
                ["disguised_files", "disguise_rate_pct"], ascending=[True, True]
            )
            bars = ax.barh(
                ordered["folder_label"],
                ordered["disguised_files"],
                color=PALETTE["blue"],
                edgecolor=PALETTE["navy"],
                height=0.58,
            )
            ax.set_title(
                "Folders with the Most Disguised Files",
                fontsize=14,
                pad=12,
                color=PALETTE["navy"],
            )
            ax.set_xlabel("Disguised File Count", fontsize=11)
            ax.set_ylabel("Folder", fontsize=11)
            max_val = int(ordered["disguised_files"].max())
            ax.set_xlim(0, max_val * 1.32 + 0.5)
            ax.xaxis.set_major_locator(MaxNLocator(integer=True))
            ax.xaxis.grid(True, alpha=0.7)
            ax.yaxis.grid(False)

            for bar, (_, row) in zip(bars, ordered.iterrows()):
                ax.text(
                    bar.get_width() + max(0.1, max_val * 0.02),
                    bar.get_y() + bar.get_height() / 2,
                    f"{int(row['disguised_files'])} / {int(row['total_files'])} ({row['disguise_rate_pct']:.1f}%)",
                    va="center",
                    ha="left",
                    fontsize=9.5,
                    fontweight="bold",
                    color="#1E293B",
                )

        plt.tight_layout()
        fig.savefig(dest, dpi=160, bbox_inches="tight")
        plt.close(fig)
        return dest.resolve()


def generate_all_charts(
    summary: AnalysisSummary,
    output_dir: str | Path,
) -> dict[str, Path]:
    """Generate all forensic PNG charts in output_dir and return a name->Path mapping."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    return {
        "mismatch_bar_chart": plot_mismatch_bar_chart(
            summary, out / "mismatch_bar_chart.png"
        ),
        "real_vs_claimed_chart": plot_real_vs_claimed_chart(
            summary, out / "real_vs_claimed_comparison.png"
        ),
        "file_type_pie_chart": plot_file_type_pie_chart(
            summary, out / "file_type_pie_chart.png"
        ),
        "top_folders_chart": plot_top_folders_chart(
            summary, out / "top_disguised_folders.png"
        ),
    }


def _df_to_markdown_table(df: pd.DataFrame, headers: Iterable[str] | None = None) -> str:
    """Format a DataFrame as a clean GitHub-flavored Markdown table without extra deps."""
    if df.empty:
        return "_No records._"

    cols = list(headers) if headers is not None else [str(c) for c in df.columns]
    lines = [
        "| " + " | ".join(cols) + " |",
        "| " + " | ".join("---" for _ in cols) + " |",
    ]
    for _, row in df.iterrows():
        cells = [str(val).replace("|", "\\|").replace("\n", " ") for val in row.tolist()]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def render_forensic_report_markdown(
    summary: AnalysisSummary,
    target_scanned: str = "",
    chart_paths: dict[str, Path] | None = None,
    csv_paths: dict[str, Path] | None = None,
) -> str:
    """Build the Markdown string for the comprehensive forensic investigation report."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines: list[str] = [
        "# FileSign Digital Forensics Investigation Report",
        "",
        f"- **Generated:** {now_utc}",
        f"- **Target Scanned:** `{target_scanned or 'In-Memory / CSV Dataset'}`",
        "- **Verification Method:** Binary magic-byte inspection (`config/signatures.json`)",
        "",
        "## 1. Executive Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Total Files Inspected | {summary.total_files} |",
        f"| Verified Authentic Matches | {summary.matched_files} |",
        f"| **Disguised / Mismatched Files** | **{summary.mismatched_files} ({summary.mismatch_rate_pct:.2f}%)** |",
        f"| Unknown Signatures | {summary.unknown_files} |",
        f"| Empty Files (0 bytes) | {summary.empty_files} |",
        f"| Unreadable / Locked Files | {summary.unreadable_files} |",
        f"| Total Data Volume | {_format_bytes(summary.total_bytes)} |",
        f"| Disguised Data Volume | {_format_bytes(summary.mismatched_bytes)} |",
        "",
    ]

    if not summary.risk_breakdown.empty:
        lines.extend(
            [
                "## 2. Disguised File Risk Breakdown",
                "",
                _df_to_markdown_table(
                    summary.risk_breakdown, ["Risk Severity", "Disguised File Count"]
                ),
                "",
            ]
        )

    lines.extend(
        [
            "## 3. Disguise Pattern Analysis",
            "",
            "### 3.1 Mismatches by Claimed Type (Cover Extensions Used)",
            "",
            _df_to_markdown_table(
                summary.mismatches_by_claimed_type,
                ["Claimed Type", "Disguised Files", "Share (%)"],
            ),
            "",
            "### 3.2 Mismatches by True Detected Type (Hidden Content)",
            "",
            _df_to_markdown_table(
                summary.mismatches_by_real_type,
                ["True Detected Type", "Disguised Files", "Share (%)"],
            ),
            "",
            "### 3.3 Top Disguise Transformations (Real -> Claimed)",
            "",
            _df_to_markdown_table(
                summary.disguise_pairs,
                ["True Type", "Claimed As", "Count", "Highest Risk", "Share (%)"],
            ),
            "",
            "### 3.4 Folders with Most Disguised Files",
            "",
            _df_to_markdown_table(
                summary.top_folders[["folder_label", "total_files", "disguised_files", "disguise_rate_pct"]]
                if not summary.top_folders.empty
                else summary.top_folders,
                ["Folder", "Total Files", "Disguised Files", "Disguise Rate (%)"],
            ),
            "",
            "### 3.5 Real vs Claimed Type Comparison",
            "",
            _df_to_markdown_table(
                summary.real_vs_claimed_comparison,
                ["File Type", "Claimed Count", "True Detected Count", "Net Difference"],
            ),
            "",
        ]
    )

    lines.extend(["## 4. Detailed Evidence Log — Disguised Files", ""])
    if summary.df_mismatches.empty:
        lines.append("_No disguised or mismatched files were found during this scan._")
    else:
        evidence_cols = [
            "file_name",
            "folder_label",
            "claimed_extension",
            "claimed_type",
            "detected_type",
            "matched_signature",
            "risk_level",
            "file_size",
            "header_hex",
        ]
        ev_df = summary.df_mismatches[evidence_cols].copy()
        ev_df["file_size"] = ev_df["file_size"].map(_format_bytes)
        lines.append(
            _df_to_markdown_table(
                ev_df,
                [
                    "File Name",
                    "Folder",
                    "Extension",
                    "Claimed Type",
                    "True Type",
                    "Matched Signature",
                    "Risk",
                    "Size",
                    "Leading Hex Bytes",
                ],
            )
        )
    lines.append("")

    anomalies = summary.df_all[
        summary.df_all["status"].isin(["EMPTY", "UNREADABLE", "UNKNOWN"])
    ]
    lines.extend(["## 5. Edge Cases & Acquisition Anomalies", ""])
    if anomalies.empty:
        lines.append("_All scanned files were readable, non-empty, and matched known signatures._")
    else:
        anom_df = anomalies[
            ["file_name", "folder_label", "status", "file_size", "notes"]
        ].copy()
        anom_df["file_size"] = anom_df["file_size"].map(_format_bytes)
        lines.append(
            _df_to_markdown_table(
                anom_df, ["File Name", "Folder", "Status", "Size", "Forensic Notes"]
            )
        )
    lines.append("")

    if chart_paths or csv_paths:
        lines.extend(["## 6. Generated Output Artifacts", ""])
        if csv_paths:
            for label, cpath in csv_paths.items():
                lines.append(f"- **{label}:** `{cpath.name}`")
        if chart_paths:
            for label, ppath in chart_paths.items():
                lines.append(f"- **{label}:** `{ppath.name}`")
                lines.append("")
                lines.append(f"![{label}]({ppath.name})")
                lines.append("")
        lines.append("")

    return "\n".join(lines)


def generate_forensic_report(
    summary: AnalysisSummary,
    output_path: str | Path,
    target_scanned: str = "",
    chart_paths: dict[str, Path] | None = None,
    csv_paths: dict[str, Path] | None = None,
) -> Path:
    """Generate a comprehensive Markdown forensic investigation report."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    markdown_text = render_forensic_report_markdown(
        summary=summary,
        target_scanned=target_scanned,
        chart_paths=chart_paths,
        csv_paths=csv_paths,
    )
    dest.write_text(markdown_text, encoding="utf-8")
    return dest.resolve()
