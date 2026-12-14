"""Embedded interactive high-DPI Matplotlib forensic chart widgets for PySide6."""

from __future__ import annotations

from pathlib import Path

from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from matplotlib.figure import Figure
from matplotlib.ticker import MaxNLocator
import numpy as np
import pandas as pd
from PySide6.QtWidgets import QSizePolicy, QVBoxLayout, QWidget

from src.analyzer import AnalysisSummary
from src.gui.theme import DARK_THEME, ThemePalette


def _style_axis(ax, theme: ThemePalette) -> None:  # noqa: ANN001
    ax.set_facecolor(theme.chart_axes_bg)
    ax.tick_params(colors=theme.text_secondary, labelsize=8.5)
    ax.xaxis.label.set_color(theme.text_secondary)
    ax.yaxis.label.set_color(theme.text_secondary)
    ax.title.set_color(theme.chart_text)
    for spine_name, spine in ax.spines.items():
        if spine_name in ("top", "right"):
            spine.set_visible(False)
        else:
            spine.set_color(theme.border)
            spine.set_linewidth(0.8)
    ax.grid(True, linestyle="--", linewidth=0.65, color=theme.chart_grid, alpha=0.8)
    ax.set_axisbelow(True)


def _draw_empty(ax, title: str, message: str, theme: ThemePalette) -> None:  # noqa: ANN001
    ax.set_facecolor(theme.chart_axes_bg)
    ax.set_title(title, fontsize=10.5, fontweight="bold", color=theme.chart_text, pad=10)
    ax.text(
        0.5,
        0.5,
        message,
        ha="center",
        va="center",
        fontsize=9.5,
        color=theme.text_secondary,
        transform=ax.transAxes,
        bbox=dict(
            boxstyle="round,pad=0.6",
            facecolor=theme.bg_elevated,
            edgecolor=theme.border,
        ),
    )
    ax.set_xticks([])
    ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_visible(False)


class ForensicChartCanvas(QWidget):
    """Theme-aware embedded Matplotlib canvas for live forensic visualizations."""

    def __init__(self, chart_kind: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._chart_kind = chart_kind
        self._summary: AnalysisSummary | None = None
        self._theme: ThemePalette = DARK_THEME

        self._figure = Figure(figsize=(8, 4.6), dpi=105, constrained_layout=True)
        self._canvas = FigureCanvasQTAgg(self._figure)
        self._canvas.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self._canvas)

        self._render()

    def set_summary(self, summary: AnalysisSummary | None) -> None:
        self._summary = summary
        self._render()

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        self._render()

    def save_png(self, dest: str | Path) -> Path:
        out = Path(dest)
        out.parent.mkdir(parents=True, exist_ok=True)
        self._figure.savefig(out, dpi=180, facecolor=self._figure.get_facecolor(), bbox_inches="tight")
        return out.resolve()

    def _render(self) -> None:
        self._figure.clear()
        self._figure.patch.set_facecolor(self._theme.chart_bg)
        layout_engine = self._figure.get_layout_engine()
        if layout_engine is not None:
            layout_engine.set(w_pad=0.08, h_pad=0.08, wspace=0.12, hspace=0.10)

        if self._chart_kind == "mismatch_breakdown":
            self._render_mismatch_breakdown()
        elif self._chart_kind == "real_vs_claimed":
            self._render_real_vs_claimed()
        elif self._chart_kind == "file_type_donut":
            self._render_file_type_donut()
        elif self._chart_kind == "top_folders":
            self._render_top_folders()

        self._canvas.draw_idle()

    def _render_mismatch_breakdown(self) -> None:
        t = self._theme
        axes = self._figure.subplots(1, 2)
        ax_left, ax_right = axes[0], axes[1]

        if self._summary is None or self._summary.mismatches_by_claimed_type.empty:
            _draw_empty(ax_left, "Claimed Cover Types", "Scan a folder to analyze cover extensions.", t)
            _draw_empty(ax_right, "True Hidden Payloads", "No disguised files detected yet.", t)
            return

        by_claimed = self._summary.mismatches_by_claimed_type.head(10).sort_values("mismatch_count", ascending=True)
        _style_axis(ax_left, t)
        ax_left.yaxis.grid(False)
        bars_l = ax_left.barh(
            by_claimed["claimed_type"],
            by_claimed["mismatch_count"],
            color="#F59E0B",
            edgecolor="none",
            height=0.58,
            alpha=0.92,
        )
        ax_left.set_title("Claimed Cover Types", fontsize=10, fontweight="bold", pad=8)
        ax_left.set_xlabel("Disguised Files", fontsize=8.5)
        max_l = max(int(by_claimed["mismatch_count"].max()), 1)
        ax_left.set_xlim(0, max_l * 1.48 + 0.4)
        ax_left.xaxis.set_major_locator(MaxNLocator(integer=True))
        for bar, (_, row) in zip(bars_l, by_claimed.iterrows()):
            ax_left.text(
                bar.get_width() + max(0.08, max_l * 0.03),
                bar.get_y() + bar.get_height() / 2,
                f"{int(row['mismatch_count'])} ({row['percentage']:.0f}%)",
                va="center",
                ha="left",
                fontsize=8,
                fontweight="bold",
                color=t.chart_text,
            )

        by_real = self._summary.mismatches_by_real_type.head(10).sort_values("mismatch_count", ascending=True)
        _style_axis(ax_right, t)
        ax_right.yaxis.grid(False)
        bars_r = ax_right.barh(
            by_real["detected_type"],
            by_real["mismatch_count"],
            color="#F43F5E",
            edgecolor="none",
            height=0.58,
            alpha=0.92,
        )
        ax_right.set_title("True Hidden Payloads", fontsize=10, fontweight="bold", pad=8)
        ax_right.set_xlabel("Disguised Files", fontsize=8.5)
        max_r = max(int(by_real["mismatch_count"].max()), 1)
        ax_right.set_xlim(0, max_r * 1.48 + 0.4)
        ax_right.xaxis.set_major_locator(MaxNLocator(integer=True))
        for bar, (_, row) in zip(bars_r, by_real.iterrows()):
            ax_right.text(
                bar.get_width() + max(0.08, max_r * 0.03),
                bar.get_y() + bar.get_height() / 2,
                f"{int(row['mismatch_count'])} ({row['percentage']:.0f}%)",
                va="center",
                ha="left",
                fontsize=8,
                fontweight="bold",
                color=t.chart_text,
            )

    def _render_real_vs_claimed(self) -> None:
        t = self._theme
        ax = self._figure.subplots()

        if self._summary is None or self._summary.real_vs_claimed_comparison.empty:
            _draw_empty(ax, "Real vs Claimed File Types", "Scan a folder to compare claimed vs true types.", t)
            return

        comp = self._summary.real_vs_claimed_comparison.head(12)
        _style_axis(ax, t)
        ax.xaxis.grid(False)

        x = np.arange(len(comp))
        width = 0.36
        bars_c = ax.bar(
            x - width / 2,
            comp["claimed_count"],
            width,
            label="Claimed (Extension)",
            color="#F59E0B",
            alpha=0.92,
        )
        bars_r = ax.bar(
            x + width / 2,
            comp["real_count"],
            width,
            label="True (Magic Bytes)",
            color="#10B981",
            alpha=0.92,
        )
        ax.set_title("Real vs Claimed File Types", fontsize=10.5, fontweight="bold", pad=10)
        ax.set_ylabel("File Count", fontsize=8.8)
        ax.set_xticks(x)
        ax.set_xticklabels(comp["file_type"], rotation=28, ha="right", fontsize=8.2)
        max_y = max(int(comp["claimed_count"].max()), int(comp["real_count"].max()), 1)
        ax.set_ylim(0, max_y * 1.24 + 0.4)
        ax.yaxis.set_major_locator(MaxNLocator(integer=True))

        legend = ax.legend(
            frameon=True,
            facecolor=t.bg_card_alt,
            edgecolor=t.border,
            fontsize=8.2,
            labelcolor=t.chart_text,
        )
        legend.get_frame().set_linewidth(0.8)

        for bars, col in ((bars_c, "#FBBF24" if t.is_dark else "#B45309"), (bars_r, "#34D399" if t.is_dark else "#047857")):
            for bar in bars:
                val = int(bar.get_height())
                if val > 0:
                    ax.text(
                        bar.get_x() + bar.get_width() / 2,
                        val + max(0.06, max_y * 0.02),
                        str(val),
                        ha="center",
                        va="bottom",
                        fontsize=7.8,
                        fontweight="bold",
                        color=col,
                    )

    def _render_file_type_donut(self) -> None:
        t = self._theme
        ax = self._figure.subplots()

        if self._summary is None or self._summary.detected_type_distribution.empty:
            _draw_empty(ax, "True File Type Composition", "Scan a folder to inspect binary type breakdown.", t)
            return

        dist = self._summary.detected_type_distribution.copy()
        if len(dist) > 8:
            top = dist.iloc[:7].copy()
            tail = dist.iloc[7:]
            other_cnt = int(tail["file_count"].sum())
            other_pct = round(other_cnt / max(self._summary.total_files, 1) * 100.0, 2)
            dist_plot = pd.concat(
                [
                    top,
                    pd.DataFrame(
                        [{"detected_type": f"OTHER ({len(tail)})", "file_count": other_cnt, "percentage": other_pct}]
                    ),
                ],
                ignore_index=True,
            )
        else:
            dist_plot = dist

        colors = [
            "#38BDF8",
            "#10B981",
            "#F43F5E",
            "#F59E0B",
            "#818CF8",
            "#06B6D4",
            "#A855F7",
            "#FB7185",
            "#64748B",
        ][: len(dist_plot)]

        ax.set_facecolor(t.chart_bg)
        ax.set_aspect("equal")
        wedges, _, autotexts = ax.pie(
            dist_plot["file_count"],
            labels=None,
            autopct=lambda pct: f"{pct:.0f}%" if pct >= 6.0 else "",
            startangle=135,
            pctdistance=0.77,
            colors=colors,
            wedgeprops=dict(width=0.44, edgecolor=t.chart_bg, linewidth=2.0),
        )
        for txt in autotexts:
            txt.set_fontsize(8)
            txt.set_fontweight("bold")
            txt.set_color("#FFFFFF")

        ax.text(
            0,
            0.07,
            str(self._summary.total_files),
            ha="center",
            va="center",
            fontsize=18,
            fontweight="bold",
            color=t.chart_text,
        )
        ax.text(
            0,
            -0.17,
            "Total Files",
            ha="center",
            va="center",
            fontsize=8.5,
            color=t.text_secondary,
        )

        labels = [
            f"{row['detected_type']} ({int(row['file_count'])})"
            for _, row in dist_plot.iterrows()
        ]
        legend = ax.legend(
            wedges,
            labels,
            title="Detected Types",
            loc="center left",
            bbox_to_anchor=(1.02, 0.5),
            frameon=True,
            facecolor=t.bg_card_alt,
            edgecolor=t.border,
            fontsize=8,
            labelcolor=t.chart_text,
        )
        legend.get_title().set_color(t.text_secondary)
        legend.get_title().set_fontsize(8)
        ax.set_title("True File Type Composition", fontsize=10.5, fontweight="bold", color=t.chart_text, pad=8)

    def _render_top_folders(self) -> None:
        t = self._theme
        ax = self._figure.subplots()

        if self._summary is None or self._summary.top_folders.empty:
            _draw_empty(ax, "Top Disguised Folders", "No folders contain disguised files yet.", t)
            return

        ordered = self._summary.top_folders.head(8).sort_values(
            ["disguised_files", "disguise_rate_pct"], ascending=[True, True]
        )
        _style_axis(ax, t)
        ax.yaxis.grid(False)

        short_labels = [
            lbl if len(lbl) <= 18 else "…" + lbl[-17:]
            for lbl in ordered["folder_label"].astype(str)
        ]
        bars = ax.barh(
            short_labels,
            ordered["disguised_files"],
            color="#38BDF8",
            edgecolor="none",
            height=0.55,
            alpha=0.92,
        )
        ax.set_title("Folders Ranked by Disguised Files", fontsize=10.5, fontweight="bold", pad=10)
        ax.set_xlabel("Disguised Files", fontsize=8.8)
        max_v = max(int(ordered["disguised_files"].max()), 1)
        ax.set_xlim(0, max_v * 1.48 + 0.4)
        ax.xaxis.set_major_locator(MaxNLocator(integer=True))

        for bar, (_, row) in zip(bars, ordered.iterrows()):
            ax.text(
                bar.get_width() + max(0.08, max_v * 0.03),
                bar.get_y() + bar.get_height() / 2,
                f"{int(row['disguised_files'])} / {int(row['total_files'])} ({row['disguise_rate_pct']:.1f}%)",
                va="center",
                ha="left",
                fontsize=8.2,
                fontweight="bold",
                color=t.chart_text,
            )
