"""Workspace views for the FileSign desktop GUI."""

from __future__ import annotations

import hashlib
import html
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Sequence

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from src.analyzer import AnalysisSummary
from src.file_handler import ScanResult, SignatureDatabase
from src.gui.charts import ForensicChartCanvas
from src.gui.icons import make_icon
from src.gui.theme import DARK_THEME, ThemePalette, risk_colors, status_colors
from src.gui.widgets import (
    BadgeDelegate,
    FileDropZone,
    HexDumpViewer,
    KpiCard,
    SeverityBarWidget,
    format_bytes,
)
from src.visualizer import render_forensic_report_markdown


RISK_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


class _NumericTableItem(QTableWidgetItem):
    """Table item sorting numerically by stored UserRole value instead of display text."""

    def __lt__(self, other: QTableWidgetItem) -> bool:
        a = self.data(Qt.ItemDataRole.UserRole)
        b = other.data(Qt.ItemDataRole.UserRole)
        if a is not None and b is not None:
            return a < b
        return super().__lt__(other)


def reveal_in_file_manager(path_str: str) -> bool:
    """Open Windows Explorer / Finder / file manager highlighting the target file or folder."""
    target = Path(path_str)
    if not target.exists():
        if target.parent.exists():
            target = target.parent
        else:
            return False
    try:
        if sys.platform == "win32":
            if target.is_file():
                subprocess.Popen(["explorer", "/select,", str(target)])
            else:
                os.startfile(str(target))  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            args = ["open", "-R", str(target)] if target.is_file() else ["open", str(target)]
            subprocess.Popen(args)
        else:
            folder = str(target.parent if target.is_file() else target)
            subprocess.Popen(["xdg-open", folder])
        return True
    except OSError:
        return False


def _compute_sha256(file_path: Path, max_mb: int = 64) -> str:
    """Compute SHA-256 digest safely for single-file forensic inspection."""
    try:
        if not file_path.is_file():
            return "Unavailable"
        size = file_path.stat().st_size
        if size > max_mb * 1024 * 1024:
            return f"Skipped (> {max_mb} MB)"
        h = hashlib.sha256()
        with file_path.open("rb") as fh:
            while chunk := fh.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return "Unavailable (locked)"


def _markdown_to_styled_html(markdown_text: str, theme: ThemePalette) -> str:
    """Convert FileSign's GFM Markdown report to cleanly styled executive HTML."""
    lines = markdown_text.splitlines()
    out: list[str] = []
    in_list = False
    in_table = False
    is_header_row = False

    def _inline(text: str) -> str:
        escaped = html.escape(text)
        escaped = re.sub(
            r"`([^`]+)`",
            rf"<code style='background:{theme.bg_elevated}; color:{theme.accent}; "
            rf"padding:2px 6px; border-radius:4px; font-family:Consolas,monospace; font-size:12px;'>\1</code>",
            escaped,
        )
        escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
        escaped = re.sub(r"_([^_]+)_", rf"<em style='color:{theme.text_secondary};'>\1</em>", escaped)
        return escaped

    def _close_blocks() -> None:
        nonlocal in_list, in_table
        if in_list:
            out.append("</ul>")
            in_list = False
        if in_table:
            out.append("</tbody></table>")
            in_table = False

    for line in lines:
        stripped = line.strip()

        if not stripped:
            _close_blocks()
            continue

        # Skip markdown image links inside text browser (charts have dedicated Analytics view)
        if stripped.startswith("!["):
            continue

        if stripped.startswith("# "):
            _close_blocks()
            out.append(
                f"<h1 style='color:{theme.text_primary}; font-size:21px; margin:0 0 12px 0; "
                f"padding-bottom:8px; border-bottom:2px solid {theme.accent};'>"
                f"{_inline(stripped[2:])}</h1>"
            )
        elif stripped.startswith("## "):
            _close_blocks()
            out.append(
                f"<h2 style='color:{theme.accent}; font-size:15.5px; margin:20px 0 8px 0; "
                f"padding-bottom:4px; border-bottom:1px solid {theme.border};'>"
                f"{_inline(stripped[3:])}</h2>"
            )
        elif stripped.startswith("### "):
            _close_blocks()
            out.append(
                f"<h3 style='color:{theme.text_primary}; font-size:13.5px; margin:14px 0 6px 0;'>"
                f"{_inline(stripped[4:])}</h3>"
            )
        elif stripped.startswith("- "):
            if in_table:
                out.append("</tbody></table>")
                in_table = False
            if not in_list:
                out.append("<ul style='margin:4px 0 10px 18px; padding:0;'>")
                in_list = True
            out.append(f"<li style='margin:3px 0;'>{_inline(stripped[2:])}</li>")
        elif stripped.startswith("|") and stripped.endswith("|"):
            if in_list:
                out.append("</ul>")
                in_list = False
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            # Separator line | --- | --- |
            if all(set(c) <= {"-", ":"} and c for c in cells):
                continue
            if not in_table:
                out.append(
                    f"<table cellspacing='0' cellpadding='7' width='100%' "
                    f"style='border-collapse:collapse; margin:8px 0 14px 0; "
                    f"border:1px solid {theme.border}; font-size:12.5px;'>"
                )
                out.append(
                    f"<thead><tr style='background:{theme.bg_card_alt}; color:{theme.text_secondary};'>"
                )
                for cell in cells:
                    out.append(
                        f"<th align='left' style='border-bottom:1px solid {theme.border}; "
                        f"padding:8px 10px; font-weight:700;'>{_inline(cell)}</th>"
                    )
                out.append("</tr></thead><tbody>")
                in_table = True
                is_header_row = True
            else:
                row_bg = theme.bg_card if is_header_row else theme.table_alt
                is_header_row = not is_header_row
                out.append(f"<tr style='background:{row_bg};'>")
                for cell in cells:
                    out.append(
                        f"<td style='border-bottom:1px solid {theme.border_subtle}; "
                        f"padding:7px 10px; color:{theme.text_primary};'>{_inline(cell)}</td>"
                    )
                out.append("</tr>")
        else:
            _close_blocks()
            out.append(f"<p style='margin:6px 0; color:{theme.text_secondary};'>{_inline(stripped)}</p>")

    _close_blocks()
    return (
        f"<div style='font-family:\"Segoe UI\",sans-serif; color:{theme.text_primary}; "
        f"line-height:1.55;'>" + "\n".join(out) + "</div>"
    )


# ---------------------------------------------------------------------------
# 1. Dashboard View
# ---------------------------------------------------------------------------


class DashboardView(QWidget):
    """Executive overview with KPI cards, severity bar, insights, and quick-start drop zone."""

    request_scan_sample = Signal()
    request_browse_folder = Signal()
    request_load_csv = Signal()
    request_open_evidence = Signal(str)  # optional filter: "MISMATCH" or ""
    request_inspect_file = Signal(object)  # ScanResult
    path_dropped = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._theme = DARK_THEME
        self._summary: AnalysisSummary | None = None
        self._results: list[ScanResult] = []
        self._target_label = ""

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)

        container = QWidget()
        self._root = QVBoxLayout(container)
        self._root.setContentsMargins(24, 20, 24, 24)
        self._root.setSpacing(18)
        scroll.setWidget(container)

        # Page header
        hdr = QHBoxLayout()
        hdr_text = QVBoxLayout()
        hdr_text.setSpacing(2)
        title = QLabel("Forensic Command Dashboard")
        title.setObjectName("PageTitle")
        self._subtitle = QLabel("Real-time binary signature intelligence and disguised file telemetry.")
        self._subtitle.setObjectName("PageSubtitle")
        hdr_text.addWidget(title)
        hdr_text.addWidget(self._subtitle)
        hdr.addLayout(hdr_text, 1)

        self._load_csv_btn = QPushButton("Load Saved CSV")
        self._load_csv_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._load_csv_btn.clicked.connect(self.request_load_csv.emit)
        self._sample_btn = QPushButton("Generate && Scan Sample")
        self._sample_btn.setObjectName("PrimaryButton")
        self._sample_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._sample_btn.clicked.connect(self.request_scan_sample.emit)
        hdr.addWidget(self._load_csv_btn)
        hdr.addWidget(self._sample_btn)
        self._root.addLayout(hdr)

        # KPI Cards Grid (4 columns)
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(14)
        self._kpi_total = KpiCard("TOTAL FILES SCANNED", "folder", "#38BDF8")
        self._kpi_disguised = KpiCard("DISGUISED THREATS", "alert", "#F43F5E")
        self._kpi_verified = KpiCard("VERIFIED AUTHENTIC", "check", "#10B981")
        self._kpi_anomalies = KpiCard("ANOMALIES & EDGE CASES", "lab", "#F59E0B")
        for card in (self._kpi_total, self._kpi_disguised, self._kpi_verified, self._kpi_anomalies):
            kpi_row.addWidget(card)
        self._root.addLayout(kpi_row)

        # Welcome / Drop Zone (visible before first scan)
        self._drop_zone = FileDropZone(
            title="Drop a Folder or Suspect File to Begin Forensic Verification",
            subtitle=(
                "FileSign inspects raw binary magic numbers in read-only binary mode, compares them "
                "against 46+ file format signatures, and isolates disguised executables, archives, and databases."
            ),
            button_text="Select Evidence Folder",
            icon_name="upload",
        )
        self._drop_zone.clicked.connect(self.request_browse_folder.emit)
        self._drop_zone.path_dropped.connect(self.path_dropped.emit)
        self._root.addWidget(self._drop_zone)

        # Active Analytics Body (shown once scan results exist)
        self._active_panel = QWidget()
        active_layout = QVBoxLayout(self._active_panel)
        active_layout.setContentsMargins(0, 0, 0, 0)
        active_layout.setSpacing(16)

        # Severity Breakdown Card
        sev_card = QFrame()
        sev_card.setObjectName("Card")
        sev_layout = QVBoxLayout(sev_card)
        sev_layout.setContentsMargins(18, 16, 18, 14)
        sev_layout.setSpacing(10)

        sev_hdr = QHBoxLayout()
        sev_title = QLabel("Disguised Threat Severity Distribution")
        sev_title.setObjectName("CardTitle")
        self._volume_lbl = QLabel("Total Volume: —")
        self._volume_lbl.setObjectName("CardSubtitle")
        sev_hdr.addWidget(sev_title)
        sev_hdr.addStretch()
        sev_hdr.addWidget(self._volume_lbl)
        sev_layout.addLayout(sev_hdr)

        self._severity_bar = SeverityBarWidget()
        sev_layout.addWidget(self._severity_bar)
        active_layout.addWidget(sev_card)

        # Middle Insights Row: Top Disguised Folders | Top Disguise Transformations
        mid_row = QHBoxLayout()
        mid_row.setSpacing(14)

        self._folders_card = QFrame()
        self._folders_card.setObjectName("Card")
        folders_v = QVBoxLayout(self._folders_card)
        folders_v.setContentsMargins(18, 16, 18, 16)
        folders_v.setSpacing(10)
        f_title = QLabel("Top Disguised Folders")
        f_title.setObjectName("CardTitle")
        f_sub = QLabel("Directories ranked by concentration of extension-spoofed files")
        f_sub.setObjectName("CardSubtitle")
        folders_v.addWidget(f_title)
        folders_v.addWidget(f_sub)
        self._folders_list_layout = QVBoxLayout()
        self._folders_list_layout.setSpacing(10)
        folders_v.addLayout(self._folders_list_layout)
        folders_v.addStretch()

        self._pairs_card = QFrame()
        self._pairs_card.setObjectName("Card")
        pairs_v = QVBoxLayout(self._pairs_card)
        pairs_v.setContentsMargins(18, 16, 18, 16)
        pairs_v.setSpacing(10)
        p_title = QLabel("Top Disguise Transformations")
        p_title.setObjectName("CardTitle")
        p_sub = QLabel("Hidden true binary payload vs claimed cover extension")
        p_sub.setObjectName("CardSubtitle")
        pairs_v.addWidget(p_title)
        pairs_v.addWidget(p_sub)
        self._pairs_list_layout = QVBoxLayout()
        self._pairs_list_layout.setSpacing(8)
        pairs_v.addLayout(self._pairs_list_layout)
        pairs_v.addStretch()

        mid_row.addWidget(self._folders_card, 1)
        mid_row.addWidget(self._pairs_card, 1)
        active_layout.addLayout(mid_row)

        # Priority Findings Preview Card
        findings_card = QFrame()
        findings_card.setObjectName("Card")
        fnd_v = QVBoxLayout(findings_card)
        fnd_v.setContentsMargins(18, 16, 18, 16)
        fnd_v.setSpacing(12)

        fnd_hdr = QHBoxLayout()
        fnd_title_box = QVBoxLayout()
        fnd_title_box.setSpacing(2)
        fnd_title = QLabel("High-Priority Disguised Evidence")
        fnd_title.setObjectName("CardTitle")
        fnd_sub = QLabel("Double-click any item to open its full binary Hex & ASCII dissection")
        fnd_sub.setObjectName("CardSubtitle")
        fnd_title_box.addWidget(fnd_title)
        fnd_title_box.addWidget(fnd_sub)

        self._view_all_btn = QPushButton("Open Full Evidence Explorer →")
        self._view_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._view_all_btn.clicked.connect(lambda: self.request_open_evidence.emit("MISMATCH"))

        fnd_hdr.addLayout(fnd_title_box, 1)
        fnd_hdr.addWidget(self._view_all_btn)
        fnd_v.addLayout(fnd_hdr)

        self._priority_table = QTableWidget(0, 6)
        self._priority_table.setHorizontalHeaderLabels(
            ["File Name", "Claimed", "True Type", "Risk", "Matched Signature", "Size"]
        )
        self._priority_table.setAlternatingRowColors(True)
        self._priority_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._priority_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._priority_table.verticalHeader().setVisible(False)
        self._priority_table.setShowGrid(False)
        self._priority_table.setMinimumHeight(230)
        self._priority_table.setMaximumHeight(320)
        hh = self._priority_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self._priority_table.setColumnWidth(3, 98)

        self._risk_delegate = BadgeDelegate("risk", self._priority_table)
        self._priority_table.setItemDelegateForColumn(3, self._risk_delegate)
        self._priority_table.cellDoubleClicked.connect(self._on_priority_double_click)
        fnd_v.addWidget(self._priority_table)

        active_layout.addWidget(findings_card)
        self._active_panel.setVisible(False)
        self._root.addWidget(self._active_panel)
        self._root.addStretch()

        self._priority_records: list[ScanResult] = []
        self.set_theme(DARK_THEME)

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        for card in (self._kpi_total, self._kpi_disguised, self._kpi_verified, self._kpi_anomalies):
            card.set_theme(theme)
        self._drop_zone.set_theme(theme)
        self._severity_bar.set_theme(theme)
        self._risk_delegate.set_theme(theme)
        self._load_csv_btn.setIcon(make_icon("folder", theme.text_secondary, 16))
        self._sample_btn.setIcon(make_icon("sparkles", "#FFFFFF", 16))
        if self._summary is not None:
            self.update_data(self._results, self._summary, self._target_label)

    def update_data(
        self, results: Sequence[ScanResult], summary: AnalysisSummary, target_label: str
    ) -> None:
        self._results = list(results)
        self._summary = summary
        self._target_label = target_label
        t = self._theme

        self._drop_zone.setVisible(summary.total_files == 0)
        self._active_panel.setVisible(summary.total_files > 0)

        short_target = target_label if len(target_label) <= 78 else "..." + target_label[-75:]
        self._subtitle.setText(f"Active Investigation Target: {short_target}")

        self._kpi_total.set_data(
            str(summary.total_files),
            f"{format_bytes(summary.total_bytes)} total evidence volume",
        )
        self._kpi_disguised.set_data(
            str(summary.mismatched_files),
            f"{summary.mismatch_rate_pct:.1f}% mismatch rate · {format_bytes(summary.mismatched_bytes)}",
            value_color=t.danger if summary.mismatched_files > 0 else t.success,
        )
        match_pct = (summary.matched_files / summary.total_files * 100.0) if summary.total_files else 0.0
        self._kpi_verified.set_data(
            str(summary.matched_files),
            f"{match_pct:.1f}% verified authentic magic signatures",
            value_color=t.success,
        )
        anomalies_count = summary.unknown_files + summary.empty_files + summary.unreadable_files
        self._kpi_anomalies.set_data(
            str(anomalies_count),
            f"{summary.unknown_files} unknown · {summary.empty_files} empty · {summary.unreadable_files} locked",
            value_color=t.warning if anomalies_count > 0 else t.text_primary,
        )

        # Severity breakdown
        sev_counts: dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        if not summary.risk_breakdown.empty:
            for _, row in summary.risk_breakdown.iterrows():
                sev_counts[str(row["risk_level"])] = int(row["count"])
        self._severity_bar.set_counts(sev_counts)
        self._volume_lbl.setText(
            f"Disguised Volume: {format_bytes(summary.mismatched_bytes)} of {format_bytes(summary.total_bytes)}"
        )

        # Rebuild Top Disguised Folders list
        self._clear_layout(self._folders_list_layout)
        if summary.top_folders.empty:
            lbl = QLabel("All scanned folders are clean — zero disguised files detected.")
            lbl.setObjectName("CardSubtitle")
            self._folders_list_layout.addWidget(lbl)
        else:
            for _, row in summary.top_folders.head(5).iterrows():
                item_box = QVBoxLayout()
                item_box.setSpacing(4)
                top = QHBoxLayout()
                name_lbl = QLabel(str(row["folder_label"]))
                name_lbl.setStyleSheet(f"font-weight: 700; color: {t.text_primary}; font-size: 12.5px;")
                stat_lbl = QLabel(
                    f"{int(row['disguised_files'])} / {int(row['total_files'])} disguised ({row['disguise_rate_pct']:.1f}%)"
                )
                stat_lbl.setStyleSheet(f"color: {t.text_secondary}; font-size: 11.5px; font-weight: 600;")
                top.addWidget(name_lbl)
                top.addStretch()
                top.addWidget(stat_lbl)

                bar = QProgressBar()
                bar.setRange(0, 100)
                bar.setValue(int(round(float(row["disguise_rate_pct"]))))
                bar.setTextVisible(False)
                bar.setFixedHeight(7)
                item_box.addLayout(top)
                item_box.addWidget(bar)
                self._folders_list_layout.addLayout(item_box)

        # Rebuild Top Disguise Transformations list
        self._clear_layout(self._pairs_list_layout)
        if summary.disguise_pairs.empty:
            lbl = QLabel("No extension spoofing patterns observed.")
            lbl.setObjectName("CardSubtitle")
            self._pairs_list_layout.addWidget(lbl)
        else:
            for _, row in summary.disguise_pairs.head(6).iterrows():
                chip_row = QFrame()
                chip_row.setObjectName("SubCard")
                hl = QHBoxLayout(chip_row)
                hl.setContentsMargins(12, 7, 12, 7)
                hl.setSpacing(8)

                true_type = str(row["detected_type"])
                claimed_type = str(row["claimed_type"])
                risk = str(row["highest_risk"])
                cnt = int(row["count"])
                fg, bg, bdr = risk_colors(risk, t)

                desc_lbl = QLabel(
                    f"<span style='color:{t.danger}; font-weight:800;'>{html.escape(true_type)}</span>"
                    f" <span style='color:{t.text_muted};'>disguised as</span> "
                    f"<span style='color:{t.warning}; font-weight:700;'>{html.escape(claimed_type)}</span>"
                )
                risk_pill = QLabel(risk)
                risk_pill.setStyleSheet(
                    f"background:{bg}; color:{fg}; border:1px solid {bdr}; "
                    f"border-radius:9px; padding:1px 8px; font-size:10.5px; font-weight:700;"
                )
                cnt_lbl = QLabel(f"{cnt} file{'s' if cnt != 1 else ''}")
                cnt_lbl.setStyleSheet(f"color:{t.text_secondary}; font-weight:700; font-size:12px;")

                hl.addWidget(desc_lbl, 1)
                hl.addWidget(risk_pill)
                hl.addWidget(cnt_lbl)
                self._pairs_list_layout.addWidget(chip_row)

        # Priority table (sorted by risk rank then name)
        mismatches = [r for r in self._results if r.is_mismatch]
        mismatches.sort(key=lambda r: (RISK_ORDER.get(r.risk_level, 9), r.file_name.lower()))
        self._priority_records = mismatches[:8]
        self._priority_table.setRowCount(len(self._priority_records))
        for row_idx, rec in enumerate(self._priority_records):
            self._priority_table.setRowHeight(row_idx, 38)
            name_item = QTableWidgetItem(rec.file_name)
            name_item.setFont(QFont("Segoe UI", 9, QFont.Weight.DemiBold))
            claimed_item = QTableWidgetItem(f"{rec.claimed_type} ({rec.claimed_extension})")
            claimed_item.setForeground(QColor(t.warning))
            real_item = QTableWidgetItem(rec.detected_type)
            real_item.setForeground(QColor(t.danger))
            real_item.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
            risk_item = QTableWidgetItem(rec.risk_level)
            sig_item = QTableWidgetItem(rec.matched_signature or "—")
            sig_item.setFont(QFont("Consolas", 9))
            size_item = QTableWidgetItem(format_bytes(rec.file_size))
            size_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            self._priority_table.setItem(row_idx, 0, name_item)
            self._priority_table.setItem(row_idx, 1, claimed_item)
            self._priority_table.setItem(row_idx, 2, real_item)
            self._priority_table.setItem(row_idx, 3, risk_item)
            self._priority_table.setItem(row_idx, 4, sig_item)
            self._priority_table.setItem(row_idx, 5, size_item)

    def _on_priority_double_click(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._priority_records):
            self.request_inspect_file.emit(self._priority_records[row])

    @staticmethod
    def _clear_layout(layout) -> None:  # noqa: ANN001
        while layout.count():
            item = layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
            elif item.layout() is not None:
                DashboardView._clear_layout(item.layout())


# ---------------------------------------------------------------------------
# 2. Evidence Explorer View
# ---------------------------------------------------------------------------


class EvidenceExplorerView(QWidget):
    """Filterable, sortable forensic evidence table paired with live binary Hex Inspector."""

    request_open_in_lab = Signal(str)
    request_load_csv = Signal()
    notify = Signal(str, str)

    def __init__(self, sig_db: SignatureDatabase, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._sig_db = sig_db
        self._theme = DARK_THEME
        self._all_results: list[ScanResult] = []
        self._filtered_results: list[ScanResult] = []
        self._selected_result: ScanResult | None = None
        self._status_filter = "ALL"

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)

        # Header
        hdr = QHBoxLayout()
        hdr_left = QVBoxLayout()
        hdr_left.setSpacing(2)
        title = QLabel("Forensic Evidence Explorer")
        title.setObjectName("PageTitle")
        self._count_lbl = QLabel("Run a folder scan or load a saved CSV to explore file signatures.")
        self._count_lbl.setObjectName("PageSubtitle")
        hdr_left.addWidget(title)
        hdr_left.addWidget(self._count_lbl)
        hdr.addLayout(hdr_left, 1)

        self._load_csv_btn = QPushButton("Import CSV")
        self._load_csv_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._load_csv_btn.clicked.connect(self.request_load_csv.emit)
        self._export_view_btn = QPushButton("Export Filtered CSV")
        self._export_view_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._export_view_btn.clicked.connect(self._export_filtered_csv)
        hdr.addWidget(self._load_csv_btn)
        hdr.addWidget(self._export_view_btn)
        root.addLayout(hdr)

        # Search + Filter Chips Bar
        filter_bar = QFrame()
        filter_bar.setObjectName("Card")
        fb_layout = QHBoxLayout(filter_bar)
        fb_layout.setContentsMargins(14, 10, 14, 10)
        fb_layout.setSpacing(10)

        self._search_edit = QLineEdit()
        self._search_edit.setPlaceholderText("Search filename, folder, claimed/true type, magic hex, or notes...")
        self._search_edit.setClearButtonEnabled(True)
        self._search_edit.textChanged.connect(self._apply_filters)
        fb_layout.addWidget(self._search_edit, 2)

        self._chip_group = QButtonGroup(self)
        self._chip_group.setExclusive(True)
        self._status_chips: dict[str, QPushButton] = {}
        for key, label in (
            ("ALL", "All"),
            ("MISMATCH", "Disguised"),
            ("MATCH", "Matched"),
            ("UNKNOWN", "Unknown"),
            ("EMPTY", "Empty"),
            ("UNREADABLE", "Locked"),
        ):
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setProperty("chip", True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            if key == "ALL":
                btn.setChecked(True)
            btn.clicked.connect(lambda _checked=False, k=key: self._set_status_filter(k))
            self._chip_group.addButton(btn)
            self._status_chips[key] = btn
            fb_layout.addWidget(btn)

        self._risk_combo = QComboBox()
        self._risk_combo.addItems(["All Risks", "Critical", "High", "Medium", "Low", "Info"])
        self._risk_combo.currentTextChanged.connect(self._apply_filters)
        self._risk_combo.setMinimumWidth(116)
        fb_layout.addWidget(self._risk_combo)
        root.addWidget(filter_bar)

        # Main Splitter: Evidence Table | Side Forensic Inspector
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setHandleWidth(10)

        # Table Panel
        self._table = QTableWidget(0, 8)
        self._table.setHorizontalHeaderLabels(
            ["File Name", "Folder", "Claimed", "True Type", "Status", "Risk", "Size", "Magic Signature"]
        )
        self._table.setAlternatingRowColors(True)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSortingEnabled(True)
        self._table.verticalHeader().setVisible(False)
        self._table.setShowGrid(False)

        hh = self._table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        self._table.setColumnWidth(0, 185)
        self._table.setColumnWidth(1, 130)
        self._table.setColumnWidth(4, 108)
        self._table.setColumnWidth(5, 94)

        self._status_delegate = BadgeDelegate("status", self._table)
        self._risk_delegate = BadgeDelegate("risk", self._table)
        self._table.setItemDelegateForColumn(4, self._status_delegate)
        self._table.setItemDelegateForColumn(5, self._risk_delegate)
        self._table.itemSelectionChanged.connect(self._on_row_selected)

        # Right Forensic Detail Inspector Card
        self._inspector = QFrame()
        self._inspector.setObjectName("InspectorCard")
        self._inspector.setMinimumWidth(365)
        ins_v = QVBoxLayout(self._inspector)
        ins_v.setContentsMargins(16, 16, 16, 16)
        ins_v.setSpacing(12)

        ins_hdr = QHBoxLayout()
        ins_title = QLabel("Forensic Inspector")
        ins_title.setObjectName("CardTitle")
        self._ins_status_badge = QLabel("IDLE")
        self._ins_risk_badge = QLabel("")
        self._ins_risk_badge.setVisible(False)
        ins_hdr.addWidget(ins_title)
        ins_hdr.addStretch()
        ins_hdr.addWidget(self._ins_status_badge)
        ins_hdr.addWidget(self._ins_risk_badge)
        ins_v.addLayout(ins_hdr)

        # Claimed -> True Identity Banner
        self._identity_banner = QFrame()
        self._identity_banner.setObjectName("SubCard")
        id_v = QVBoxLayout(self._identity_banner)
        id_v.setContentsMargins(12, 10, 12, 10)
        id_v.setSpacing(4)
        self._ins_filename = QLabel("No file selected")
        self._ins_filename.setStyleSheet("font-size: 14px; font-weight: 800;")
        self._ins_filename.setWordWrap(True)
        self._ins_comparison = QLabel("Click any row in the evidence table to dissect its header bytes.")
        self._ins_comparison.setWordWrap(True)
        self._ins_comparison.setObjectName("CardSubtitle")
        id_v.addWidget(self._ins_filename)
        id_v.addWidget(self._ins_comparison)
        ins_v.addWidget(self._identity_banner)

        # Metadata Grid
        meta_grid = QGridLayout()
        meta_grid.setVerticalSpacing(6)
        meta_grid.setHorizontalSpacing(10)
        self._meta_fields: dict[str, QLabel] = {}
        for idx, (key, label_text) in enumerate(
            (
                ("path", "Full Path"),
                ("size", "File Size"),
                ("sig", "Matched Sig"),
                ("desc", "True Format"),
                ("notes", "Verdict Notes"),
            )
        ):
            k_lbl = QLabel(label_text)
            k_lbl.setObjectName("KpiCaption")
            v_lbl = QLabel("—")
            v_lbl.setWordWrap(True)
            v_lbl.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Minimum)
            v_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            if key in ("path", "sig"):
                v_lbl.setObjectName("MonoLabel")
            meta_grid.addWidget(k_lbl, idx, 0, Qt.AlignmentFlag.AlignTop)
            meta_grid.addWidget(v_lbl, idx, 1)
            self._meta_fields[key] = v_lbl
        meta_grid.setColumnStretch(1, 1)
        ins_v.addLayout(meta_grid)

        # Hex Dump Viewer
        hex_lbl = QLabel("BINARY HEADER HEX & ASCII DUMP")
        hex_lbl.setObjectName("SidebarSectionLabel")
        ins_v.addWidget(hex_lbl)

        self._hex_viewer = HexDumpViewer()
        self._hex_viewer.clear_dump()
        ins_v.addWidget(self._hex_viewer, 1)

        # Inspector Actions
        act_row = QHBoxLayout()
        act_row.setSpacing(8)
        self._btn_open_lab = QPushButton("Deep Lab")
        self._btn_open_lab.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_open_lab.clicked.connect(self._open_selected_in_lab)
        self._btn_copy_hex = QPushButton("Copy Hex")
        self._btn_copy_hex.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_copy_hex.clicked.connect(self._copy_selected_hex)
        self._btn_reveal = QPushButton("Reveal")
        self._btn_reveal.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_reveal.clicked.connect(self._reveal_selected)
        for btn in (self._btn_open_lab, self._btn_copy_hex, self._btn_reveal):
            btn.setEnabled(False)
            act_row.addWidget(btn)
        ins_v.addLayout(act_row)

        splitter.addWidget(self._table)
        splitter.addWidget(self._inspector)
        splitter.setStretchFactor(0, 65)
        splitter.setStretchFactor(1, 35)
        root.addWidget(splitter, 1)

        self.set_theme(DARK_THEME)

    def set_signature_db(self, sig_db: SignatureDatabase) -> None:
        self._sig_db = sig_db
        if self._selected_result is not None:
            self._show_inspector(self._selected_result)

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        self._status_delegate.set_theme(theme)
        self._risk_delegate.set_theme(theme)
        self._load_csv_btn.setIcon(make_icon("folder", theme.text_secondary, 15))
        self._export_view_btn.setIcon(make_icon("export", theme.text_secondary, 15))
        self._btn_open_lab.setIcon(make_icon("lab", theme.accent, 15))
        self._btn_copy_hex.setIcon(make_icon("copy", theme.text_secondary, 15))
        self._btn_reveal.setIcon(make_icon("external", theme.text_secondary, 15))
        self._table.viewport().update()
        if self._selected_result is not None:
            self._show_inspector(self._selected_result)

    def set_results(self, results: Sequence[ScanResult]) -> None:
        self._all_results = list(results)
        self._selected_result = None
        self._apply_filters()
        if self._filtered_results:
            self._table.selectRow(0)
        else:
            self._reset_inspector()

    def apply_status_filter(self, status_key: str) -> None:
        key = status_key if status_key in self._status_chips else "ALL"
        self._status_chips[key].setChecked(True)
        self._set_status_filter(key)

    def select_result(self, target: ScanResult) -> None:
        """Reset filters if needed and highlight a specific ScanResult in the table."""
        self.apply_status_filter("ALL")
        self._search_edit.clear()
        self._risk_combo.setCurrentIndex(0)
        for row in range(self._table.rowCount()):
            item = self._table.item(row, 0)
            if item is not None:
                rec = item.data(Qt.ItemDataRole.UserRole)
                if isinstance(rec, ScanResult) and rec.file_path == target.file_path:
                    self._table.selectRow(row)
                    self._table.scrollToItem(item)
                    return

    def _set_status_filter(self, status_key: str) -> None:
        self._status_filter = status_key
        self._apply_filters()

    def _apply_filters(self) -> None:
        query = self._search_edit.text().strip().lower()
        risk_choice = self._risk_combo.currentText()

        filtered: list[ScanResult] = []
        for rec in self._all_results:
            if self._status_filter != "ALL" and rec.status != self._status_filter:
                continue
            if risk_choice != "All Risks" and rec.risk_level != risk_choice:
                continue
            if query:
                haystack = " ".join(
                    (
                        rec.file_name,
                        rec.folder_path,
                        rec.claimed_extension,
                        rec.claimed_type,
                        rec.detected_type,
                        rec.matched_signature,
                        rec.header_hex,
                        rec.notes,
                    )
                ).lower()
                if query not in haystack:
                    continue
            filtered.append(rec)

        self._filtered_results = filtered
        self._populate_table(filtered)
        total = len(self._all_results)
        shown = len(filtered)
        mismatch_shown = sum(1 for r in filtered if r.is_mismatch)
        self._count_lbl.setText(
            f"Showing {shown} of {total} files ({mismatch_shown} disguised in current view)"
        )

    def _populate_table(self, rows: Sequence[ScanResult]) -> None:
        was_sorting = self._table.isSortingEnabled()
        self._table.setSortingEnabled(False)
        self._table.setRowCount(len(rows))
        t = self._theme

        for idx, rec in enumerate(rows):
            self._table.setRowHeight(idx, 38)
            folder_short = Path(rec.folder_path).name or rec.folder_path

            name_item = QTableWidgetItem(rec.file_name)
            name_item.setData(Qt.ItemDataRole.UserRole, rec)
            name_item.setFont(QFont("Segoe UI", 9, QFont.Weight.DemiBold))

            folder_item = QTableWidgetItem(folder_short)
            folder_item.setToolTip(rec.folder_path)
            folder_item.setForeground(QColor(t.text_secondary))

            claimed_item = QTableWidgetItem(f"{rec.claimed_type} ({rec.claimed_extension})")
            if rec.is_mismatch:
                claimed_item.setForeground(QColor(t.warning))

            real_item = QTableWidgetItem(rec.detected_type)
            if rec.is_mismatch:
                real_item.setForeground(QColor(t.danger))
                real_item.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
            elif rec.status == "MATCH":
                real_item.setForeground(QColor(t.success))

            status_item = QTableWidgetItem(rec.status)
            risk_item = _NumericTableItem(rec.risk_level)
            risk_item.setData(Qt.ItemDataRole.UserRole, RISK_ORDER.get(rec.risk_level, 9))

            size_item = _NumericTableItem(format_bytes(rec.file_size))
            size_item.setData(Qt.ItemDataRole.UserRole, rec.file_size)
            size_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

            sig_item = QTableWidgetItem(rec.matched_signature or "—")
            sig_item.setFont(QFont("Consolas", 9))
            sig_item.setForeground(QColor(t.text_secondary))

            self._table.setItem(idx, 0, name_item)
            self._table.setItem(idx, 1, folder_item)
            self._table.setItem(idx, 2, claimed_item)
            self._table.setItem(idx, 3, real_item)
            self._table.setItem(idx, 4, status_item)
            self._table.setItem(idx, 5, risk_item)
            self._table.setItem(idx, 6, size_item)
            self._table.setItem(idx, 7, sig_item)

        self._table.setSortingEnabled(was_sorting)

    def _on_row_selected(self) -> None:
        selected = self._table.selectedItems()
        if not selected:
            return
        row = selected[0].row()
        name_item = self._table.item(row, 0)
        if name_item is None:
            return
        rec = name_item.data(Qt.ItemDataRole.UserRole)
        if isinstance(rec, ScanResult):
            self._selected_result = rec
            self._show_inspector(rec)

    def _show_inspector(self, rec: ScanResult) -> None:
        t = self._theme
        fg, bg, bdr = status_colors(rec.status, t)
        self._ins_status_badge.setText(rec.status)
        self._ins_status_badge.setStyleSheet(
            f"background:{bg}; color:{fg}; border:1px solid {bdr}; "
            f"border-radius:10px; padding:2px 10px; font-size:11px; font-weight:800;"
        )

        rfg, rbg, rbdr = risk_colors(rec.risk_level, t)
        self._ins_risk_badge.setVisible(True)
        self._ins_risk_badge.setText(rec.risk_level)
        self._ins_risk_badge.setStyleSheet(
            f"background:{rbg}; color:{rfg}; border:1px solid {rbdr}; "
            f"border-radius:10px; padding:2px 10px; font-size:11px; font-weight:800;"
        )

        self._ins_filename.setText(rec.file_name)
        if rec.is_mismatch:
            self._ins_comparison.setText(
                f"<span style='color:{t.warning}; font-weight:700;'>Claimed: {html.escape(rec.claimed_type)} ({html.escape(rec.claimed_extension)})</span>"
                f"  <span style='color:{t.text_muted};'>⟶</span>  "
                f"<span style='color:{t.danger}; font-weight:800;'>True Binary: {html.escape(rec.detected_type)}</span>"
            )
        else:
            self._ins_comparison.setText(
                f"<span style='color:{t.text_secondary};'>Claimed: {html.escape(rec.claimed_type)} ({html.escape(rec.claimed_extension)})</span>"
                f"  <span style='color:{t.text_muted};'>·</span>  "
                f"<span style='color:{fg}; font-weight:700;'>Detected: {html.escape(rec.detected_type)}</span>"
            )

        meta = self._sig_db.file_types.get(rec.detected_type, {})
        desc = f"{meta.get('description', 'Unregistered binary')} ({meta.get('category', 'N/A')})"

        self._meta_fields["path"].setText(rec.file_path)
        size_str = f"{format_bytes(rec.file_size)} ({rec.file_size:,} bytes)" if rec.file_size >= 0 else "Unavailable"
        self._meta_fields["size"].setText(size_str)
        self._meta_fields["sig"].setText(rec.matched_signature or "None")
        self._meta_fields["desc"].setText(desc)
        self._meta_fields["notes"].setText(rec.notes)

        self._hex_viewer.show_scan_result(rec, max_bytes=320)

        for btn in (self._btn_open_lab, self._btn_copy_hex, self._btn_reveal):
            btn.setEnabled(True)

    def _reset_inspector(self) -> None:
        self._ins_status_badge.setText("IDLE")
        self._ins_status_badge.setStyleSheet("")
        self._ins_risk_badge.setVisible(False)
        self._ins_filename.setText("No file selected")
        self._ins_comparison.setText("Select a file from the evidence log to inspect its binary signature.")
        for lbl in self._meta_fields.values():
            lbl.setText("—")
        self._hex_viewer.clear_dump()
        for btn in (self._btn_open_lab, self._btn_copy_hex, self._btn_reveal):
            btn.setEnabled(False)

    def _open_selected_in_lab(self) -> None:
        if self._selected_result is not None:
            self.request_open_in_lab.emit(self._selected_result.file_path)

    def _copy_selected_hex(self) -> None:
        if self._selected_result is not None:
            text = self._selected_result.header_hex or "(empty)"
            QApplication.clipboard().setText(text)
            self.notify.emit("Leading magic hex bytes copied to clipboard.", "info")

    def _reveal_selected(self) -> None:
        if self._selected_result is not None:
            ok = reveal_in_file_manager(self._selected_result.file_path)
            if not ok:
                self.notify.emit("Original file path does not exist on this disk (loaded from CSV).", "warning")

    def _export_filtered_csv(self) -> None:
        if not self._filtered_results:
            self.notify.emit("No rows in the current table view to export.", "warning")
            return
        dest, _ = QFileDialog.getSaveFileName(
            self, "Export Filtered Evidence CSV", "filtered_evidence.csv", "CSV Files (*.csv)"
        )
        if not dest:
            return
        from src.file_handler import export_results_to_csv

        try:
            saved = export_results_to_csv(self._filtered_results, dest)
            self.notify.emit(f"Exported {len(self._filtered_results)} rows to {saved.name}", "success")
        except OSError as exc:
            self.notify.emit(f"Export failed: {exc}", "error")


# ---------------------------------------------------------------------------
# 3. Single File Lab View
# ---------------------------------------------------------------------------


class SingleFileLabView(QWidget):
    """Dedicated drag-and-drop forensic hex dissection lab for individual files."""

    notify = Signal(str, str)

    def __init__(self, sig_db: SignatureDatabase, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._sig_db = sig_db
        self._theme = DARK_THEME
        self._current_result: ScanResult | None = None
        self._history: list[ScanResult] = []

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)

        container = QWidget()
        root = QVBoxLayout(container)
        root.setContentsMargins(24, 20, 24, 24)
        root.setSpacing(16)
        scroll.setWidget(container)

        # Header
        title = QLabel("Single File Binary Lab")
        title.setObjectName("PageTitle")
        subtitle = QLabel("Inspect any file's raw magic numbers, SHA-256 fingerprint, and offset-highlighted Hex/ASCII dump.")
        subtitle.setObjectName("PageSubtitle")
        root.addWidget(title)
        root.addWidget(subtitle)

        # Drop Zone + Path bar
        self._drop_zone = FileDropZone(
            title="Drop Any Suspect File Here for Instant Magic-Byte Verification",
            subtitle="Read-only binary header inspection — safe for unknown executables, archives, images, and documents.",
            button_text="Choose File to Inspect",
            icon_name="lab",
        )
        self._drop_zone.setMaximumHeight(185)
        self._drop_zone.clicked.connect(self._browse_file)
        self._drop_zone.path_dropped.connect(self.inspect_file_path)
        root.addWidget(self._drop_zone)

        # Result Area (hidden until a file is inspected)
        self._result_container = QWidget()
        res_v = QVBoxLayout(self._result_container)
        res_v.setContentsMargins(0, 0, 0, 0)
        res_v.setSpacing(14)

        # Verdict Banner
        self._verdict_card = QFrame()
        self._verdict_card.setObjectName("Card")
        v_hl = QHBoxLayout(self._verdict_card)
        v_hl.setContentsMargins(18, 14, 18, 14)
        v_hl.setSpacing(14)

        self._verdict_icon = QLabel()
        self._verdict_icon.setFixedSize(42, 42)
        self._verdict_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)

        v_text = QVBoxLayout()
        v_text.setSpacing(2)
        self._verdict_title = QLabel("VERDICT")
        self._verdict_title.setStyleSheet("font-size: 16px; font-weight: 800;")
        self._verdict_desc = QLabel("")
        self._verdict_desc.setWordWrap(True)
        v_text.addWidget(self._verdict_title)
        v_text.addWidget(self._verdict_desc)

        self._verdict_risk_pill = QLabel("RISK")
        v_hl.addWidget(self._verdict_icon)
        v_hl.addLayout(v_text, 1)
        v_hl.addWidget(self._verdict_risk_pill)
        res_v.addWidget(self._verdict_card)

        # Side-by-Side Identity Cards
        id_row = QHBoxLayout()
        id_row.setSpacing(14)

        claimed_card = QFrame()
        claimed_card.setObjectName("Card")
        c_v = QVBoxLayout(claimed_card)
        c_v.setContentsMargins(16, 14, 16, 14)
        c_v.setSpacing(8)
        c_hdr = QLabel("CLAIMED IDENTITY (FILENAME / EXTENSION)")
        c_hdr.setObjectName("SidebarSectionLabel")
        c_v.addWidget(c_hdr)
        self._claimed_labels: dict[str, QLabel] = {}
        c_grid = QGridLayout()
        c_grid.setVerticalSpacing(6)
        for idx, (k, lbl) in enumerate(
            (("name", "File Name"), ("ext", "Extension"), ("type", "Claimed Type"), ("size", "File Size"), ("sha", "SHA-256"))
        ):
            kl = QLabel(lbl)
            kl.setObjectName("KpiCaption")
            vl = QLabel("—")
            vl.setWordWrap(True)
            vl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            if k in ("ext", "sha"):
                vl.setObjectName("MonoLabel")
            c_grid.addWidget(kl, idx, 0, Qt.AlignmentFlag.AlignTop)
            c_grid.addWidget(vl, idx, 1)
            self._claimed_labels[k] = vl
        c_grid.setColumnStretch(1, 1)
        c_v.addLayout(c_grid)

        true_card = QFrame()
        true_card.setObjectName("Card")
        t_v = QVBoxLayout(true_card)
        t_v.setContentsMargins(16, 14, 16, 14)
        t_v.setSpacing(8)
        t_hdr = QLabel("TRUE BINARY IDENTITY (MAGIC SIGNATURE)")
        t_hdr.setObjectName("SidebarSectionLabel")
        t_v.addWidget(t_hdr)
        self._true_labels: dict[str, QLabel] = {}
        t_grid = QGridLayout()
        t_grid.setVerticalSpacing(6)
        for idx, (k, lbl) in enumerate(
            (("type", "Detected Type"), ("desc", "Format Name"), ("cat", "Category"), ("sig", "Matched Rule"), ("path", "Full Path"))
        ):
            kl = QLabel(lbl)
            kl.setObjectName("KpiCaption")
            vl = QLabel("—")
            vl.setWordWrap(True)
            vl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            if k in ("sig", "path"):
                vl.setObjectName("MonoLabel")
            t_grid.addWidget(kl, idx, 0, Qt.AlignmentFlag.AlignTop)
            t_grid.addWidget(vl, idx, 1)
            self._true_labels[k] = vl
        t_grid.setColumnStretch(1, 1)
        t_v.addLayout(t_grid)

        id_row.addWidget(claimed_card, 1)
        id_row.addWidget(true_card, 1)
        res_v.addLayout(id_row)

        # Full Binary Hex Dump Card
        hex_card = QFrame()
        hex_card.setObjectName("Card")
        hx_v = QVBoxLayout(hex_card)
        hx_v.setContentsMargins(16, 14, 16, 14)
        hx_v.setSpacing(10)

        hx_hdr = QHBoxLayout()
        hx_title = QLabel("Binary Header Dissection (Offset · Hex · ASCII)")
        hx_title.setObjectName("CardTitle")
        self._lab_copy_hex = QPushButton("Copy Leading Hex")
        self._lab_copy_hex.setCursor(Qt.CursorShape.PointingHandCursor)
        self._lab_copy_hex.clicked.connect(self._copy_hex)
        self._lab_reveal = QPushButton("Reveal in Explorer")
        self._lab_reveal.setCursor(Qt.CursorShape.PointingHandCursor)
        self._lab_reveal.clicked.connect(self._reveal_current)
        hx_hdr.addWidget(hx_title)
        hx_hdr.addStretch()
        hx_hdr.addWidget(self._lab_copy_hex)
        hx_hdr.addWidget(self._lab_reveal)
        hx_v.addLayout(hx_hdr)

        self._hex_viewer = HexDumpViewer()
        self._hex_viewer.setMinimumHeight(250)
        hx_v.addWidget(self._hex_viewer)
        res_v.addWidget(hex_card)

        self._result_container.setVisible(False)
        root.addWidget(self._result_container)

        # Session Inspection History
        self._history_card = QFrame()
        self._history_card.setObjectName("Card")
        hist_v = QVBoxLayout(self._history_card)
        hist_v.setContentsMargins(16, 12, 16, 12)
        hist_v.setSpacing(8)
        hist_lbl = QLabel("Recent Lab Inspections")
        hist_lbl.setObjectName("CardTitle")
        hist_v.addWidget(hist_lbl)
        self._history_row = QHBoxLayout()
        self._history_row.setSpacing(8)
        self._history_row.addStretch()
        hist_v.addLayout(self._history_row)
        self._history_card.setVisible(False)
        root.addWidget(self._history_card)

        root.addStretch()
        self.set_theme(DARK_THEME)

    def set_signature_db(self, sig_db: SignatureDatabase) -> None:
        self._sig_db = sig_db

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        self._drop_zone.set_theme(theme)
        self._lab_copy_hex.setIcon(make_icon("copy", theme.text_secondary, 15))
        self._lab_reveal.setIcon(make_icon("external", theme.text_secondary, 15))
        if self._current_result is not None:
            self._render_result(self._current_result)

    def _browse_file(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(self, "Select File for Forensic Inspection")
        if file_path:
            self.inspect_file_path(file_path)

    def inspect_file_path(self, path_str: str) -> None:
        from src.scanner import scan_file

        target = Path(path_str)
        if target.is_dir():
            self.notify.emit("That path is a folder. Use the top toolbar to scan folders.", "warning")
            return
        if not (target.exists() or target.is_symlink()):
            self.notify.emit(f"File not found: {path_str}", "error")
            return

        result = scan_file(target, sig_db=self._sig_db)
        self._current_result = result
        self._history = [r for r in self._history if r.file_path != result.file_path]
        self._history.insert(0, result)
        self._history = self._history[:6]
        self._render_result(result)
        self._rebuild_history()

    def _render_result(self, res: ScanResult) -> None:
        t = self._theme
        self._result_container.setVisible(True)

        fg, bg, bdr = status_colors(res.status, t)
        rfg, rbg, rbdr = risk_colors(res.risk_level, t)

        self._verdict_card.setStyleSheet(
            f"QFrame#Card {{ background-color: {bg}; border: 1.5px solid {bdr}; border-radius: 14px; }}"
        )
        icon_name = "alert" if res.is_mismatch else ("check" if res.status == "MATCH" else "lab")
        self._verdict_icon.setStyleSheet(
            f"background-color: {t.bg_card}; border: 1px solid {bdr}; border-radius: 12px;"
        )
        self._verdict_icon.setPixmap(make_icon(icon_name, fg, 22).pixmap(22, 22))

        headlines = {
            "MISMATCH": f"DISGUISED FILE DETECTED — {res.claimed_type} ({res.claimed_extension}) is truly {res.detected_type}",
            "MATCH": f"AUTHENTIC SIGNATURE VERIFIED — Confirmed {res.detected_type}",
            "UNKNOWN": f"UNRECOGNIZED BINARY SIGNATURE — Claimed {res.claimed_type}",
            "EMPTY": "EMPTY FILE (0 BYTES) — No Binary Header Available",
            "UNREADABLE": "UNREADABLE / LOCKED FILE — Access Denied or Broken Link",
        }
        self._verdict_title.setText(headlines.get(res.status, res.status))
        self._verdict_title.setStyleSheet(f"font-size: 15.5px; font-weight: 800; color: {fg}; background: transparent;")
        self._verdict_desc.setText(res.notes)
        self._verdict_desc.setStyleSheet(f"font-size: 12.5px; color: {t.text_primary}; background: transparent;")

        self._verdict_risk_pill.setText(f"{res.risk_level.upper()} RISK")
        self._verdict_risk_pill.setStyleSheet(
            f"background-color: {rbg}; color: {rfg}; border: 1px solid {rbdr}; "
            f"border-radius: 11px; padding: 5px 12px; font-size: 11px; font-weight: 800;"
        )

        # Claimed Identity
        self._claimed_labels["name"].setText(res.file_name)
        self._claimed_labels["ext"].setText(res.claimed_extension)
        self._claimed_labels["type"].setText(res.claimed_type)
        size_txt = f"{format_bytes(res.file_size)} ({res.file_size:,} bytes)" if res.file_size >= 0 else "Unavailable"
        self._claimed_labels["size"].setText(size_txt)
        self._claimed_labels["sha"].setText(_compute_sha256(Path(res.file_path)))

        # True Identity
        meta = self._sig_db.file_types.get(res.detected_type, {})
        self._true_labels["type"].setText(res.detected_type)
        self._true_labels["type"].setStyleSheet(f"font-weight: 800; color: {fg};")
        self._true_labels["desc"].setText(str(meta.get("description", "Unknown / Unregistered")))
        self._true_labels["cat"].setText(str(meta.get("category", "N/A")))
        self._true_labels["sig"].setText(res.matched_signature or "None")
        self._true_labels["path"].setText(res.file_path)

        self._hex_viewer.show_scan_result(res, max_bytes=384)

    def _rebuild_history(self) -> None:
        self._history_card.setVisible(bool(self._history))
        while self._history_row.count():
            item = self._history_row.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()

        for rec in self._history:
            btn = QPushButton(f"{rec.file_name}  [{rec.status}]")
            btn.setProperty("chip", True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _c=False, p=rec.file_path: self.inspect_file_path(p))
            self._history_row.addWidget(btn)
        self._history_row.addStretch()

    def _copy_hex(self) -> None:
        if self._current_result is not None:
            QApplication.clipboard().setText(self._current_result.header_hex or "(empty)")
            self.notify.emit("Leading hex bytes copied to clipboard.", "info")

    def _reveal_current(self) -> None:
        if self._current_result is not None:
            if not reveal_in_file_manager(self._current_result.file_path):
                self.notify.emit("File could not be revealed on disk.", "warning")


# ---------------------------------------------------------------------------
# 4. Visual Analytics View
# ---------------------------------------------------------------------------


class AnalyticsView(QWidget):
    """Interactive embedded Matplotlib forensic analytics gallery & focused charts."""

    request_export_bundle = Signal()
    notify = Signal(str, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._theme = DARK_THEME
        self._summary: AnalysisSummary | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)

        # Header
        hdr = QHBoxLayout()
        hdr_l = QVBoxLayout()
        hdr_l.setSpacing(2)
        title = QLabel("Visual Forensic Analytics")
        title.setObjectName("PageTitle")
        subtitle = QLabel("Live high-DPI charts highlighting spoofing patterns, file-type skew, and hotspot folders.")
        subtitle.setObjectName("PageSubtitle")
        hdr_l.addWidget(title)
        hdr_l.addWidget(subtitle)
        hdr.addLayout(hdr_l, 1)

        self._save_png_btn = QPushButton("Save Current PNG")
        self._save_png_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._save_png_btn.clicked.connect(self._save_active_chart)
        self._export_all_btn = QPushButton("Export All Publication PNGs")
        self._export_all_btn.setObjectName("PrimaryButton")
        self._export_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._export_all_btn.clicked.connect(self.request_export_bundle.emit)
        hdr.addWidget(self._save_png_btn)
        hdr.addWidget(self._export_all_btn)
        root.addLayout(hdr)

        # Segmented Chart Switcher
        tab_bar = QHBoxLayout()
        tab_bar.setSpacing(8)
        self._tab_group = QButtonGroup(self)
        self._tab_group.setExclusive(True)
        tabs = [
            (0, "2×2 Overview"),
            (1, "Extension Mismatches"),
            (2, "Real vs Claimed"),
            (3, "True Type Composition"),
            (4, "Top Disguised Folders"),
        ]
        for idx, label in tabs:
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setProperty("chip", True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            if idx == 0:
                btn.setChecked(True)
            btn.clicked.connect(lambda _c=False, i=idx: self._stack.setCurrentIndex(i))
            self._tab_group.addButton(btn, idx)
            tab_bar.addWidget(btn)
        tab_bar.addStretch()
        root.addLayout(tab_bar)

        # Stacked Chart Views
        self._stack = QStackedWidget()

        # Page 0: 2x2 Gallery
        gallery_widget = QWidget()
        grid = QGridLayout(gallery_widget)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(14)

        self._mini_canvases: list[ForensicChartCanvas] = []
        kinds = [
            ("mismatch_breakdown", 0, 0),
            ("real_vs_claimed", 0, 1),
            ("file_type_donut", 1, 0),
            ("top_folders", 1, 1),
        ]
        for kind, r, c in kinds:
            card = QFrame()
            card.setObjectName("Card")
            cv = QVBoxLayout(card)
            cv.setContentsMargins(10, 10, 10, 10)
            canvas = ForensicChartCanvas(kind)
            cv.addWidget(canvas)
            self._mini_canvases.append(canvas)
            grid.addWidget(card, r, c)
        self._stack.addWidget(gallery_widget)

        # Pages 1..4: Full-size focused charts
        self._full_canvases: list[ForensicChartCanvas] = []
        for kind, _, _ in kinds:
            card = QFrame()
            card.setObjectName("Card")
            cv = QVBoxLayout(card)
            cv.setContentsMargins(14, 14, 14, 14)
            canvas = ForensicChartCanvas(kind)
            cv.addWidget(canvas)
            self._full_canvases.append(canvas)
            self._stack.addWidget(card)

        root.addWidget(self._stack, 1)
        self.set_theme(DARK_THEME)

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        self._save_png_btn.setIcon(make_icon("export", theme.text_secondary, 15))
        self._export_all_btn.setIcon(make_icon("sparkles", "#FFFFFF", 15))
        for canvas in (*self._mini_canvases, *self._full_canvases):
            canvas.set_theme(theme)

    def set_summary(self, summary: AnalysisSummary) -> None:
        self._summary = summary
        for canvas in (*self._mini_canvases, *self._full_canvases):
            canvas.set_summary(summary)

    def _save_active_chart(self) -> None:
        idx = self._stack.currentIndex()
        canvas = self._full_canvases[idx - 1] if idx > 0 else self._full_canvases[0]
        dest, _ = QFileDialog.getSaveFileName(self, "Save Forensic Chart PNG", "filesign_chart.png", "PNG Image (*.png)")
        if not dest:
            return
        try:
            saved = canvas.save_png(dest)
            self.notify.emit(f"Saved chart image to {saved.name}", "success")
        except OSError as exc:
            self.notify.emit(f"Could not save chart: {exc}", "error")


# ---------------------------------------------------------------------------
# 5. Forensic Report View
# ---------------------------------------------------------------------------


class ReportView(QWidget):
    """Live rendered forensic Markdown report viewer and bundle exporter."""

    request_export_bundle = Signal()
    request_open_output_dir = Signal()
    notify = Signal(str, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._theme = DARK_THEME
        self._markdown = ""
        self._summary: AnalysisSummary | None = None
        self._target_label = ""

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)

        hdr = QHBoxLayout()
        hdr_l = QVBoxLayout()
        hdr_l.setSpacing(2)
        title = QLabel("Forensic Investigation Report")
        title.setObjectName("PageTitle")
        subtitle = QLabel("Automated executive briefing compiling KPIs, disguise transformations, evidence logs, and anomalies.")
        subtitle.setObjectName("PageSubtitle")
        hdr_l.addWidget(title)
        hdr_l.addWidget(subtitle)
        hdr.addLayout(hdr_l, 1)

        self._copy_btn = QPushButton("Copy Markdown")
        self._copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._copy_btn.clicked.connect(self._copy_markdown)
        self._open_dir_btn = QPushButton("Open Output Folder")
        self._open_dir_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._open_dir_btn.clicked.connect(self.request_open_output_dir.emit)
        self._export_btn = QPushButton("Export Forensic Bundle")
        self._export_btn.setObjectName("PrimaryButton")
        self._export_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._export_btn.clicked.connect(self.request_export_bundle.emit)
        hdr.addWidget(self._copy_btn)
        hdr.addWidget(self._open_dir_btn)
        hdr.addWidget(self._export_btn)
        root.addLayout(hdr)

        # Rendered vs Raw toggle
        mode_row = QHBoxLayout()
        mode_row.setSpacing(8)
        self._mode_group = QButtonGroup(self)
        self._mode_group.setExclusive(True)
        self._btn_rendered = QPushButton("Rendered Briefing")
        self._btn_rendered.setCheckable(True)
        self._btn_rendered.setChecked(True)
        self._btn_rendered.setProperty("chip", True)
        self._btn_rendered.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_raw = QPushButton("Raw Markdown")
        self._btn_raw.setCheckable(True)
        self._btn_raw.setProperty("chip", True)
        self._btn_raw.setCursor(Qt.CursorShape.PointingHandCursor)
        self._mode_group.addButton(self._btn_rendered, 0)
        self._mode_group.addButton(self._btn_raw, 1)
        self._btn_rendered.clicked.connect(lambda: self._stack.setCurrentIndex(0))
        self._btn_raw.clicked.connect(lambda: self._stack.setCurrentIndex(1))
        mode_row.addWidget(self._btn_rendered)
        mode_row.addWidget(self._btn_raw)
        mode_row.addStretch()
        root.addLayout(mode_row)

        self._stack = QStackedWidget()
        self._browser = QTextBrowser()
        self._browser.setOpenExternalLinks(False)
        self._raw_editor = QPlainTextEdit()
        self._raw_editor.setReadOnly(True)
        self._raw_editor.setFont(QFont("Cascadia Code", 10))
        self._stack.addWidget(self._browser)
        self._stack.addWidget(self._raw_editor)
        root.addWidget(self._stack, 1)

        self._show_placeholder()
        self.set_theme(DARK_THEME)

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        self._copy_btn.setIcon(make_icon("copy", theme.text_secondary, 15))
        self._open_dir_btn.setIcon(make_icon("external", theme.text_secondary, 15))
        self._export_btn.setIcon(make_icon("export", "#FFFFFF", 15))
        if self._markdown:
            self._browser.setHtml(_markdown_to_styled_html(self._markdown, theme))
        else:
            self._show_placeholder()

    def set_report(self, summary: AnalysisSummary, target_label: str) -> None:
        self._summary = summary
        self._target_label = target_label
        self._markdown = render_forensic_report_markdown(
            summary=summary,
            target_scanned=target_label,
        )
        self._browser.setHtml(_markdown_to_styled_html(self._markdown, self._theme))
        self._raw_editor.setPlainText(self._markdown)

    def _show_placeholder(self) -> None:
        self._browser.setHtml(
            f"<div style='padding:36px; text-align:center; color:{self._theme.text_secondary};'>"
            f"<h2 style='color:{self._theme.text_primary};'>No Investigation Report Yet</h2>"
            f"<p>Scan an evidence folder or generate the sample dataset to compile a live forensic briefing.</p>"
            f"</div>"
        )

    def _copy_markdown(self) -> None:
        if not self._markdown:
            self.notify.emit("No report generated yet to copy.", "warning")
            return
        QApplication.clipboard().setText(self._markdown)
        self.notify.emit("Markdown forensic report copied to clipboard.", "success")


# ---------------------------------------------------------------------------
# 6. Signature Database View
# ---------------------------------------------------------------------------


class SignatureDbView(QWidget):
    """Searchable explorer of all loaded magic-number signatures and offset rules."""

    request_load_custom_db = Signal()

    def __init__(self, sig_db: SignatureDatabase, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._sig_db = sig_db
        self._theme = DARK_THEME

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(14)

        hdr = QHBoxLayout()
        hdr_l = QVBoxLayout()
        hdr_l.setSpacing(2)
        title = QLabel("Magic Signature Database")
        title.setObjectName("PageTitle")
        self._sub_lbl = QLabel("")
        self._sub_lbl.setObjectName("PageSubtitle")
        hdr_l.addWidget(title)
        hdr_l.addWidget(self._sub_lbl)
        hdr.addLayout(hdr_l, 1)

        self._load_btn = QPushButton("Load Custom signatures.json")
        self._load_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._load_btn.clicked.connect(self.request_load_custom_db.emit)
        hdr.addWidget(self._load_btn)
        root.addLayout(hdr)

        # Filter bar
        f_card = QFrame()
        f_card.setObjectName("Card")
        fl = QHBoxLayout(f_card)
        fl.setContentsMargins(14, 10, 14, 10)
        fl.setSpacing(10)

        self._search = QLineEdit()
        self._search.setPlaceholderText("Search file type, extension (.pdf, .zip), hex magic (504B0304), or description...")
        self._search.setClearButtonEnabled(True)
        self._search.textChanged.connect(self._populate)

        self._cat_combo = QComboBox()
        self._cat_combo.setMinimumWidth(150)
        self._cat_combo.currentTextChanged.connect(self._populate)

        fl.addWidget(self._search, 1)
        fl.addWidget(self._cat_combo)
        root.addWidget(f_card)

        self._table = QTableWidget(0, 6)
        self._table.setHorizontalHeaderLabels(
            ["File Type", "Category", "Base Risk", "Extensions", "Hex Signatures / Offset Rules", "Description"]
        )
        self._table.setAlternatingRowColors(True)
        self._table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._table.setSortingEnabled(True)
        self._table.verticalHeader().setVisible(False)
        self._table.setShowGrid(False)

        hh = self._table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        hh.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        hh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        hh.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self._table.setColumnWidth(2, 96)
        self._table.setColumnWidth(3, 175)

        self._risk_delegate = BadgeDelegate("risk", self._table)
        self._table.setItemDelegateForColumn(2, self._risk_delegate)
        root.addWidget(self._table, 1)

        self.set_signature_db(sig_db)
        self.set_theme(DARK_THEME)

    def set_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        self._risk_delegate.set_theme(theme)
        self._load_btn.setIcon(make_icon("database", theme.accent, 15))
        self._table.viewport().update()

    def set_signature_db(self, sig_db: SignatureDatabase) -> None:
        self._sig_db = sig_db
        self._sub_lbl.setText(
            f"{len(sig_db.hex_signatures)} prefix hex signatures · "
            f"{len(sig_db.offset_signatures)} offset/compound rules · "
            f"{len(sig_db.file_types)} canonical file types"
        )
        categories = sorted({str(meta.get("category", "Other")) for meta in sig_db.file_types.values()})
        self._cat_combo.blockSignals(True)
        self._cat_combo.clear()
        self._cat_combo.addItem("All Categories")
        self._cat_combo.addItems(categories)
        self._cat_combo.blockSignals(False)
        self._populate()

    def _populate(self) -> None:
        query = self._search.text().strip().lower()
        cat_filter = self._cat_combo.currentText()

        sigs_by_type: dict[str, list[str]] = {}
        for hx, ftype in self._sig_db.hex_signatures.items():
            sigs_by_type.setdefault(ftype, []).append(hx)
        for rule in self._sig_db.offset_signatures:
            ftype = str(rule["file_type"])
            label = f"{rule['prefix_hex']}@{rule['offset']}"
            if rule.get("sub_hex") is not None and rule.get("sub_offset") is not None:
                label += f"+{rule['sub_hex']}@{rule['sub_offset']}"
            sigs_by_type.setdefault(ftype, []).append(label)

        rows: list[tuple[str, str, str, str, str, str]] = []
        for ftype, meta in sorted(self._sig_db.file_types.items()):
            category = str(meta.get("category", "Other"))
            if cat_filter and cat_filter != "All Categories" and category != cat_filter:
                continue
            risk = str(meta.get("risk", "Medium"))
            exts = ", ".join(f".{e}" for e in meta.get("extensions", []))
            sig_list = sigs_by_type.get(ftype, [])
            sig_str = ", ".join(sig_list[:4]) + (f" (+{len(sig_list) - 4})" if len(sig_list) > 4 else "")
            if not sig_str:
                sig_str = "ZIP_CONTAINER / TEXT_HEURISTIC" if ftype in {"DOCX", "XLSX", "PPTX", "JAR", "APK", "EPUB"} else "TEXT_HEURISTIC"
            desc = str(meta.get("description", ftype))

            if query:
                hay = f"{ftype} {category} {risk} {exts} {' '.join(sig_list)} {desc}".lower()
                if query not in hay:
                    continue
            rows.append((ftype, category, risk, exts, sig_str, desc))

        was_sorting = self._table.isSortingEnabled()
        self._table.setSortingEnabled(False)
        self._table.setRowCount(len(rows))
        for idx, (ftype, category, risk, exts, sig_str, desc) in enumerate(rows):
            self._table.setRowHeight(idx, 36)
            t_item = QTableWidgetItem(ftype)
            t_item.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
            c_item = QTableWidgetItem(category)
            r_item = _NumericTableItem(risk)
            r_item.setData(Qt.ItemDataRole.UserRole, RISK_ORDER.get(risk, 9))
            e_item = QTableWidgetItem(exts)
            e_item.setFont(QFont("Consolas", 9))
            s_item = QTableWidgetItem(sig_str)
            s_item.setFont(QFont("Consolas", 9))
            d_item = QTableWidgetItem(desc)

            self._table.setItem(idx, 0, t_item)
            self._table.setItem(idx, 1, c_item)
            self._table.setItem(idx, 2, r_item)
            self._table.setItem(idx, 3, e_item)
            self._table.setItem(idx, 4, s_item)
            self._table.setItem(idx, 5, d_item)

        self._table.setSortingEnabled(was_sorting)
