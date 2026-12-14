"""Main desktop application window and launcher for FileSign."""

from __future__ import annotations

import ctypes
from pathlib import Path
import sys
from typing import Sequence

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QDragEnterEvent, QDropEvent, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from scripts.generate_test_data import DEFAULT_SAMPLE_DIR
from src.analyzer import AnalysisSummary, analyze_results
from src.file_handler import (
    DEFAULT_OUTPUT_DIR,
    DEFAULT_SIGNATURES_PATH,
    ScanResult,
    SignatureDatabase,
    load_results_from_csv,
    load_signatures,
)
from src.gui.icons import make_brand_icon, make_brand_pixmap, make_icon
from src.gui.theme import DARK_THEME, LIGHT_THEME, ThemePalette, build_stylesheet
from src.gui.views import (
    AnalyticsView,
    DashboardView,
    EvidenceExplorerView,
    ReportView,
    SignatureDbView,
    SingleFileLabView,
    reveal_in_file_manager,
)
from src.gui.widgets import SidebarNavButton, ToastOverlay
from src.gui.workers import DirectoryScanWorker, ExportBundleWorker, SampleDatasetWorker


class FileSignMainWindow(QMainWindow):
    """Primary desktop window orchestrating FileSign's forensic workflow."""

    def __init__(
        self,
        signatures_path: Path = DEFAULT_SIGNATURES_PATH,
        output_dir: Path = DEFAULT_OUTPUT_DIR,
        initial_scan_dir: Path | None = None,
    ) -> None:
        super().__init__()
        self._signatures_path = Path(signatures_path)
        self._output_dir = Path(output_dir)
        self._sig_db: SignatureDatabase = load_signatures(self._signatures_path)
        self._theme: ThemePalette = DARK_THEME

        self._results: list[ScanResult] = []
        self._summary: AnalysisSummary | None = None
        self._target_label: str = ""

        self._scan_worker: DirectoryScanWorker | None = None
        self._export_worker: ExportBundleWorker | None = None
        self._sample_worker: SampleDatasetWorker | None = None

        self.setWindowTitle("FileSign — Digital Forensics Signature Suite")
        self.setWindowIcon(make_brand_icon())
        self.resize(1380, 860)
        self.setMinimumSize(1080, 680)
        self.setAcceptDrops(True)

        self._build_ui()
        self._setup_shortcuts()
        self.apply_theme(DARK_THEME)

        # Pre-fill path input if sample_evidence exists
        default_dir = initial_scan_dir or (DEFAULT_SAMPLE_DIR if DEFAULT_SAMPLE_DIR.is_dir() else None)
        if default_dir is not None:
            self._path_edit.setText(str(default_dir.resolve()))

        if initial_scan_dir is not None and initial_scan_dir.is_dir():
            QTimer.singleShot(120, lambda: self.start_directory_scan(initial_scan_dir))

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("AppRoot")
        self.setCentralWidget(root)

        main_h = QHBoxLayout(root)
        main_h.setContentsMargins(0, 0, 0, 0)
        main_h.setSpacing(0)

        # ---- Left Sidebar ----
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(242)
        sb_v = QVBoxLayout(sidebar)
        sb_v.setContentsMargins(14, 18, 14, 16)
        sb_v.setSpacing(6)

        # Brand Header
        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(6, 0, 4, 8)
        brand_row.setSpacing(11)
        logo_lbl = QLabel()
        logo_pm = make_brand_pixmap(80)
        logo_pm.setDevicePixelRatio(2.0)
        logo_lbl.setPixmap(logo_pm)
        logo_lbl.setFixedSize(40, 40)

        brand_text = QVBoxLayout()
        brand_text.setSpacing(0)
        title_lbl = QLabel("FileSign")
        title_lbl.setObjectName("BrandTitle")
        sub_lbl = QLabel("FORENSIC SUITE")
        sub_lbl.setObjectName("BrandSubtitle")
        brand_text.addWidget(title_lbl)
        brand_text.addWidget(sub_lbl)
        brand_row.addWidget(logo_lbl)
        brand_row.addLayout(brand_text, 1)
        sb_v.addLayout(brand_row)

        sec_lbl = QLabel("INVESTIGATION")
        sec_lbl.setObjectName("SidebarSectionLabel")
        sb_v.addWidget(sec_lbl)

        # Navigation Buttons
        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)
        nav_defs = [
            ("Dashboard", "dashboard"),
            ("Evidence Explorer", "evidence"),
            ("Single File Lab", "lab"),
            ("Visual Analytics", "analytics"),
            ("Forensic Report", "report"),
            ("Signature DB", "database"),
        ]
        self._nav_buttons: list[SidebarNavButton] = []
        for idx, (label, icon_name) in enumerate(nav_defs):
            btn = SidebarNavButton(label, icon_name)
            btn.clicked.connect(lambda _c=False, i=idx: self.switch_page(i))
            if idx == 0:
                btn.setChecked(True)
            self._nav_group.addButton(btn, idx)
            self._nav_buttons.append(btn)
            sb_v.addWidget(btn)

        self._nav_buttons[5].set_badge(len(self._sig_db.file_types), "#38BDF8")

        sb_v.addStretch()

        # Sidebar Footer Card
        footer_card = QFrame()
        footer_card.setObjectName("SubCard")
        fc_v = QVBoxLayout(footer_card)
        fc_v.setContentsMargins(12, 10, 12, 10)
        fc_v.setSpacing(8)

        self._db_status_lbl = QLabel()
        self._db_status_lbl.setWordWrap(True)
        self._db_status_lbl.setObjectName("KpiCaption")
        self._update_db_footer_label()

        self._open_out_btn = QPushButton("Open Output Folder")
        self._open_out_btn.setObjectName("GhostButton")
        self._open_out_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._open_out_btn.clicked.connect(self._open_output_folder)

        self._theme_btn = QPushButton("Light Mode")
        self._theme_btn.setObjectName("GhostButton")
        self._theme_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._theme_btn.clicked.connect(self.toggle_theme)

        fc_v.addWidget(self._db_status_lbl)
        fc_v.addWidget(self._open_out_btn)
        fc_v.addWidget(self._theme_btn)
        sb_v.addWidget(footer_card)

        main_h.addWidget(sidebar)

        # ---- Right Content Column ----
        right_col = QWidget()
        right_v = QVBoxLayout(right_col)
        right_v.setContentsMargins(0, 0, 0, 0)
        right_v.setSpacing(0)

        # Top Command Bar
        topbar = QFrame()
        topbar.setObjectName("TopBar")
        topbar.setFixedHeight(66)
        tb_h = QHBoxLayout(topbar)
        tb_h.setContentsMargins(20, 10, 20, 10)
        tb_h.setSpacing(10)

        self._path_edit = QLineEdit()
        self._path_edit.setPlaceholderText("Select or drag-and-drop an evidence folder to scan...")
        self._path_edit.returnPressed.connect(self._on_scan_clicked)

        self._browse_btn = QPushButton("Browse")
        self._browse_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._browse_btn.clicked.connect(self._browse_directory)

        self._recursive_chk = QCheckBox("Recursive")
        self._recursive_chk.setChecked(True)
        self._recursive_chk.setToolTip("Scan subdirectories recursively")

        self._scan_btn = QPushButton("Scan Folder")
        self._scan_btn.setObjectName("PrimaryButton")
        self._scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._scan_btn.setMinimumWidth(124)
        self._scan_btn.clicked.connect(self._on_scan_clicked)

        self._export_btn = QPushButton("Export Bundle")
        self._export_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._export_btn.setEnabled(False)
        self._export_btn.setToolTip("Export scan CSVs, 4 PNG charts, and forensic_report.md to output/")
        self._export_btn.clicked.connect(self.start_export_bundle)

        tb_h.addWidget(self._path_edit, 1)
        tb_h.addWidget(self._browse_btn)
        tb_h.addWidget(self._recursive_chk)
        tb_h.addWidget(self._scan_btn)
        tb_h.addWidget(self._export_btn)
        right_v.addWidget(topbar)

        # Live Progress / Telemetry Strip (hidden when idle)
        self._progress_strip = QFrame()
        self._progress_strip.setObjectName("TopBar")
        self._progress_strip.setVisible(False)
        ps_v = QVBoxLayout(self._progress_strip)
        ps_v.setContentsMargins(20, 6, 20, 8)
        ps_v.setSpacing(5)
        ps_row = QHBoxLayout()
        self._progress_lbl = QLabel("Scanning...")
        self._progress_lbl.setObjectName("KpiCaption")
        self._progress_pct_lbl = QLabel("0%")
        self._progress_pct_lbl.setObjectName("MonoLabel")
        ps_row.addWidget(self._progress_lbl, 1)
        ps_row.addWidget(self._progress_pct_lbl)
        self._progress_bar = QProgressBar()
        self._progress_bar.setTextVisible(False)
        self._progress_bar.setFixedHeight(6)
        ps_v.addLayout(ps_row)
        ps_v.addWidget(self._progress_bar)
        right_v.addWidget(self._progress_strip)

        # Stacked Workspace Views
        self._stack = QStackedWidget()
        self._dashboard_view = DashboardView()
        self._evidence_view = EvidenceExplorerView(self._sig_db)
        self._lab_view = SingleFileLabView(self._sig_db)
        self._analytics_view = AnalyticsView()
        self._report_view = ReportView()
        self._sigdb_view = SignatureDbView(self._sig_db)

        for view in (
            self._dashboard_view,
            self._evidence_view,
            self._lab_view,
            self._analytics_view,
            self._report_view,
            self._sigdb_view,
        ):
            self._stack.addWidget(view)

        right_v.addWidget(self._stack, 1)
        main_h.addWidget(right_col, 1)

        # Connect View Signals
        self._dashboard_view.request_scan_sample.connect(self.generate_and_scan_sample)
        self._dashboard_view.request_browse_folder.connect(self._browse_directory)
        self._dashboard_view.request_load_csv.connect(self.load_csv_dialog)
        self._dashboard_view.request_open_evidence.connect(self._open_evidence_filtered)
        self._dashboard_view.request_inspect_file.connect(self._inspect_result_in_explorer)
        self._dashboard_view.path_dropped.connect(self.handle_dropped_path)

        self._evidence_view.request_open_in_lab.connect(self._open_path_in_lab)
        self._evidence_view.request_load_csv.connect(self.load_csv_dialog)
        self._evidence_view.notify.connect(self.show_toast)

        self._lab_view.notify.connect(self.show_toast)
        self._analytics_view.request_export_bundle.connect(self.start_export_bundle)
        self._analytics_view.notify.connect(self.show_toast)

        self._report_view.request_export_bundle.connect(self.start_export_bundle)
        self._report_view.request_open_output_dir.connect(self._open_output_folder)
        self._report_view.notify.connect(self.show_toast)

        self._sigdb_view.request_load_custom_db.connect(self._load_custom_signatures_dialog)

        # Floating Toast Notification Overlay
        self._toast = ToastOverlay(self)

    def _setup_shortcuts(self) -> None:
        QShortcut(QKeySequence("Ctrl+O"), self, activated=self._browse_directory)
        QShortcut(QKeySequence("Ctrl+E"), self, activated=self.start_export_bundle)
        QShortcut(QKeySequence("Ctrl+T"), self, activated=self.toggle_theme)
        for idx in range(6):
            QShortcut(QKeySequence(f"Ctrl+{idx + 1}"), self, activated=lambda i=idx: self.switch_page(i))

    # ------------------------------------------------------------------
    # Theme & Navigation
    # ------------------------------------------------------------------

    def apply_theme(self, theme: ThemePalette) -> None:
        self._theme = theme
        self.setStyleSheet(build_stylesheet(theme))
        for btn in self._nav_buttons:
            btn.set_theme(theme)
        self._browse_btn.setIcon(make_icon("folder", theme.text_secondary, 15))
        self._export_btn.setIcon(make_icon("export", theme.text_secondary, 15))
        self._open_out_btn.setIcon(make_icon("external", theme.text_secondary, 15))
        if self._scan_worker is None:
            self._scan_btn.setIcon(make_icon("scan", "#FFFFFF", 16))
        else:
            self._scan_btn.setIcon(make_icon("stop", theme.danger, 16))

        if theme.is_dark:
            self._theme_btn.setText("Switch to Light Mode")
            self._theme_btn.setIcon(make_icon("sun", theme.warning, 15))
        else:
            self._theme_btn.setText("Switch to Dark Mode")
            self._theme_btn.setIcon(make_icon("moon", theme.accent_secondary, 15))

        self._dashboard_view.set_theme(theme)
        self._evidence_view.set_theme(theme)
        self._lab_view.set_theme(theme)
        self._analytics_view.set_theme(theme)
        self._report_view.set_theme(theme)
        self._sigdb_view.set_theme(theme)
        self._toast.set_theme(theme)

    def toggle_theme(self) -> None:
        next_theme = LIGHT_THEME if self._theme.is_dark else DARK_THEME
        self.apply_theme(next_theme)
        self.show_toast(
            f"Switched to {'Obsidian Dark' if next_theme.is_dark else 'Arctic Light'} theme.",
            "info",
        )

    def switch_page(self, index: int) -> None:
        if 0 <= index < self._stack.count():
            self._stack.setCurrentIndex(index)
            self._nav_buttons[index].setChecked(True)

    def show_toast(self, message: str, level: str = "info") -> None:
        self._toast.show_toast(message, level=level)

    def _update_db_footer_label(self) -> None:
        self._db_status_lbl.setText(
            f"Signature DB Active\n"
            f"{len(self._sig_db.hex_signatures)} hex · "
            f"{len(self._sig_db.offset_signatures)} offset · "
            f"{len(self._sig_db.file_types)} types"
        )

    # ------------------------------------------------------------------
    # Actions & Async Workflows
    # ------------------------------------------------------------------

    def _browse_directory(self) -> None:
        start_dir = self._path_edit.text().strip() or str(Path.cwd())
        chosen = QFileDialog.getExistingDirectory(self, "Select Evidence Folder to Scan", start_dir)
        if chosen:
            self._path_edit.setText(chosen)
            self.start_directory_scan(Path(chosen))

    def _on_scan_clicked(self) -> None:
        if self._scan_worker is not None and self._scan_worker.isRunning():
            self._scan_worker.cancel()
            self._progress_lbl.setText("Stopping scan safely...")
            return

        raw_path = self._path_edit.text().strip().strip('"').strip("'")
        if not raw_path:
            self._browse_directory()
            return

        target = Path(raw_path).expanduser()
        if target.is_file():
            self._open_path_in_lab(str(target))
            return
        if not target.exists() or not target.is_dir():
            self.show_toast(f"Directory not found: {raw_path}", "error")
            return
        self.start_directory_scan(target)

    def start_directory_scan(self, directory: Path) -> None:
        if self._scan_worker is not None and self._scan_worker.isRunning():
            self.show_toast("A directory scan is already in progress.", "warning")
            return

        self._path_edit.setText(str(directory.resolve()))
        self._set_scanning_state(True, f"Indexing files in {directory.name}...")

        worker = DirectoryScanWorker(
            directory=directory,
            sig_db=self._sig_db,
            recursive=self._recursive_chk.isChecked(),
        )
        worker.progress.connect(self._on_scan_progress)
        worker.finished_scan.connect(self._on_scan_finished)
        worker.failed.connect(self._on_scan_failed)
        self._scan_worker = worker
        worker.start()

    def _on_scan_progress(self, current: int, total: int, fname: str) -> None:
        if total > 0:
            pct = int(round((current / total) * 100))
            self._progress_bar.setRange(0, total)
            self._progress_bar.setValue(current)
            self._progress_pct_lbl.setText(f"{pct}%")
            self._progress_lbl.setText(f"Inspecting magic bytes ({current}/{total}): {fname}")

    def _on_scan_finished(
        self,
        results: list[ScanResult],
        summary: AnalysisSummary,
        target_label: str,
        was_cancelled: bool,
    ) -> None:
        self._set_scanning_state(False)
        self._scan_worker = None
        self._apply_scan_results(results, summary, target_label)

        if was_cancelled:
            self.show_toast(
                f"Scan stopped early — analyzed {summary.total_files} files ({summary.mismatched_files} disguised).",
                "warning",
            )
        elif summary.total_files == 0:
            self.show_toast("Selected folder contains no files.", "warning")
        elif summary.mismatched_files > 0:
            self.show_toast(
                f"Scan complete — {summary.mismatched_files} disguised file(s) detected out of {summary.total_files}!",
                "error",
            )
        else:
            self.show_toast(
                f"Scan complete — all {summary.total_files} files verified clean (0 disguised).",
                "success",
            )

    def _on_scan_failed(self, err_msg: str) -> None:
        self._set_scanning_state(False)
        self._scan_worker = None
        self.show_toast(f"Scan error: {err_msg}", "error")

    def _apply_scan_results(
        self,
        results: Sequence[ScanResult],
        summary: AnalysisSummary,
        target_label: str,
    ) -> None:
        self._results = list(results)
        self._summary = summary
        self._target_label = target_label

        self._export_btn.setEnabled(summary.total_files > 0)
        self._nav_buttons[1].set_badge(summary.mismatched_files, self._theme.danger)

        self._dashboard_view.update_data(self._results, summary, target_label)
        self._evidence_view.set_results(self._results)
        self._analytics_view.set_summary(summary)
        self._report_view.set_report(summary, target_label)

    def _set_scanning_state(self, active: bool, message: str = "") -> None:
        self._browse_btn.setEnabled(not active)
        self._path_edit.setEnabled(not active)
        self._recursive_chk.setEnabled(not active)
        self._progress_strip.setVisible(active)
        if active:
            self._progress_lbl.setText(message)
            self._progress_pct_lbl.setText("...")
            self._progress_bar.setRange(0, 0)
            self._scan_btn.setObjectName("DangerButton")
            self._scan_btn.setText("Stop Scan")
            self._scan_btn.setIcon(make_icon("stop", self._theme.danger, 16))
        else:
            self._scan_btn.setObjectName("PrimaryButton")
            self._scan_btn.setText("Scan Folder")
            self._scan_btn.setIcon(make_icon("scan", "#FFFFFF", 16))
        self._scan_btn.style().unpolish(self._scan_btn)
        self._scan_btn.style().polish(self._scan_btn)

    def generate_and_scan_sample(self) -> None:
        if self._sample_worker is not None and self._sample_worker.isRunning():
            return
        self._progress_strip.setVisible(True)
        self._progress_bar.setRange(0, 0)
        self._progress_lbl.setText("Generating realistic forensic sample dataset...")
        self._progress_pct_lbl.setText("...")

        worker = SampleDatasetWorker(DEFAULT_SAMPLE_DIR)
        worker.finished_sample.connect(self._on_sample_ready)
        worker.failed.connect(self._on_sample_failed)
        self._sample_worker = worker
        worker.start()

    def _on_sample_ready(self, info: dict) -> None:
        self._sample_worker = None
        sample_dir = Path(info["sample_dir"])
        self.show_toast(
            f"Generated {info['total_created']} sample files ({info['disguised_created']} disguised). Starting scan...",
            "info",
        )
        self.start_directory_scan(sample_dir)

    def _on_sample_failed(self, err_msg: str) -> None:
        self._sample_worker = None
        self._progress_strip.setVisible(False)
        self.show_toast(f"Failed to generate sample dataset: {err_msg}", "error")

    def start_export_bundle(self) -> None:
        if not self._results or self._summary is None:
            self.show_toast("Scan a folder first before exporting the forensic bundle.", "warning")
            return
        if self._export_worker is not None and self._export_worker.isRunning():
            self.show_toast("Export is already running...", "info")
            return

        self._export_btn.setEnabled(False)
        self._progress_strip.setVisible(True)
        self._progress_bar.setRange(0, 0)
        self._progress_lbl.setText(f"Exporting CSV logs, 4 PNG charts & Markdown report to {self._output_dir}...")
        self._progress_pct_lbl.setText("...")

        worker = ExportBundleWorker(
            results=self._results,
            summary=self._summary,
            target_label=self._target_label,
            output_dir=self._output_dir,
        )
        worker.finished_export.connect(self._on_export_finished)
        worker.failed.connect(self._on_export_failed)
        self._export_worker = worker
        worker.start()

    def _on_export_finished(self, artifacts: dict) -> None:
        self._export_worker = None
        self._progress_strip.setVisible(False)
        self._export_btn.setEnabled(True)
        self.show_toast(
            f"Exported {len(artifacts)} forensic artifacts to {self._output_dir.name}/",
            "success",
        )

    def _on_export_failed(self, err_msg: str) -> None:
        self._export_worker = None
        self._progress_strip.setVisible(False)
        self._export_btn.setEnabled(True)
        self.show_toast(f"Export failed: {err_msg}", "error")

    def load_csv_dialog(self) -> None:
        start = str(self._output_dir if self._output_dir.is_dir() else Path.cwd())
        chosen, _ = QFileDialog.getOpenFileName(self, "Load Saved FileSign Scan CSV", start, "CSV Files (*.csv)")
        if not chosen:
            return
        try:
            loaded = load_results_from_csv(chosen)
            summary = analyze_results(loaded)
            self._apply_scan_results(loaded, summary, f"CSV: {Path(chosen).name}")
            self.show_toast(
                f"Loaded {len(loaded)} records ({summary.mismatched_files} disguised) from {Path(chosen).name}",
                "success",
            )
        except (OSError, ValueError) as exc:
            self.show_toast(f"Could not load CSV: {exc}", "error")

    def _load_custom_signatures_dialog(self) -> None:
        chosen, _ = QFileDialog.getOpenFileName(
            self, "Select Custom Signature Database JSON", str(self._signatures_path.parent), "JSON Files (*.json)"
        )
        if not chosen:
            return
        try:
            new_db = load_signatures(chosen)
            self._sig_db = new_db
            self._signatures_path = Path(chosen)
            self._evidence_view.set_signature_db(new_db)
            self._lab_view.set_signature_db(new_db)
            self._sigdb_view.set_signature_db(new_db)
            self._nav_buttons[5].set_badge(len(new_db.file_types), "#38BDF8")
            self._update_db_footer_label()
            self.show_toast(f"Loaded signature database: {Path(chosen).name}", "success")
        except (FileNotFoundError, ValueError, OSError) as exc:
            self.show_toast(f"Invalid signature database: {exc}", "error")

    def _open_output_folder(self) -> None:
        self._output_dir.mkdir(parents=True, exist_ok=True)
        if not reveal_in_file_manager(str(self._output_dir)):
            self.show_toast(f"Output directory: {self._output_dir}", "info")

    def _open_evidence_filtered(self, status_key: str) -> None:
        self.switch_page(1)
        if status_key:
            self._evidence_view.apply_status_filter(status_key)

    def _inspect_result_in_explorer(self, result: ScanResult) -> None:
        self.switch_page(1)
        self._evidence_view.select_result(result)

    def _open_path_in_lab(self, path_str: str) -> None:
        self.switch_page(2)
        self._lab_view.inspect_file_path(path_str)

    def handle_dropped_path(self, path_str: str) -> None:
        target = Path(path_str)
        if target.is_dir():
            self.switch_page(0)
            self.start_directory_scan(target)
        elif target.exists() or target.is_symlink():
            self._open_path_in_lab(path_str)
        else:
            self.show_toast(f"Dropped path does not exist: {path_str}", "error")

    # ------------------------------------------------------------------
    # Qt Events
    # ------------------------------------------------------------------

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802
        urls = event.mimeData().urls()
        if urls:
            local = urls[0].toLocalFile()
            if local:
                self.handle_dropped_path(local)

    def resizeEvent(self, event) -> None:  # noqa: N802, ANN001
        super().resizeEvent(event)
        if self._toast.isVisible():
            self._toast._reposition()

    def closeEvent(self, event) -> None:  # noqa: N802, ANN001
        if self._scan_worker is not None and self._scan_worker.isRunning():
            self._scan_worker.cancel()
            self._scan_worker.wait(3000)
        if self._export_worker is not None and self._export_worker.isRunning():
            self._export_worker.wait(4000)
        if self._sample_worker is not None and self._sample_worker.isRunning():
            self._sample_worker.wait(3000)
        super().closeEvent(event)


def _enable_windows_app_id() -> None:
    """Assign explicit AppUserModelID on Windows so taskbar displays the custom FileSign icon."""
    if sys.platform == "win32":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("FileSign.ForensicSuite.1.1")
        except Exception:  # noqa: BLE001
            pass


def launch_gui(
    signatures_path: Path = DEFAULT_SIGNATURES_PATH,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    initial_scan_dir: Path | None = None,
) -> int:
    """Create the Qt application, show the FileSign main window, and run the event loop."""
    _enable_windows_app_id()
    app = QApplication.instance()
    owns_app = app is None
    if app is None:
        app = QApplication(sys.argv)
    app.setApplicationName("FileSign Forensic Suite")
    app.setOrganizationName("FileSign Group 06")
    app.setStyle("Fusion")

    window = FileSignMainWindow(
        signatures_path=signatures_path,
        output_dir=output_dir,
        initial_scan_dir=initial_scan_dir,
    )
    window.show()
    return app.exec() if owns_app else 0
