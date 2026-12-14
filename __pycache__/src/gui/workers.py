"""Background QThread workers keeping the FileSign GUI responsive at 60fps."""

from __future__ import annotations

from pathlib import Path
import threading
from typing import Sequence

from PySide6.QtCore import QThread, Signal

from main import export_forensic_bundle
from scripts.generate_test_data import create_sample_dataset
from src.analyzer import AnalysisSummary, analyze_results
from src.file_handler import ScanResult, SignatureDatabase
from src.scanner import scan_directory


class DirectoryScanWorker(QThread):
    """Run recursive/non-recursive directory scan and pandas forensic analysis off-thread."""

    progress = Signal(int, int, str)
    finished_scan = Signal(list, object, str, bool)
    failed = Signal(str)

    def __init__(
        self,
        directory: Path,
        sig_db: SignatureDatabase,
        recursive: bool = True,
        exclude_dirs: Sequence[str] = (".git", ".venv", "__pycache__"),
    ) -> None:
        super().__init__()
        self._directory = directory
        self._sig_db = sig_db
        self._recursive = recursive
        self._exclude_dirs = tuple(exclude_dirs)
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        """Request cooperative cancellation of the active scan."""
        self._cancel_event.set()

    def run(self) -> None:
        try:
            def _on_progress(current: int, total: int, fname: str) -> None:
                if total <= 250 or current == 1 or current == total or current % 10 == 0:
                    self.progress.emit(current, total, fname)

            results = scan_directory(
                self._directory,
                sig_db=self._sig_db,
                recursive=self._recursive,
                exclude_dirs=self._exclude_dirs,
                progress_callback=_on_progress,
                cancel_check=self._cancel_event.is_set,
            )
            summary = analyze_results(results)
            self.finished_scan.emit(
                results,
                summary,
                str(self._directory.resolve()),
                self._cancel_event.is_set(),
            )
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))


class ExportBundleWorker(QThread):
    """Generate CSV logs, PNG charts, and Markdown forensic report off-thread."""

    finished_export = Signal(dict)
    failed = Signal(str)

    def __init__(
        self,
        results: Sequence[ScanResult],
        summary: AnalysisSummary,
        target_label: str,
        output_dir: Path,
    ) -> None:
        super().__init__()
        self._results = list(results)
        self._summary = summary
        self._target_label = target_label
        self._output_dir = output_dir

    def run(self) -> None:
        try:
            artifacts = export_forensic_bundle(
                results=self._results,
                summary=self._summary,
                target_label=self._target_label,
                output_dir=self._output_dir,
            )
            self.finished_export.emit(artifacts)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))


class SampleDatasetWorker(QThread):
    """Create the realistic sample evidence directory tree off-thread."""

    finished_sample = Signal(dict)
    failed = Signal(str)

    def __init__(self, sample_dir: Path) -> None:
        super().__init__()
        self._sample_dir = sample_dir

    def run(self) -> None:
        try:
            info = create_sample_dataset(self._sample_dir)
            self.finished_sample.emit(info)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))
