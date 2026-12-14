"""Comprehensive unit and integration tests for FileSign."""

from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import main as cli_main
from scripts.generate_test_data import create_sample_dataset
from src.analyzer import analyze_results
from src.file_handler import (
    ScanResult,
    export_results_to_csv,
    load_results_from_csv,
    load_signature_table,
    load_signatures,
    safe_read_header,
)
from src.scanner import (
    get_mismatched_files,
    lookup_signature,
    read_file_header,
    scan_directory,
    scan_file,
)
from src.visualizer import generate_all_charts, generate_forensic_report


class TestFileHandler(unittest.TestCase):
    """Tests for JSON signature loading, safe binary reading, and CSV roundtrip."""

    def test_load_signature_table_returns_hex_dict(self) -> None:
        table = load_signature_table()
        self.assertIsInstance(table, dict)
        self.assertEqual(table["89504E470D0A1A0A"], "PNG")
        self.assertEqual(table["504B0304"], "ZIP")
        self.assertEqual(table["255044462D"], "PDF")

    def test_load_signatures_errors_on_missing_or_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                load_signatures(tmp_path / "missing.json")

            bad_json = tmp_path / "bad.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_signatures(bad_json)

            bad_hex = tmp_path / "bad_hex.json"
            bad_hex.write_text('{"hex_signatures": {"ZZZZ": "FAKE"}}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_signatures(bad_hex)

    def test_safe_read_header_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            empty_file = tmp_path / "empty.txt"
            empty_file.write_bytes(b"")
            data, size, err = safe_read_header(empty_file)
            self.assertEqual(data, b"")
            self.assertEqual(size, 0)
            self.assertIsNone(err)

            _, missing_size, missing_err = safe_read_header(tmp_path / "does_not_exist.bin")
            self.assertEqual(missing_size, -1)
            self.assertIsNotNone(missing_err)

            _, dir_size, dir_err = safe_read_header(tmp_path)
            self.assertEqual(dir_size, -1)
            self.assertIsNotNone(dir_err)

            locked_file = tmp_path / "locked.bin"
            locked_file.write_bytes(b"MZ\x90\x00")
            with patch.object(Path, "open", side_effect=PermissionError("Access denied")):
                locked_data, locked_size, locked_err = safe_read_header(locked_file)
            self.assertEqual(locked_data, b"")
            self.assertEqual(locked_size, -1)
            self.assertIn("Permission denied", locked_err or "")

    def test_csv_export_and_reload_roundtrip(self) -> None:
        sample = ScanResult(
            file_path="C:/evidence/holiday.jpg",
            file_name="holiday.jpg",
            folder_path="C:/evidence",
            file_size=512,
            claimed_extension=".jpg",
            claimed_type="JPEG",
            detected_type="ZIP",
            matched_signature="504B0304",
            header_hex="50 4B 03 04 14 00",
            status="MISMATCH",
            is_mismatch=True,
            risk_level="High",
            notes="Disguised ZIP",
        )
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "out.csv"
            export_results_to_csv([sample], csv_path)
            loaded = load_results_from_csv(csv_path)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0], sample)
            self.assertIsInstance(loaded[0], tuple)


class TestScanner(unittest.TestCase):
    """Tests for header reading, signature lookup, disambiguation, and mismatch checks."""

    def setUp(self) -> None:
        self.sig_db = load_signatures()

    def test_lookup_signature_accepts_plain_dict(self) -> None:
        hex_dict = load_signature_table()
        detected, sig = lookup_signature(b"\x89PNG\r\n\x1a\n\x00\x00", hex_dict)
        self.assertEqual(detected, "PNG")
        self.assertEqual(sig, "89504E470D0A1A0A")

    def test_scan_file_returns_tuple_and_handles_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # Authentic TAR with ustar at offset 257
            tar_file = tmp_path / "archive.tar"
            tar_bytes = b"\x00" * 257 + b"ustar" + b"\x00" * 64
            tar_file.write_bytes(tar_bytes)
            tar_res = scan_file(tar_file, self.sig_db)
            self.assertIsInstance(tar_res, tuple)
            self.assertEqual(tar_res.detected_type, "TAR")
            self.assertEqual(tar_res.status, "MATCH")
            self.assertFalse(tar_res.is_mismatch)

            # Text collision guard ('BM...' and 'MZ...' in plain text)
            txt_bm = tmp_path / "bmi.txt"
            txt_bm.write_text("BMI report: patient measurements verified.\n", encoding="utf-8")
            bm_res = scan_file(txt_bm, self.sig_db)
            self.assertEqual(bm_res.detected_type, "TEXT")
            self.assertEqual(bm_res.status, "MATCH")

            txt_mz = tmp_path / "mz_notes.txt"
            txt_mz.write_text("MZ header notes for lecture 06.\n", encoding="utf-8")
            mz_res = scan_file(txt_mz, self.sig_db)
            self.assertEqual(mz_res.detected_type, "TEXT")
            self.assertEqual(mz_res.status, "MATCH")

            # UTF-16 BOM text file
            utf16_txt = tmp_path / "powershell.log"
            utf16_txt.write_bytes("Windows log entry OK\r\n".encode("utf-16"))
            utf16_res = scan_file(utf16_txt, self.sig_db)
            self.assertEqual(utf16_res.detected_type, "TEXT")
            self.assertEqual(utf16_res.status, "MATCH")

            # Indented lowercase HTML detection
            html_file = tmp_path / "index.html"
            html_file.write_text("   \n<!doctype html>\n<html><body>Hi</body></html>", encoding="utf-8")
            html_res = scan_file(html_file, self.sig_db)
            self.assertEqual(html_res.detected_type, "HTML")
            self.assertEqual(html_res.status, "MATCH")

            # Read file header helper
            raw, hex_str = read_file_header(tar_file, num_bytes=4)
            self.assertEqual(raw, b"\x00\x00\x00\x00")
            self.assertEqual(hex_str, "00 00 00 00")

    def test_scan_sample_dataset_detects_all_disguises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample_dir = Path(tmp) / "evidence"
            info = create_sample_dataset(sample_dir)
            results = scan_directory(sample_dir, sig_db=self.sig_db)
            mismatches = get_mismatched_files(results)

            self.assertEqual(len(results), info["total_created"])
            self.assertEqual(len(mismatches), info["disguised_created"])

            by_name = {r.file_name: r for r in results}
            self.assertEqual(by_name["holiday.jpg"].detected_type, "ZIP")
            self.assertTrue(by_name["holiday.jpg"].is_mismatch)
            self.assertEqual(by_name["tax_receipt.pdf"].detected_type, "EXE")
            self.assertEqual(by_name["tax_receipt.pdf"].risk_level, "Critical")
            self.assertEqual(by_name["budget_sheet.xlsx"].detected_type, "ZIP")
            self.assertTrue(by_name["budget_sheet.xlsx"].is_mismatch)
            self.assertEqual(by_name["project_brief.docx"].detected_type, "DOCX")
            self.assertFalse(by_name["project_brief.docx"].is_mismatch)
            self.assertEqual(by_name["hidden_payload"].detected_type, "EXE")
            self.assertTrue(by_name["hidden_payload"].is_mismatch)
            self.assertEqual(by_name["README"].status, "MATCH")
            self.assertEqual(by_name["empty_placeholder.log"].status, "EMPTY")
            self.assertEqual(by_name["encrypted_vault.bin"].status, "UNKNOWN")
            self.assertEqual(by_name["encrypted_vault.bin"].claimed_type, "BIN")

    def test_scan_directory_validation_and_non_recursive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "top.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00")
            sub = root / "sub"
            sub.mkdir()
            (sub / "nested.pdf").write_bytes(b"%PDF-1.7\n")

            top_only = scan_directory(root, sig_db=self.sig_db, recursive=False)
            self.assertEqual([r.file_name for r in top_only], ["top.png"])

            with self.assertRaises(FileNotFoundError):
                scan_directory(root / "missing_dir", sig_db=self.sig_db)
            with self.assertRaises(NotADirectoryError):
                scan_directory(root / "top.png", sig_db=self.sig_db)

    def test_scan_directory_records_unreadable_subdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            locked = root / "locked_folder"
            locked.mkdir()

            def _fake_walk(_top, onerror=None):
                if onerror is not None:
                    onerror(PermissionError(13, "Access denied", str(locked)))
                return iter([(str(root), [], [])])

            with patch("src.scanner.os.walk", side_effect=_fake_walk):
                results = scan_directory(root, sig_db=self.sig_db)
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0].status, "UNREADABLE")
            self.assertIn("Unreadable directory", results[0].notes)

    def test_zip_disambiguation_epub_vs_jar_and_large_zip(self) -> None:
        import zipfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # EPUB containing META-INF/container.xml must be EPUB, NOT JAR!
            epub_path = root / "book.epub"
            with zipfile.ZipFile(epub_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("META-INF/container.xml", "<container/>")
                zf.writestr("mimetype", "application/epub+zip")
                zf.writestr("OEBPS/content.opf", "<package/>")
            epub_res = scan_file(epub_path, self.sig_db)
            self.assertEqual(epub_res.detected_type, "EPUB")
            self.assertEqual(epub_res.status, "MATCH")
            self.assertFalse(epub_res.is_mismatch)

            # Large DOCX with > 50 entries before word/document.xml must still detect DOCX!
            docx_path = root / "large_report.docx"
            with zipfile.ZipFile(docx_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for i in range(55):
                    zf.writestr(f"media/img_{i:03d}.bin", b"\x00\x01\x02")
                zf.writestr("word/document.xml", "<w:document/>")
            docx_res = scan_file(docx_path, self.sig_db)
            self.assertEqual(docx_res.detected_type, "DOCX")
            self.assertEqual(docx_res.status, "MATCH")

    def test_scan_directory_progress_and_cancel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample_dir = Path(tmp) / "sample"
            create_sample_dataset(sample_dir)

            ticks: list[tuple[int, int, str]] = []
            results = scan_directory(
                sample_dir,
                sig_db=self.sig_db,
                progress_callback=lambda c, t, n: ticks.append((c, t, n)),
            )
            self.assertEqual(len(ticks), len(results))
            self.assertEqual(ticks[-1][0], ticks[-1][1])

            # Early cancellation stops after 3 files
            seen = 0

            def _stop_after_three() -> bool:
                return seen >= 3

            def _count(_c: int, _t: int, _n: str) -> None:
                nonlocal seen
                seen += 1

            partial = scan_directory(
                sample_dir,
                sig_db=self.sig_db,
                progress_callback=_count,
                cancel_check=_stop_after_three,
            )
            self.assertEqual(len(partial), 3)


class TestAnalyzerAndVisualizer(unittest.TestCase):
    """Tests for pandas analysis, matplotlib charts, and Markdown report generation."""

    def test_full_analysis_charts_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            evidence_dir = tmp_path / "evidence"
            out_dir = tmp_path / "output"
            create_sample_dataset(evidence_dir)
            results = scan_directory(evidence_dir)
            summary = analyze_results(results)

            self.assertEqual(summary.total_files, 27)
            self.assertEqual(summary.mismatched_files, 14)
            self.assertEqual(summary.empty_files, 1)
            self.assertEqual(summary.unknown_files, 1)
            self.assertEqual(summary.matched_files, 11)
            self.assertFalse(summary.mismatches_by_claimed_type.empty)
            self.assertFalse(summary.mismatches_by_real_type.empty)
            self.assertFalse(summary.top_folders.empty)
            # Downloads has 5 disguised files -> ranked #1
            self.assertEqual(summary.top_folders.iloc[0]["folder_label"], "Downloads")
            self.assertEqual(int(summary.top_folders.iloc[0]["disguised_files"]), 5)

            charts = generate_all_charts(summary, out_dir)
            self.assertEqual(len(charts), 4)
            for chart_path in charts.values():
                self.assertTrue(chart_path.is_file())
                self.assertTrue(chart_path.read_bytes().startswith(b"\x89PNG"))

            report_path = generate_forensic_report(
                summary,
                out_dir / "forensic_report.md",
                target_scanned=str(evidence_dir),
                chart_paths=charts,
            )
            self.assertTrue(report_path.is_file())
            report_text = report_path.read_text(encoding="utf-8")
            self.assertIn("holiday.jpg", report_text)
            self.assertIn("tax_receipt.pdf", report_text)
            self.assertIn("Downloads", report_text)

    def test_empty_and_zero_mismatch_resilience(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_empty = tmp_path / "empty_out"
            empty_summary = analyze_results([])
            self.assertEqual(empty_summary.total_files, 0)
            charts_empty = generate_all_charts(empty_summary, out_empty)
            for path in charts_empty.values():
                self.assertTrue(path.read_bytes().startswith(b"\x89PNG"))
            rep = generate_forensic_report(empty_summary, out_empty / "report.md")
            self.assertTrue(rep.is_file())

            # Clean folder with 0 mismatches
            clean_dir = tmp_path / "clean"
            clean_dir.mkdir()
            (clean_dir / "ok.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00")
            clean_results = scan_directory(clean_dir)
            clean_summary = analyze_results(clean_results)
            self.assertEqual(clean_summary.mismatched_files, 0)
            charts_clean = generate_all_charts(clean_summary, tmp_path / "clean_out")
            for path in charts_clean.values():
                self.assertTrue(path.read_bytes().startswith(b"\x89PNG"))


class TestCLI(unittest.TestCase):
    """End-to-end CLI argument and interactive menu tests."""

    def test_non_interactive_cli_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_dir = tmp_path / "sample"
            out_dir = tmp_path / "out"

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main.main(
                    [
                        "--generate-sample",
                        "--sample-dir",
                        str(sample_dir),
                        "--scan",
                        str(sample_dir),
                        "--output",
                        str(out_dir),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue((out_dir / "scan_results.csv").is_file())
            self.assertTrue((out_dir / "mismatched_files.csv").is_file())
            self.assertTrue((out_dir / "forensic_report.md").is_file())
            self.assertTrue((out_dir / "mismatch_bar_chart.png").is_file())

            buf_single = io.StringIO()
            with redirect_stdout(buf_single):
                rc_single = cli_main.main(["--file", str(sample_dir / "Pictures/Vacation/holiday.jpg")])
            self.assertEqual(rc_single, 0)
            self.assertIn("MISMATCH", buf_single.getvalue())
            self.assertIn("ZIP", buf_single.getvalue())

    def test_interactive_menu_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_dir = tmp_path / "sample"
            out_dir = tmp_path / "out"
            create_sample_dataset(sample_dir)

            user_inputs = iter(
                [
                    "99",  # invalid menu option
                    "6",  # view signature database
                    "2",  # check single file
                    f'"{sample_dir / "Pictures" / "Vacation" / "holiday.jpg"}"',
                    "1",  # scan folder
                    str(sample_dir),
                    "y",  # recursive
                    "y",  # export artifacts
                    "3",  # view mismatched files
                    "n",  # skip inspecting a row
                    "4",  # regenerate report & charts
                    "0",  # exit
                ]
            )
            buf = io.StringIO()
            with patch("builtins.input", side_effect=lambda _prompt="": next(user_inputs)):
                with redirect_stdout(buf):
                    rc = cli_main.main(["--output", str(out_dir)])
            self.assertEqual(rc, 0)
            output_text = buf.getvalue()
            self.assertIn("Invalid selection", output_text)
            self.assertIn("holiday.jpg", output_text)
            self.assertIn("DISGUISED / MISMATCHED FILES", output_text)


class TestDesktopGUI(unittest.TestCase):
    """Headless PySide6 GUI integration tests verifying all 6 views and workflows."""

    @classmethod
    def setUpClass(cls) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        cls.app = QApplication.instance() or QApplication([])

    def test_gui_full_workflow_and_theme_switching(self) -> None:
        from src.gui.app import FileSignMainWindow
        from src.gui.widgets import build_hex_dump_html

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_dir = tmp_path / "sample"
            out_dir = tmp_path / "out"
            create_sample_dataset(sample_dir)

            window = FileSignMainWindow(output_dir=out_dir)
            try:
                results = scan_directory(sample_dir, sig_db=window._sig_db)
                summary = analyze_results(results)
                window._apply_scan_results(results, summary, str(sample_dir))

                # Verify all 6 views render and switch cleanly
                for page_idx in range(6):
                    window.switch_page(page_idx)
                    self.app.processEvents()
                    self.assertEqual(window._stack.currentIndex(), page_idx)

                # Verify Evidence Explorer filtering
                window._evidence_view.apply_status_filter("MISMATCH")
                self.assertEqual(window._evidence_view._table.rowCount(), 14)

                window._evidence_view._search_edit.setText("holiday.jpg")
                self.assertEqual(window._evidence_view._table.rowCount(), 1)

                # Verify Single File Lab inspection
                holiday = sample_dir / "Pictures" / "Vacation" / "holiday.jpg"
                window._open_path_in_lab(str(holiday))
                self.assertEqual(window._stack.currentIndex(), 2)
                self.assertIsNotNone(window._lab_view._current_result)
                self.assertEqual(window._lab_view._current_result.detected_type, "ZIP")
                self.assertTrue(window._lab_view._current_result.is_mismatch)

                # Verify hex dump highlighting for prefix and compound offset signatures
                hex_html_zip = build_hex_dump_html(b"PK\x03\x04\x14\x00", "504B0304", is_mismatch=True)
                self.assertIn("#881337", hex_html_zip)
                hex_html_wav = build_hex_dump_html(
                    b"RIFF$\x00\x00\x00WAVEfmt ", "52494646@0+57415645@8", is_mismatch=False
                )
                self.assertIn("#0C4A6E", hex_html_wav)

                # Verify Dark <-> Light theme toggle without exceptions
                window.toggle_theme()
                self.assertFalse(window._theme.is_dark)
                window.toggle_theme()
                self.assertTrue(window._theme.is_dark)

                # Verify report markdown populated
                self.assertIn("holiday.jpg", window._report_view._markdown)
                self.assertIn("FileSign Digital Forensics Investigation Report", window._report_view._markdown)

                # Verify signature DB view populated
                self.assertGreaterEqual(window._sigdb_view._table.rowCount(), 40)
            finally:
                window.close()


if __name__ == "__main__":
    unittest.main()
