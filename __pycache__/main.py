"""FileSign — File Signature Verifier for Disguised Files (Group 06).

Interactive digital forensics CLI and command-line runner for detecting
extension-spoofed files via raw magic-byte verification, pandas analysis,
matplotlib/seaborn visualization, and automated forensic reporting.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Sequence

from scripts.generate_test_data import DEFAULT_SAMPLE_DIR, create_sample_dataset
from src.analyzer import AnalysisSummary, analyze_results
from src.file_handler import (
    DEFAULT_OUTPUT_DIR,
    DEFAULT_SIGNATURES_PATH,
    ScanResult,
    SignatureDatabase,
    export_results_to_csv,
    load_results_from_csv,
    load_signatures,
)
from src.scanner import get_mismatched_files, scan_directory, scan_file
from src.visualizer import generate_all_charts, generate_forensic_report


def _supports_color() -> bool:
    """Enable ANSI colors only on TTYs that support them."""
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


USE_COLOR = _supports_color()


def _style(text: str, code: str) -> str:
    """Wrap text in ANSI SGR color code when supported."""
    if not USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def _fmt_bytes(num_bytes: int) -> str:
    if num_bytes < 0:
        return "N/A"
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    return text[: max(1, width - 3)] + "..."


def _clean_user_path(raw: str) -> str:
    """Strip surrounding whitespace and drag-and-drop quotes from user path input."""
    cleaned = raw.strip()
    if len(cleaned) >= 2 and (
        (cleaned[0] == '"' and cleaned[-1] == '"')
        or (cleaned[0] == "'" and cleaned[-1] == "'")
    ):
        cleaned = cleaned[1:-1].strip()
    return os.path.expanduser(cleaned)


def _prompt_yes_no(prompt_text: str, default: bool = True) -> bool:
    """Prompt user for a yes/no choice with strict validation."""
    suffix = "[Y/n]" if default else "[y/N]"
    while True:
        raw = input(f"{prompt_text} {suffix}: ").strip().lower()
        if not raw:
            return default
        if raw in {"y", "yes"}:
            return True
        if raw in {"n", "no"}:
            return False
        print(_style("Please enter 'y' or 'n'.", "33"))


def _prompt_directory(default_dir: Path | None = None) -> Path | None:
    """Prompt until user enters a valid directory path or cancels with 'q'."""
    has_default = default_dir is not None and default_dir.is_dir()
    hint = f" [Enter = {default_dir.name}]" if has_default else ""
    while True:
        raw = input(f"Enter folder path to scan{hint} (or 'q' to cancel): ")
        cleaned = _clean_user_path(raw)
        if cleaned.lower() in {"q", "quit", "cancel", "back"}:
            return None
        if not cleaned:
            if has_default and default_dir is not None:
                return default_dir
            print(_style("Input cannot be empty. Enter a valid directory path or 'q'.", "33"))
            continue

        candidate = Path(cleaned)
        if not candidate.exists():
            print(_style(f"Path not found: {candidate}", "31"))
            continue
        if not candidate.is_dir():
            print(_style(f"Expected a directory, but got a file: {candidate}", "31"))
            continue
        return candidate.resolve()


def _prompt_file() -> Path | None:
    """Prompt until user enters a valid file path or cancels with 'q'."""
    while True:
        raw = input("Enter file path to verify (or 'q' to cancel): ")
        cleaned = _clean_user_path(raw)
        if cleaned.lower() in {"q", "quit", "cancel", "back"}:
            return None
        if not cleaned:
            print(_style("Input cannot be empty. Enter a valid file path or 'q'.", "33"))
            continue

        candidate = Path(cleaned)
        if not (candidate.exists() or candidate.is_symlink()):
            print(_style(f"File not found: {candidate}", "31"))
            continue
        if candidate.is_dir():
            print(_style(f"Expected a file, but got a directory: {candidate}", "31"))
            continue
        return candidate.resolve()


def _status_badge(status: str) -> str:
    colors = {
        "MATCH": "32",
        "MISMATCH": "31;1",
        "UNKNOWN": "33",
        "EMPTY": "36",
        "UNREADABLE": "35",
    }
    return _style(status, colors.get(status, "0"))


def print_banner(sig_db: SignatureDatabase) -> None:
    """Print the FileSign header banner."""
    print()
    print(_style("=" * 76, "34;1"))
    print(_style("  FileSign (Group 06) — File Signature Verifier for Disguised Files", "36;1"))
    print(_style("  Digital Forensics Magic-Byte Inspector, Analyzer & Report Generator", "37"))
    print(_style("=" * 76, "34;1"))
    print(
        f"  Loaded {len(sig_db.hex_signatures)} prefix hex signatures + "
        f"{len(sig_db.offset_signatures)} offset rules "
        f"({len(sig_db.file_types)} file types)"
    )
    print()


def print_single_file_report(result: ScanResult, sig_db: SignatureDatabase) -> None:
    """Render a detailed single-file forensic verification card."""
    type_meta = sig_db.file_types.get(result.detected_type, {})
    desc = type_meta.get("description", "Unknown / Unregistered")
    category = type_meta.get("category", "N/A")

    print()
    print(_style("-" * 72, "34"))
    print(_style("  SINGLE FILE FORENSIC INSPECTION", "1"))
    print(_style("-" * 72, "34"))
    print(f"  File Name         : {result.file_name}")
    print(f"  Full Path         : {result.file_path}")
    size_display = (
        f"{_fmt_bytes(result.file_size)} ({result.file_size} bytes)"
        if result.file_size >= 0
        else "Unavailable (locked / unreadable)"
    )
    print(f"  File Size         : {size_display}")
    print(f"  Claimed Extension : {result.claimed_extension} (Type: {result.claimed_type})")
    print(f"  True File Type    : {result.detected_type} ({desc} | Category: {category})")
    print(f"  Matched Signature : {result.matched_signature or 'None'}")
    print(f"  Leading Hex Bytes : {result.header_hex or '(none)'}")
    print(f"  Verification      : {_status_badge(result.status)}")
    print(f"  Risk Severity     : {result.risk_level}")
    print(f"  Forensic Notes    : {result.notes}")
    print(_style("-" * 72, "34"))
    print()


def print_mismatches_table(mismatches: Sequence[ScanResult]) -> None:
    """Display a formatted table of all disguised / mismatched files."""
    print()
    if not mismatches:
        print(_style("  [OK] No disguised or mismatched files found.", "32;1"))
        print()
        return

    print(_style(f"  DISGUISED / MISMATCHED FILES ({len(mismatches)} found)", "31;1"))
    header = (
        f"  {'#':>3}  {'File Name':<24}  {'Claimed':<8}  {'Real':<8}  "
        f"{'Risk':<8}  {'Size':>9}  {'Folder'}"
    )
    print(_style("-" * 100, "34"))
    print(_style(header, "1"))
    print(_style("-" * 100, "34"))

    for idx, item in enumerate(mismatches, start=1):
        folder_name = Path(item.folder_path).name or item.folder_path
        row = (
            f"  {idx:>3}  {_truncate(item.file_name, 24):<24}  "
            f"{_truncate(item.claimed_type, 8):<8}  "
            f"{_truncate(item.detected_type, 8):<8}  "
            f"{_truncate(item.risk_level, 8):<8}  "
            f"{_fmt_bytes(item.file_size):>9}  "
            f"{_truncate(folder_name, 28)}"
        )
        print(row)
    print(_style("-" * 100, "34"))
    print()


def print_analysis_summary(summary: AnalysisSummary) -> None:
    """Print key forensic metrics and pandas breakdown tables to the terminal."""
    print()
    print(_style("=" * 76, "34"))
    print(_style("  FORENSIC ANALYSIS SUMMARY (PANDAS)", "1"))
    print(_style("=" * 76, "34"))
    print(f"  Total Files Scanned : {summary.total_files}")
    print(f"  Verified Matches    : {_style(str(summary.matched_files), '32')}")
    print(
        f"  Disguised Files     : "
        f"{_style(f'{summary.mismatched_files} ({summary.mismatch_rate_pct:.2f}%)', '31;1')}"
    )
    print(f"  Unknown Signatures  : {summary.unknown_files}")
    print(f"  Empty Files (0 B)   : {summary.empty_files}")
    print(f"  Unreadable Files    : {summary.unreadable_files}")
    print(f"  Total Volume        : {_fmt_bytes(summary.total_bytes)}")

    if not summary.mismatches_by_claimed_type.empty:
        print()
        print(_style("  Mismatches by Claimed Type (Disguise Extensions):", "33;1"))
        for _, row in summary.mismatches_by_claimed_type.iterrows():
            print(
                f"    - {row['claimed_type']:<10} : {int(row['mismatch_count']):>3} files "
                f"({row['percentage']:.1f}%)"
            )

    if not summary.mismatches_by_real_type.empty:
        print()
        print(_style("  Mismatches by Real Type (Hidden Payloads):", "31;1"))
        for _, row in summary.mismatches_by_real_type.iterrows():
            print(
                f"    - {row['detected_type']:<10} : {int(row['mismatch_count']):>3} files "
                f"({row['percentage']:.1f}%)"
            )

    if not summary.top_folders.empty:
        print()
        print(_style("  Top Folders with Disguised Files:", "36;1"))
        for _, row in summary.top_folders.iterrows():
            print(
                f"    - {row['folder_label']:<28} : "
                f"{int(row['disguised_files'])}/{int(row['total_files'])} disguised "
                f"({row['disguise_rate_pct']:.1f}%)"
            )

    print(_style("=" * 76, "34"))
    print()


def export_forensic_bundle(
    results: Sequence[ScanResult],
    summary: AnalysisSummary,
    target_label: str,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
) -> dict[str, Path]:
    """Export CSV logs, PNG charts, and the Markdown forensic report to output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)

    all_csv = export_results_to_csv(results, output_dir / "scan_results.csv")
    mismatches = get_mismatched_files(results)
    mismatch_csv = export_results_to_csv(mismatches, output_dir / "mismatched_files.csv")

    csv_paths = {
        "Full Scan CSV": all_csv,
        "Mismatched Files CSV": mismatch_csv,
    }
    chart_paths = generate_all_charts(summary, output_dir)
    report_path = generate_forensic_report(
        summary=summary,
        output_path=output_dir / "forensic_report.md",
        target_scanned=target_label,
        chart_paths=chart_paths,
        csv_paths=csv_paths,
    )

    artifacts: dict[str, Path] = {}
    artifacts.update(csv_paths)
    artifacts.update(chart_paths)
    artifacts["Forensic Report"] = report_path
    return artifacts


def print_exported_artifacts(artifacts: dict[str, Path]) -> None:
    """Display saved output artifact paths."""
    print(_style("  Generated Forensic Output Artifacts:", "32;1"))
    for label, path in artifacts.items():
        print(f"    - {label:<24}: {path}")
    print()


def _print_supported_signatures(sig_db: SignatureDatabase) -> None:
    """Display the loaded hex signature table grouped cleanly."""
    print()
    print(_style("  SUPPORTED MAGIC BYTE SIGNATURES (config/signatures.json)", "1"))
    print(_style("-" * 76, "34"))
    print(f"  {'File Type':<10}  {'Category':<12}  {'Sample Hex Prefix':<22}  {'Extensions'}")
    print(_style("-" * 76, "34"))

    sample_hex_by_type: dict[str, str] = {}
    for hx, ftype in sig_db.hex_signatures.items():
        sample_hex_by_type.setdefault(ftype, hx)
    for rule in sig_db.offset_signatures:
        sample_hex_by_type.setdefault(
            str(rule["file_type"]),
            f"{rule['prefix_hex']}@{rule['offset']}",
        )

    for ftype, meta in sorted(sig_db.file_types.items()):
        exts = ", ".join(f".{e}" for e in meta["extensions"][:5])
        if len(meta["extensions"]) > 5:
            exts += ", ..."
        hx = sample_hex_by_type.get(ftype, "TEXT_HEURISTIC")
        print(f"  {ftype:<10}  {meta['category']:<12}  {_truncate(hx, 22):<22}  {exts}")
    print(_style("-" * 76, "34"))
    print()


def _load_or_prompt_session_results(
    last_results: list[ScanResult],
    last_target: str,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
) -> tuple[list[ScanResult], str]:
    """Return active results or offer to load scan_results.csv from output_dir if available."""
    if last_results:
        return last_results, last_target

    default_csv = output_dir / "scan_results.csv"
    if default_csv.is_file():
        print(f"No scan run in current session yet, but found saved results at: {default_csv}")
        if _prompt_yes_no("Load saved scan results from CSV?", default=True):
            try:
                loaded = load_results_from_csv(default_csv)
                return loaded, str(default_csv)
            except (OSError, ValueError) as exc:
                print(_style(f"Failed to load saved CSV: {exc}", "31"))
    else:
        print(_style("No scan results available yet. Please scan a folder first (Option 1).", "33"))
    return [], ""


def _launch_desktop_gui(
    signatures_path: Path = DEFAULT_SIGNATURES_PATH,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    initial_scan_dir: Path | None = None,
) -> int:
    """Launch the PySide6 desktop GUI application."""
    try:
        from src.gui.app import launch_gui
    except ImportError as exc:
        print(
            _style(
                f"GUI dependencies are not installed ({exc}). "
                "Install PySide6 via 'pip install -r requirements.txt'.",
                "31",
            ),
            file=sys.stderr,
        )
        return 1

    return launch_gui(
        signatures_path=signatures_path,
        output_dir=output_dir,
        initial_scan_dir=initial_scan_dir,
    )


def run_interactive_menu(
    sig_db: SignatureDatabase,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    signatures_path: Path = DEFAULT_SIGNATURES_PATH,
) -> int:
    """Run the interactive FileSign CLI menu loop."""
    print_banner(sig_db)

    last_results: list[ScanResult] = []
    last_summary: AnalysisSummary | None = None
    last_target = ""

    while True:
        print(_style("  MAIN MENU", "1"))
        print("  [1] Scan a folder for disguised files")
        print("  [2] Check a single file signature")
        print("  [3] View list of mismatched files")
        print("  [4] Generate charts & forensic report")
        print("  [5] Generate sample forensic evidence dataset")
        print("  [6] View supported signature database")
        print("  [7] Launch Desktop GUI")
        print("  [0] Exit")
        print()

        try:
            choice = input("Select an option (0-7): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting FileSign.")
            return 0

        if choice == "1":
            folder = _prompt_directory(DEFAULT_SAMPLE_DIR)
            if folder is None:
                continue
            recursive = _prompt_yes_no("Scan subdirectories recursively?", default=True)
            print(f"\nScanning '{folder}'...")
            try:
                results = scan_directory(
                    folder,
                    sig_db=sig_db,
                    recursive=recursive,
                    exclude_dirs={".git", ".venv", "__pycache__"},
                )
            except (FileNotFoundError, NotADirectoryError, OSError) as exc:
                print(_style(f"Scan error: {exc}", "31"))
                continue

            if not results:
                print(_style("No files found in the selected directory.", "33"))
                continue

            summary = analyze_results(results)
            last_results = results
            last_summary = summary
            last_target = str(folder)

            print_analysis_summary(summary)
            print_mismatches_table(get_mismatched_files(results))

            if _prompt_yes_no(f"Export CSVs, PNG charts & forensic report to '{output_dir}'?", default=True):
                try:
                    artifacts = export_forensic_bundle(
                        results, summary, target_label=last_target, output_dir=output_dir
                    )
                    print_exported_artifacts(artifacts)
                except OSError as exc:
                    print(_style(f"Export failed: {exc}", "31"))

        elif choice == "2":
            target_file = _prompt_file()
            if target_file is None:
                continue
            result = scan_file(target_file, sig_db=sig_db)
            print_single_file_report(result, sig_db)

        elif choice == "3":
            results, target = _load_or_prompt_session_results(
                last_results, last_target, output_dir=output_dir
            )
            if not results:
                continue
            last_results = results
            last_target = target
            mismatches = get_mismatched_files(results)
            print_mismatches_table(mismatches)

            if mismatches and _prompt_yes_no("Inspect a mismatched file in detail?", default=False):
                raw_idx = input(f"Enter row number (1-{len(mismatches)}): ").strip()
                if raw_idx.isdigit() and 1 <= int(raw_idx) <= len(mismatches):
                    print_single_file_report(mismatches[int(raw_idx) - 1], sig_db)
                else:
                    print(_style("Invalid row number.", "33"))

        elif choice == "4":
            results, target = _load_or_prompt_session_results(
                last_results, last_target, output_dir=output_dir
            )
            if not results:
                continue
            last_results = results
            last_target = target
            last_summary = analyze_results(results)
            print_analysis_summary(last_summary)
            try:
                artifacts = export_forensic_bundle(
                    results, last_summary, target_label=last_target, output_dir=output_dir
                )
                print_exported_artifacts(artifacts)
            except OSError as exc:
                print(_style(f"Failed to generate report/charts: {exc}", "31"))

        elif choice == "5":
            info = create_sample_dataset(DEFAULT_SAMPLE_DIR)
            print()
            print(_style(f"Sample dataset created at: {info['sample_dir']}", "32;1"))
            print(
                f"Total files: {info['total_created']} | "
                f"Disguised: {info['disguised_created']} | "
                f"Authentic/Edge-case: {info['authentic_or_edge_created']}"
            )
            print("Tip: Choose Option [1] and press Enter to scan it immediately.\n")

        elif choice == "6":
            _print_supported_signatures(sig_db)

        elif choice == "7":
            _launch_desktop_gui(signatures_path=signatures_path, output_dir=output_dir)

        elif choice == "0":
            print("Goodbye. Stay forensic!")
            return 0

        else:
            print(_style("Invalid selection. Please enter a number from 0 to 7.", "33"))


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser supporting both interactive and automated modes."""
    parser = argparse.ArgumentParser(
        prog="FileSign",
        description="FileSign — Digital Forensics File Signature Verifier for Disguised Files",
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="Launch the FileSign desktop graphical interface.",
    )
    parser.add_argument(
        "--scan",
        type=Path,
        help="Scan a folder non-interactively, export CSVs/charts/report, and print summary.",
    )
    parser.add_argument(
        "--file",
        type=Path,
        help="Verify a single file's magic signature non-interactively.",
    )
    parser.add_argument(
        "--non-recursive",
        action="store_true",
        help="Scan only the top-level directory when using --scan.",
    )
    parser.add_argument(
        "--generate-sample",
        action="store_true",
        help="Create the sample forensic evidence folder and exit (or combine with --scan / --gui).",
    )
    parser.add_argument(
        "--sample-dir",
        type=Path,
        default=DEFAULT_SAMPLE_DIR,
        help=f"Target directory for --generate-sample (default: {DEFAULT_SAMPLE_DIR})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help=f"Directory for exported CSVs, PNG charts, and forensic report (default: {DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--signatures",
        type=Path,
        default=DEFAULT_SIGNATURES_PATH,
        help=f"Path to JSON signature table (default: {DEFAULT_SIGNATURES_PATH})",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Program entry point."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.generate_sample:
        info = create_sample_dataset(args.sample_dir)
        print(
            f"Generated sample dataset at {info['sample_dir']} "
            f"({info['total_created']} files, {info['disguised_created']} disguised)."
        )
        if not args.scan and not args.file and not args.gui:
            return 0

    if args.gui:
        return _launch_desktop_gui(
            signatures_path=args.signatures,
            output_dir=args.output,
            initial_scan_dir=args.scan or (args.sample_dir if args.generate_sample else None),
        )

    try:
        sig_db = load_signatures(args.signatures)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    if args.file is not None:
        if not (args.file.exists() or args.file.is_symlink()) or args.file.is_dir():
            print(f"Error: '{args.file}' is not an existing file.", file=sys.stderr)
            return 1
        result = scan_file(args.file, sig_db=sig_db)
        print_single_file_report(result, sig_db)
        return 0

    if args.scan is not None:
        if not args.scan.exists() or not args.scan.is_dir():
            print(f"Error: '{args.scan}' is not an existing directory.", file=sys.stderr)
            return 1
        results = scan_directory(
            args.scan,
            sig_db=sig_db,
            recursive=not args.non_recursive,
            exclude_dirs={".git", ".venv", "__pycache__"},
        )
        summary = analyze_results(results)
        print_analysis_summary(summary)
        print_mismatches_table(get_mismatched_files(results))
        artifacts = export_forensic_bundle(
            results, summary, target_label=str(args.scan.resolve()), output_dir=args.output
        )
        print_exported_artifacts(artifacts)
        return 0

    return run_interactive_menu(
        sig_db, output_dir=args.output, signatures_path=args.signatures
    )


if __name__ == "__main__":
    raise SystemExit(main())
