"""Standalone entry point for launching the FileSign Desktop GUI."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Sequence

from src.file_handler import DEFAULT_OUTPUT_DIR, DEFAULT_SIGNATURES_PATH
from src.gui.app import launch_gui


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="FileSign GUI",
        description="Launch the FileSign Desktop Digital Forensics GUI.",
    )
    parser.add_argument(
        "--scan",
        type=Path,
        default=None,
        help="Optional directory to automatically scan on launch.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help=f"Output folder for exported artifacts (default: {DEFAULT_OUTPUT_DIR}).",
    )
    parser.add_argument(
        "--signatures",
        type=Path,
        default=DEFAULT_SIGNATURES_PATH,
        help=f"Path to signatures.json (default: {DEFAULT_SIGNATURES_PATH}).",
    )
    args = parser.parse_args(argv)
    return launch_gui(
        signatures_path=args.signatures,
        output_dir=args.output,
        initial_scan_dir=args.scan,
    )


if __name__ == "__main__":
    raise SystemExit(main())
