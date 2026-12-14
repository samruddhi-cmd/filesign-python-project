# FileSign — File Signature Verifier for Disguised Files (Group 06)

**FileSign** is a Python digital forensics CLI tool that detects disguised files whose extensions do not match their true binary content. Suspects frequently evade naive filename filters by renaming archives, executables, or databases to harmless extensions (for example, renaming a `.zip` archive to `holiday.jpg`). FileSign reads raw leading bytes (magic numbers) in binary mode, verifies them against a JSON-driven signature database, performs `pandas` forensic aggregation, produces publication-grade `matplotlib`/`seaborn` charts, and compiles a Markdown investigation report.

## Features

- **Binary Magic-Byte Verification (`src/scanner.py`):** Reads raw leading bytes in `"rb"` mode, matches prefix and offset-based signatures (`RIFF` WAV/AVI/WEBP, ISO-BMFF `MP4`/`MOV`/`M4A`, `TAR ustar`), disambiguates ZIP-based Office/mobile packages (`DOCX`, `XLSX`, `PPTX`, `APK`, `JAR`, `EPUB`), and guards 2-byte ASCII headers (`MZ`, `BM`) against plain-text false positives.
- **JSON Signature Database (`config/signatures.json`):** Stores an extensible `hex_signatures` dictionary (`hex bytes -> file type`), offset rules, and file-type metadata.
- **Resilient File Handling (`src/file_handler.py`):** Uses immutable `ScanResult` `NamedTuple` records, safely handles 0-byte empty files, broken symlinks, and locked/permission-denied files, and exports/imports UTF-8 CSVs.
- **Pandas Forensic Analytics (`src/analyzer.py`):** Computes mismatch rates, breakdowns by claimed cover type and true hidden type, `(Real -> Claimed)` disguise pairs, real-vs-claimed count comparisons, and top folders containing disguised files.
- **Automated Charts & Report (`src/visualizer.py`):** Generates `mismatch_bar_chart.png`, `real_vs_claimed_comparison.png`, `file_type_pie_chart.png`, `top_disguised_folders.png`, and `forensic_report.md`.
- **Desktop GUI (`gui.py` / `src/gui/`):** Premium dark/light PySide6 desktop interface featuring an executive KPI dashboard, filterable Evidence Explorer with live magic-byte Hex/ASCII inspector, drag-and-drop Single File Binary Lab (with SHA-256), live embedded Matplotlib analytics, rendered forensic report viewer, and searchable Signature Database browser.
- **Interactive Menu & CLI Mode (`main.py`):** Guided menu with strict path/choice validation plus non-interactive flags (`--scan`, `--file`, `--gui`, `--generate-sample`) for automation.

## Project Structure

```text
FileSign/
├── main.py                     # Entry point & interactive CLI menu (--gui, --scan, --file)
├── gui.py                      # Standalone PySide6 desktop GUI launcher
├── config/
│   └── signatures.json         # Known file signatures (hex magic numbers -> file type)
├── src/
│   ├── __init__.py
│   ├── scanner.py              # Core binary header reading, signature lookup, & mismatch logic
│   ├── file_handler.py         # JSON loading, CSV exporting, & error handling
│   ├── analyzer.py             # Pandas data analysis (mismatches by type, top folders)
│   ├── visualizer.py           # Matplotlib/Seaborn charts & automated forensic report generator
│   └── gui/                    # Premium PySide6 desktop GUI (theme, icons, widgets, charts, views, app)
├── scripts/
│   └── generate_test_data.py   # Creates a realistic sample folder with real & disguised files
├── tests/
│   └── test_filesign.py        # Unit, CLI, and headless PySide6 GUI integration test suite
├── output/                     # Generated CSVs, PNG charts, and forensic report
├── requirements.txt
└── README.md
```

## Setup

Python **3.10+** is required.

```bash
python -m venv .venv
```

Activate or use the virtual environment directly:

- **Windows PowerShell:**
  ```powershell
  .\.venv\Scripts\python.exe -m pip install -r requirements.txt
  ```
- **macOS / Linux:**
  ```bash
  .venv/bin/pip install -r requirements.txt
  ```

## Usage

### 1. Generate Sample Forensic Evidence

```powershell
.\.venv\Scripts\python.exe scripts/generate_test_data.py
```

This creates `sample_evidence/` with realistic folders (`Documents`, `Pictures/Vacation`, `Downloads`, `System_Temp`) containing authentic files, disguised executables/archives/databases (including `holiday.jpg` hiding a `.zip`), a `0`-byte empty file, and an unknown encrypted binary sample.

### 2. Launch the Desktop GUI

```powershell
.\.venv\Scripts\python.exe gui.py
```

Or launch via `main.py` (optionally auto-scanning a folder on startup):

```powershell
.\.venv\Scripts\python.exe main.py --gui
.\.venv\Scripts\python.exe main.py --gui --scan sample_evidence
```

### 3. Run Interactive CLI Menu

```powershell
.\.venv\Scripts\python.exe main.py
```

Menu options let you:
1. Scan a folder for disguised files (recursive or top-level)
2. Check a single file's magic signature and raw hex header
3. View and inspect the list of mismatched files
4. Generate PNG charts and the Markdown forensic report
5. Generate the sample forensic dataset
6. View the loaded signature database

### 4. Non-Interactive CLI Flags

```powershell
# Scan a folder and export CSVs, charts, and forensic report to output/
.\.venv\Scripts\python.exe main.py --scan sample_evidence

# Inspect a single suspect file
.\.venv\Scripts\python.exe main.py --file sample_evidence/Pictures/Vacation/holiday.jpg

# Generate sample data and scan in one command
.\.venv\Scripts\python.exe main.py --generate-sample --scan sample_evidence
```

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Output Artifacts (`output/`)

- `scan_results.csv` — Complete verification log for every scanned file
- `mismatched_files.csv` — Filtered evidence table of disguised files
- `mismatch_bar_chart.png` — Mismatches broken down by claimed cover type and true hidden type
- `real_vs_claimed_comparison.png` — Claimed vs true file-type counts highlighting spoofing skew
- `file_type_pie_chart.png` — Composition of true detected file types
- `top_disguised_folders.png` — Ranking of folders with the highest disguised file counts
- `forensic_report.md` — Executive forensic report summarizing findings and linking artifacts
