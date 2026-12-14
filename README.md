<div align="center">

# 🛡️ FileSign

### File Signature Verifier for Disguised Files

**Unmask the file. Verify the evidence.**

A Python-based digital forensics tool that detects disguised files by comparing their actual binary signatures with their claimed file extensions.

<br>

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![PySide6](https://img.shields.io/badge/GUI-PySide6-41CD52?style=for-the-badge&logo=qt&logoColor=white)
![Pandas](https://img.shields.io/badge/Analytics-Pandas-150458?style=for-the-badge&logo=pandas&logoColor=white)
![Digital Forensics](https://img.shields.io/badge/Domain-Digital_Forensics-00A99D?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Completed-success?style=for-the-badge)

<br>

**Group 06 | Digital Forensics Project**

</div>

---

## 📌 Table of Contents

- [Overview](#-overview)
- [The Problem](#-the-problem)
- [Key Features](#-key-features)
- [How FileSign Works](#-how-filesign-works)
- [Technology Stack](#-technology-stack)
- [Project Structure](#-project-structure)
- [Installation](#-installation)
- [Usage](#-usage)
- [Sample Evidence](#-sample-evidence)
- [Generated Forensic Artifacts](#-generated-forensic-artifacts)
- [Running Tests](#-running-tests)
- [Limitations](#-limitations)
- [Project Information](#-project-information)

---

## 🔍 Overview

FileSign is a digital forensics utility designed to identify files whose extensions do not accurately represent their actual binary content.

A file can be renamed to appear harmless without changing its underlying data. For example, a ZIP archive can be renamed from `archive.zip` to `holiday.jpg`, making it appear to be an image file.

FileSign addresses this problem through **magic-byte verification**. It reads the raw binary header of a file, identifies its actual format using known file signatures, and compares the detected format with the file extension.

The tool combines binary signature analysis, JSON-based signature management, Pandas-powered forensic analytics, automated reporting, and a graphical desktop interface.

### 🎯 Project Objective

To develop a file verification system that detects extension-based file disguises and provides structured forensic results to support digital investigations.

---

## ⚠️ The Problem

File extensions are not reliable indicators of actual file content.

Renaming a file does not change its binary structure. Consequently, suspicious files may bypass basic filename-based filtering systems.

**Example:**

| File Name | Claimed Format | Actual Format | Result |
|---|---|---|---|
| holiday.jpg | JPEG | ZIP Archive | ⚠️ Mismatch |
| report.pdf | PDF | PDF | ✅ Match |
| setup.txt | TXT | Windows Executable | ⚠️ Mismatch |
| image.png | PNG | PNG | ✅ Match |

FileSign identifies these discrepancies by examining binary signatures instead of relying only on filenames.

---

## ✨ Key Features

### 1. Binary Magic-Byte Verification
- Reads file headers directly in binary (`rb`) mode.
- Identifies actual file formats using hexadecimal signatures.
- Supports prefix-based and offset-based signature detection.
- Handles formats such as ZIP, PDF, PNG, JPEG, Windows executables, BMP, WAV, AVI, WEBP, MP4, MOV, TAR and others.
- Disambiguates ZIP-based formats, including DOCX, XLSX, PPTX, APK, JAR and EPUB.
- Includes safeguards against false positives from short ASCII signatures.

### 2. JSON-Based Signature Database
- Stores file signatures in `config/signatures.json`.
- Maintains hexadecimal magic-byte patterns and corresponding file types.
- Supports offset-based detection rules.
- Provides an extensible structure for adding new file signatures.
- Includes file-type metadata for classification.

### 3. Forensic File Handling
- Uses immutable `ScanResult` NamedTuple records.
- Handles empty files and inaccessible files.
- Detects broken symbolic links and permission-related errors.
- Supports UTF-8 CSV export and import.
- Maintains structured scan results for further analysis.

### 4. Pandas-Based Forensic Analytics
- Calculates overall file-extension mismatch rates.
- Groups mismatches by claimed file type.
- Identifies actual detected file types.
- Generates Real Format → Claimed Format disguise-pair analysis.
- Compares claimed and actual file-type distributions.
- Identifies folders containing the highest number of disguised files.

### 5. Automated Visualization and Reporting
Generates forensic charts using Matplotlib and Seaborn.

- Mismatch distribution bar chart.
- Real versus claimed file-type comparison.
- Actual file-type composition pie chart.
- Top folders containing disguised files.
- Automated Markdown investigation report.

### 6. Desktop Graphical Interface
A PySide6-based desktop application featuring:

- Premium dark and light interface themes.
- Executive KPI dashboard.
- Filterable Evidence Explorer.
- Live hexadecimal and ASCII header inspection.
- Drag-and-drop single-file binary analysis.
- SHA-256 hash calculation.
- Embedded Matplotlib forensic analytics.
- Rendered Markdown investigation report viewer.
- Searchable signature database browser.

### 7. Interactive CLI and Automation
- Guided command-line menu.
- Recursive and top-level directory scanning.
- Single-file signature inspection.
- CSV result generation.
- Automated report and chart generation.
- Non-interactive command-line options for automation.

---

## ⚙️ How FileSign Works

FileSign follows a structured verification and analysis process.

```text
             FILE INPUT
                 |
                 v
       BINARY HEADER READING
                 |
                 v
       MAGIC-BYTE EXTRACTION
                 |
                 v
       JSON SIGNATURE LOOKUP
                 |
                 v
        FILE TYPE DETECTION
                 |
                 v
      EXTENSION VERIFICATION
                 |
          +------+------+
          |             |
          v             v
      MATCH FOUND    MISMATCH FOUND
          |             |
          v             v
      VERIFIED       FLAGGED
          |             |
          +------+------+
                 |
                 v
       PANDAS FORENSIC ANALYSIS
                 |
                 v
        CHARTS AND STATISTICS
                 |
                 v
       FORENSIC REPORT GENERATION
```

### Detection Methodology

**Step 1 – File Reading**

The scanner reads the initial bytes of each file using binary mode.

**Step 2 – Signature Extraction**

The hexadecimal header is extracted and compared against known file signatures.

**Step 3 – Format Identification**

The signature database is used to identify the actual file format.

**Step 4 – Extension Verification**

The detected format is compared with the format indicated by the filename extension.

**Step 5 – Mismatch Identification**

Files with conflicting claimed and detected formats are flagged for further examination.

**Step 6 – Forensic Analysis**

Pandas processes the scan results to calculate statistics and identify suspicious patterns.

**Step 7 – Report Generation**

Matplotlib, Seaborn and Markdown are used to generate visualizations and investigation reports.

---

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.10+ | Core application development |
| PySide6 | Desktop graphical interface |
| Pandas | Forensic data analysis |
| Matplotlib | Data visualization |
| Seaborn | Statistical visualization |
| JSON | File signature database |
| CSV | Forensic result storage |
| Hashlib | SHA-256 hashing |
| Unittest | Automated testing |

---

## 📁 Project Structure

```text
FileSign/
│
├── main.py
│
├── gui.py
│
├── config/
│   └── signatures.json
│
├── src/
│   ├── __init__.py
│   ├── scanner.py
│   ├── file_handler.py
│   ├── analyzer.py
│   ├── visualizer.py
│   │
│   └── gui/
│       ├── theme
│       ├── icons
│       ├── widgets
│       ├── charts
│       ├── views
│       └── app.py
│
├── scripts/
│   └── generate_test_data.py
│
├── tests/
│   └── test_filesign.py
│
├── output/
│
├── requirements.txt
│
└── README.md
```

### Core Modules

| File | Description |
|---|---|
| `main.py` | Main application entry point and CLI |
| `gui.py` | Desktop GUI launcher |
| `scanner.py` | Binary signature detection and mismatch verification |
| `file_handler.py` | Signature database loading and file handling |
| `analyzer.py` | Pandas-based forensic analysis |
| `visualizer.py` | Charts and Markdown report generation |
| `signatures.json` | File signature database |
| `generate_test_data.py` | Sample forensic evidence generation |
| `test_filesign.py` | Automated test suite |

---

## 🚀 Installation

### Prerequisites

- Python 3.10 or higher
- Windows, Linux or macOS
- Git (optional, for cloning the repository)

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/YOUR_REPOSITORY.git
```

Navigate into the project directory:

```bash
cd FileSign
```

### 2. Create a Virtual Environment

```bash
python -m venv .venv
```

### 3. Install Dependencies

**Windows PowerShell:**

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

**Linux / macOS:**

```bash
.venv/bin/pip install -r requirements.txt
```

---

## 💻 Usage

### 1. Generate Sample Forensic Evidence

Before scanning, generate a sample evidence directory:

```powershell
.\.venv\Scripts\python.exe scripts/generate_test_data.py
```

This creates a `sample_evidence/` directory containing:

- Documents
- Pictures/Vacation
- Downloads
- System_Temp

The sample dataset includes authentic files, disguised archives and executables, empty files, and unknown binary samples.

### 2. Launch the Desktop Application

```powershell
.\.venv\Scripts\python.exe gui.py
```

Alternatively, launch through the main entry point:

```powershell
.\.venv\Scripts\python.exe main.py --gui
```

To launch the GUI with a folder ready for scanning:

```powershell
.\.venv\Scripts\python.exe main.py --gui --scan sample_evidence
```

### 3. Run the Interactive CLI

```powershell
.\.venv\Scripts\python.exe main.py
```

The interactive menu provides the following options:

1. Scan a folder for disguised files.
2. Inspect a single file's magic signature and hexadecimal header.
3. View mismatched files.
4. Generate forensic charts and reports.
5. Generate sample evidence.
6. View the loaded signature database.

### 4. Non-Interactive CLI Commands

**Scan an entire directory:**

```powershell
.\.venv\Scripts\python.exe main.py --scan sample_evidence
```

**Inspect an individual file:**

```powershell
.\.venv\Scripts\python.exe main.py --file sample_evidence/Pictures/Vacation/holiday.jpg
```

**Generate sample evidence and scan it:**

```powershell
.\.venv\Scripts\python.exe main.py --generate-sample --scan sample_evidence
```

---

## 🧪 Sample Evidence

FileSign includes a sample evidence generator to demonstrate its detection capabilities.

One example is a file named:

```text
holiday.jpg
```

Although the extension suggests a JPEG image, its binary signature may identify it as a ZIP archive.

FileSign detects this discrepancy and records the result in the forensic scan output.

The sample dataset also includes:

- Correctly named files.
- Renamed executable files.
- Disguised archive files.
- Empty files.
- Unknown binary files.
- Multiple file types across different folders.

This allows the scanner and analysis modules to be tested under different conditions.

---

## 📊 Generated Forensic Artifacts

After scanning and generating reports, FileSign produces the following artifacts inside the `output/` directory.

| Artifact | Description |
|---|---|
| `scan_results.csv` | Complete verification results for scanned files |
| `mismatched_files.csv` | Filtered list of files with extension mismatches |
| `mismatch_bar_chart.png` | Mismatches grouped by claimed and actual file types |
| `real_vs_claimed_comparison.png` | Comparison of claimed and detected file-type counts |
| `file_type_pie_chart.png` | Distribution of actual detected file types |
| `top_disguised_folders.png` | Folders ranked by disguised file count |
| `forensic_report.md` | Generated Markdown investigation report |

These outputs provide structured records and visual summaries that can support further forensic examination.

---

## ✅ Running Tests

FileSign includes an automated test suite covering core functionality, CLI operations and GUI integration.

Run the complete test suite using:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The tests cover:

- Binary signature detection.
- Extension mismatch identification.
- File handling and error conditions.
- CSV operations.
- CLI functionality.
- Headless PySide6 GUI integration.

---

## ⚠️ Limitations

- FileSign primarily identifies formats using known binary signatures.
- Unknown or unsupported signatures may not be classified.
- Some file formats share common signatures and require additional structural analysis for accurate identification.
- Magic-byte verification alone does not establish whether a file is malicious.
- Encrypted, corrupted or specially crafted files may require additional forensic examination.
- Results should be interpreted alongside other forensic evidence.

**Note:** FileSign is an identification and verification tool, not a malware detection or complete file-content validation system.

---

## 🎓 Project Information

| Detail | Information |
|---|---|
| Project Name | FileSign |
| Project Title | File Signature Verifier for Disguised Files |
| Group | Group 06 |
| Domain | Digital Forensics |
| Programming Language | Python |
| Application Type | CLI and Desktop GUI |

### Project Purpose

This project demonstrates the application of binary file analysis, magic-byte identification, forensic data processing and automated reporting in digital investigations.

---

<div align="center">

### 🛡️ FileSign

**Unmask the file. Verify the evidence.**

*Developed as part of a Digital Forensics academic project.*

**Group 06**


</div>
