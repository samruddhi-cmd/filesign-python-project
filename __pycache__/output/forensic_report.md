# FileSign Digital Forensics Investigation Report

- **Generated:** 2026-12-13 10:41:52 UTC
- **Target Scanned:** `C:\Users\Shiril\Downloads\__pycache__\sample_evidence`
- **Verification Method:** Binary magic-byte inspection (`config/signatures.json`)

## 1. Executive Summary

| Metric | Value |
| --- | --- |
| Total Files Inspected | 27 |
| Verified Authentic Matches | 11 |
| **Disguised / Mismatched Files** | **14 (51.85%)** |
| Unknown Signatures | 1 |
| Empty Files (0 bytes) | 1 |
| Unreadable / Locked Files | 0 |
| Total Data Volume | 3.71 KB |
| Disguised Data Volume | 2.52 KB |

## 2. Disguised File Risk Breakdown

| Risk Severity | Disguised File Count |
| --- | --- |
| Critical | 4 |
| High | 8 |
| Medium | 2 |

## 3. Disguise Pattern Analysis

### 3.1 Mismatches by Claimed Type (Cover Extensions Used)

| Claimed Type | Disguised Files | Share (%) |
| --- | --- | --- |
| JPEG | 2 | 14.29 |
| PDF | 2 | 14.29 |
| TEXT | 2 | 14.29 |
| BMP | 1 | 7.14 |
| DAT | 1 | 7.14 |
| GIF | 1 | 7.14 |
| MP3 | 1 | 7.14 |
| NONE | 1 | 7.14 |
| PNG | 1 | 7.14 |
| TMP | 1 | 7.14 |
| XLSX | 1 | 7.14 |

### 3.2 Mismatches by True Detected Type (Hidden Content)

| True Detected Type | Disguised Files | Share (%) |
| --- | --- | --- |
| EXE | 3 | 21.43 |
| ZIP | 3 | 21.43 |
| SQLITE | 2 | 14.29 |
| 7Z | 1 | 7.14 |
| DOCX | 1 | 7.14 |
| ELF | 1 | 7.14 |
| GZIP | 1 | 7.14 |
| PDF | 1 | 7.14 |
| RAR | 1 | 7.14 |

### 3.3 Top Disguise Transformations (Real -> Claimed)

| True Type | Claimed As | Count | Highest Risk | Share (%) |
| --- | --- | --- | --- | --- |
| 7Z | JPEG | 1 | High | 7.14 |
| DOCX | PDF | 1 | Medium | 7.14 |
| ELF | BMP | 1 | Critical | 7.14 |
| EXE | MP3 | 1 | Critical | 7.14 |
| EXE | NONE | 1 | Critical | 7.14 |
| EXE | PDF | 1 | Critical | 7.14 |
| GZIP | TEXT | 1 | High | 7.14 |
| PDF | TEXT | 1 | Medium | 7.14 |
| RAR | PNG | 1 | High | 7.14 |
| SQLITE | DAT | 1 | High | 7.14 |
| SQLITE | GIF | 1 | High | 7.14 |
| ZIP | JPEG | 1 | High | 7.14 |
| ZIP | TMP | 1 | High | 7.14 |
| ZIP | XLSX | 1 | High | 7.14 |

### 3.4 Folders with Most Disguised Files

| Folder | Total Files | Disguised Files | Disguise Rate (%) |
| --- | --- | --- | --- |
| Downloads | 8 | 5 | 62.5 |
| Pictures/Vacation | 7 | 4 | 57.14 |
| Documents | 7 | 3 | 42.86 |
| System_Temp | 5 | 2 | 40.0 |

### 3.5 Real vs Claimed Type Comparison

| File Type | Claimed Count | True Detected Count | Net Difference |
| --- | --- | --- | --- |
| TEXT | 5 | 3 | -2 |
| PDF | 3 | 2 | -1 |
| JPEG | 3 | 1 | -2 |
| DOCX | 1 | 2 | 1 |
| EXE | 0 | 3 | 3 |
| GIF | 2 | 1 | -1 |
| MP3 | 2 | 1 | -1 |
| PNG | 2 | 1 | -1 |
| ZIP | 0 | 3 | 3 |
| MP4 | 1 | 1 | 0 |
| NONE | 2 | 0 | -2 |
| SQLITE | 0 | 2 | 2 |
| WAV | 1 | 1 | 0 |
| 7Z | 0 | 1 | 1 |
| BIN | 1 | 0 | -1 |
| BMP | 1 | 0 | -1 |
| DAT | 1 | 0 | -1 |
| ELF | 0 | 1 | 1 |
| EMPTY | 0 | 1 | 1 |
| GZIP | 0 | 1 | 1 |
| RAR | 0 | 1 | 1 |
| TMP | 1 | 0 | -1 |
| UNKNOWN | 0 | 1 | 1 |
| XLSX | 1 | 0 | -1 |

## 4. Detailed Evidence Log — Disguised Files

| File Name | Folder | Extension | Claimed Type | True Type | Matched Signature | Risk | Size | Leading Hex Bytes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| budget_sheet.xlsx | Documents | .xlsx | XLSX | ZIP | 504B0304 | High | 342 B | 50 4B 03 04 14 00 00 00 08 00 52 03 8D 5D DA C5 |
| secret_contract.txt | Documents | .txt | TEXT | PDF | 255044462D | Medium | 57 B | 25 50 44 46 2D 31 2E 37 0A 25 E2 E3 CF D3 0A 31 |
| tax_receipt.pdf | Documents | .pdf | PDF | EXE | 4D5A | Critical | 138 B | 4D 5A 90 00 03 00 00 00 04 00 00 00 FF FF 00 00 |
| album_cover.jpg | Downloads | .jpg | JPEG | 7Z | 377ABCAF271C | High | 60 B | 37 7A BC AF 27 1C 00 04 8B 5D 12 00 CD CD CD CD |
| driver_update.txt | Downloads | .txt | TEXT | GZIP | 1F8B08 | High | 25 B | 1F 8B 08 00 00 00 00 00 02 FF CB 48 CD C9 C9 07 |
| hidden_payload | Downloads | (none) | NONE | EXE | 4D5A | Critical | 138 B | 4D 5A 90 00 03 00 00 00 04 00 00 00 FF FF 00 00 |
| readme_patch.mp3 | Downloads | .mp3 | MP3 | EXE | 4D5A | Critical | 138 B | 4D 5A 90 00 03 00 00 00 04 00 00 00 FF FF 00 00 |
| syllabus_draft.pdf | Downloads | .pdf | PDF | DOCX | 504B0304 (DOCX) | Medium | 640 B | 50 4B 03 04 14 00 00 00 08 00 52 03 8D 5D CC 54 |
| camera_roll_01.png | Pictures/Vacation | .png | PNG | RAR | 526172211A070100 | High | 64 B | 52 61 72 21 1A 07 01 00 00 00 00 00 13 01 05 07 |
| holiday.jpg | Pictures/Vacation | .jpg | JPEG | ZIP | 504B0304 | High | 342 B | 50 4B 03 04 14 00 00 00 08 00 52 03 8D 5D DA C5 |
| thumbnail.gif | Pictures/Vacation | .gif | GIF | SQLITE | 53514C69746520666F726D6174203300 | High | 100 B | 53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00 |
| wallpaper.bmp | Pictures/Vacation | .bmp | BMP | ELF | 7F454C46 | Critical | 96 B | 7F 45 4C 46 02 01 01 00 00 00 00 00 00 00 00 00 |
| cache_dump.dat | System_Temp | .dat | DAT | SQLITE | 53514C69746520666F726D6174203300 | High | 100 B | 53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00 |
| session_backup.tmp | System_Temp | .tmp | TMP | ZIP | 504B0304 | High | 342 B | 50 4B 03 04 14 00 00 00 08 00 52 03 8D 5D DA C5 |

## 5. Edge Cases & Acquisition Anomalies

| File Name | Folder | Status | Size | Forensic Notes |
| --- | --- | --- | --- | --- |
| empty_placeholder.log | System_Temp | EMPTY | 0 B | Empty file (0 bytes); no header bytes available. |
| encrypted_vault.bin | System_Temp | UNKNOWN | 140 B | No known magic signature matched; file may be raw binary, encrypted, or corrupted. |

## 6. Generated Output Artifacts

- **Full Scan CSV:** `scan_results.csv`
- **Mismatched Files CSV:** `mismatched_files.csv`
- **mismatch_bar_chart:** `mismatch_bar_chart.png`

![mismatch_bar_chart](mismatch_bar_chart.png)

- **real_vs_claimed_chart:** `real_vs_claimed_comparison.png`

![real_vs_claimed_chart](real_vs_claimed_comparison.png)

- **file_type_pie_chart:** `file_type_pie_chart.png`

![file_type_pie_chart](file_type_pie_chart.png)

- **top_folders_chart:** `top_disguised_folders.png`

![top_folders_chart](top_disguised_folders.png)

