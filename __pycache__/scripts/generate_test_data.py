"""Generate a realistic forensic sample dataset containing authentic, disguised, and edge-case files."""

from __future__ import annotations

import argparse
import io
import zipfile
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SAMPLE_DIR = PROJECT_ROOT / "sample_evidence"


def _build_zip_bytes(entries: dict[str, bytes]) -> bytes:
    """Create a valid in-memory PKZIP archive containing the specified files."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buffer.getvalue()


def _build_minimal_docx_bytes(paragraph_text: str) -> bytes:
    """Create a valid minimal OpenXML .docx container."""
    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    ).encode("utf-8")
    document_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body><w:p><w:r><w:t>{paragraph_text}</w:t></w:r></w:p></w:body>"
        "</w:document>"
    ).encode("utf-8")
    return _build_zip_bytes(
        {
            "[Content_Types].xml": content_types,
            "word/document.xml": document_xml,
        }
    )


def _pe_header_bytes() -> bytes:
    """Return realistic leading bytes of a Windows PE/MZ executable."""
    return (
        b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
        b"\xb8\x00\x00\x00\x00\x00\x00\x00@\x00\x00\x00\x00\x00\x00\x00"
        + b"\x00" * 28
        + b"\x80\x00\x00\x00"
        + b"This program cannot be run in DOS mode.\r\n$"
        + b"\x00" * 32
    )


def _elf_header_bytes() -> bytes:
    """Return realistic leading bytes of an x86-64 Linux ELF binary."""
    return (
        b"\x7fELF\x02\x01\x01\x00"
        + b"\x00" * 8
        + b"\x02\x00\x3e\x00\x01\x00\x00\x00"
        + b"\x40\x10\x00\x00\x00\x00\x00\x00"
        + b"\x00" * 64
    )


def create_sample_dataset(output_dir: str | Path | None = None) -> dict[str, object]:
    """Create a realistic sample evidence directory tree for FileSign verification.

    Args:
        output_dir: Target folder where sample files are created.

    Returns:
        Summary dictionary with target path and created file counts.
    """
    base = Path(output_dir) if output_dir is not None else DEFAULT_SAMPLE_DIR
    base.mkdir(parents=True, exist_ok=True)

    pdf_bytes = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    jpeg_bytes = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
    png_bytes = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
        b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    gif_bytes = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
    zip_bytes = _build_zip_bytes(
        {
            "exfiltrated_passwords.txt": b"admin:P@ssw0rd123\ndb_root:S3cr3tKey!\n",
            "keys/ssh_key.txt": b"-----BEGIN OPENSSH PRIVATE KEY-----\nSAMPLE_KEY\n",
        }
    )
    rar_bytes = b"Rar!\x1a\x07\x01\x00\x00\x00\x00\x00\x13\x01\x05\x07" + b"\xab" * 48
    sevenz_bytes = b"7z\xbc\xaf\x27\x1c\x00\x04\x8b\x5d\x12\x00" + b"\xcd" * 48
    gzip_bytes = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xcbH\xcd\xc9\xc9\x07\x00\x86\xa6\x106\x05\x00\x00\x00"
    sqlite_bytes = b"SQLite format 3\x00\x10\x00\x01\x01\x00@  \x00\x00\x00\x01" + b"\x00" * 72
    mp3_bytes = b"ID3\x03\x00\x00\x00\x00\x00\x21TIT2\x00\x00\x00\x0b\x00\x00\x00SampleTrack" + b"\x00" * 32
    mp4_bytes = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom\x00\x00\x00\x08free"
    wav_bytes = b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x44\xac\x00\x00"
    docx_bytes = _build_minimal_docx_bytes("Confidential Forensic Acquisition Memo")
    exe_bytes = _pe_header_bytes()
    elf_bytes = _elf_header_bytes()
    unknown_binary = bytes(range(128, 256)) + b"\xde\xad\xbe\xef\xca\xfe\xba\xbe\x11\x22\x33\x44"

    files_spec: list[tuple[str, bytes, bool]] = [
        # Documents folder (3 disguised, 4 authentic)
        ("Documents/quarterly_report.pdf", pdf_bytes, False),
        ("Documents/meeting_notes.txt", b"Q4 Digital Forensics Review Meeting Notes\nAction items logged.\n", False),
        ("Documents/bmi_health_note.txt", b"BMI tracking summary: normal range verified.\n", False),
        ("Documents/project_brief.docx", docx_bytes, False),
        ("Documents/tax_receipt.pdf", exe_bytes, True),
        ("Documents/budget_sheet.xlsx", zip_bytes, True),
        ("Documents/secret_contract.txt", pdf_bytes, True),
        # Pictures/Vacation folder (4 disguised, 3 authentic)
        ("Pictures/Vacation/beach_sunset.jpg", jpeg_bytes, False),
        ("Pictures/Vacation/family_portrait.png", png_bytes, False),
        ("Pictures/Vacation/animated_banner.gif", gif_bytes, False),
        ("Pictures/Vacation/holiday.jpg", zip_bytes, True),
        ("Pictures/Vacation/camera_roll_01.png", rar_bytes, True),
        ("Pictures/Vacation/thumbnail.gif", sqlite_bytes, True),
        ("Pictures/Vacation/wallpaper.bmp", elf_bytes, True),
        # Downloads folder (5 disguised, 3 authentic)
        ("Downloads/podcast_ep12.mp3", mp3_bytes, False),
        ("Downloads/demo_clip.mp4", mp4_bytes, False),
        ("Downloads/voice_memo.wav", wav_bytes, False),
        ("Downloads/album_cover.jpg", sevenz_bytes, True),
        ("Downloads/driver_update.txt", gzip_bytes, True),
        ("Downloads/syllabus_draft.pdf", docx_bytes, True),
        ("Downloads/readme_patch.mp3", exe_bytes, True),
        ("Downloads/hidden_payload", exe_bytes, True),
        # System_Temp folder (2 disguised, 3 authentic/edge cases)
        ("System_Temp/empty_placeholder.log", b"", False),
        ("System_Temp/encrypted_vault.bin", unknown_binary, False),
        ("System_Temp/README", b"Temporary acquisition staging workspace.\n", False),
        ("System_Temp/cache_dump.dat", sqlite_bytes, True),
        ("System_Temp/session_backup.tmp", zip_bytes, True),
    ]

    disguised_count = 0
    for rel_path, content, is_disguised in files_spec:
        target = base / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        if is_disguised:
            disguised_count += 1

    return {
        "sample_dir": base.resolve(),
        "total_created": len(files_spec),
        "disguised_created": disguised_count,
        "authentic_or_edge_created": len(files_spec) - disguised_count,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a realistic FileSign sample forensic evidence dataset."
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=DEFAULT_SAMPLE_DIR,
        help=f"Target directory for generated sample files (default: {DEFAULT_SAMPLE_DIR})",
    )
    args = parser.parse_args()
    info = create_sample_dataset(args.output)
    print(f"Sample forensic dataset created at: {info['sample_dir']}")
    print(
        f"Total files: {info['total_created']} | "
        f"Disguised: {info['disguised_created']} | "
        f"Authentic/Edge-case: {info['authentic_or_edge_created']}"
    )


if __name__ == "__main__":
    main()
