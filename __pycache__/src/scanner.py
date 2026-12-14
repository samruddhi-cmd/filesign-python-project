"""Core binary header reading, magic signature lookup, and mismatch detection."""

from __future__ import annotations

import os
import zipfile
from pathlib import Path
from typing import Callable, Iterable, Sequence

from src.file_handler import (
    ScanResult,
    SignatureDatabase,
    load_signatures,
    safe_read_header,
)


HEADER_PREVIEW_BYTES = 16
HEADER_READ_BYTES = 4096
SHORT_ASCII_SIGNATURES = frozenset({"4D5A", "424D"})


def bytes_to_hex(data: bytes, max_bytes: int = HEADER_PREVIEW_BYTES, spaced: bool = True) -> str:
    """Format leading bytes as uppercase hexadecimal string."""
    if not data:
        return ""
    chunk = data[:max_bytes]
    if spaced:
        return " ".join(f"{byte:02X}" for byte in chunk)
    return chunk.hex().upper()


def read_file_header(file_path: str | Path, num_bytes: int = 32) -> tuple[bytes, str]:
    """Read leading bytes from a file in binary mode and return (raw_bytes, hex_string).

    Args:
        file_path: Path to target file.
        num_bytes: Maximum bytes to read.

    Returns:
        Tuple of (raw_bytes, spaced uppercase hex representation).

    Raises:
        OSError: If the file cannot be opened or read.
    """
    path = Path(file_path)
    with path.open("rb") as handle:
        raw = handle.read(num_bytes)
    return raw, bytes_to_hex(raw, max_bytes=num_bytes, spaced=True)


def _decode_text_sample(sample: bytes) -> str | None:
    """Attempt to decode a binary sample as UTF-8 or UTF-16 BOM text."""
    if not sample:
        return None

    # Handle UTF-16 BOM text files before checking for NUL bytes.
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            even_len = len(sample) - (len(sample) % 2)
            return sample[:even_len].decode("utf-16")
        except UnicodeDecodeError:
            return None

    if b"\x00" in sample:
        return None

    text_bytes = sample[3:] if sample.startswith(b"\xef\xbb\xbf") else sample
    # Trim up to 3 trailing bytes in case buffer sliced inside a multi-byte UTF-8 character.
    for trim in range(4):
        candidate = text_bytes[:-trim] if trim else text_bytes
        if not candidate:
            break
        try:
            return candidate.decode("utf-8")
        except UnicodeDecodeError:
            continue
    return None


def is_likely_plain_text(sample: bytes) -> bool:
    """Determine whether a byte sample represents valid printable UTF-8/UTF-16 text."""
    decoded = _decode_text_sample(sample)
    if not decoded:
        return False

    printable_count = sum(
        1 for ch in decoded if ch.isprintable() or ch in ("\n", "\r", "\t")
    )
    return (printable_count / len(decoded)) >= 0.95


def _disambiguate_zip_container(
    header_bytes: bytes, file_path: Path | None = None
) -> str:
    """Distinguish ZIP-based containers (DOCX, XLSX, PPTX, APK, JAR, EPUB) from plain ZIP."""
    if b"mimetypeapplication/epub+zip" in header_bytes:
        return "EPUB"

    names: list[str] = []
    is_epub_mimetype = False
    if file_path is not None:
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = zf.namelist()[:10000]
                if "mimetype" in names:
                    try:
                        mime_raw = zf.read("mimetype")[:64]
                        if b"application/epub+zip" in mime_raw:
                            is_epub_mimetype = True
                    except (OSError, KeyError, RuntimeError, zipfile.BadZipFile):
                        pass
        except (zipfile.BadZipFile, OSError, ValueError):
            names = []

    if is_epub_mimetype:
        return "EPUB"

    if names:
        lowered = [name.lower() for name in names]
        if any(name.startswith("word/") for name in lowered):
            return "DOCX"
        if any(name.startswith("xl/") for name in lowered):
            return "XLSX"
        if any(name.startswith("ppt/") for name in lowered):
            return "PPTX"
        if "androidmanifest.xml" in lowered:
            return "APK"
        if "mimetype" in lowered and any(name == "meta-inf/container.xml" for name in lowered):
            return "EPUB"
        if any(name.startswith("meta-inf/") for name in lowered):
            return "JAR"
        if "mimetype" in lowered:
            return "EPUB"

    # Fallback inspection inside the raw leading header buffer when central directory is absent.
    if b"word/" in header_bytes:
        return "DOCX"
    if b"xl/" in header_bytes:
        return "XLSX"
    if b"ppt/" in header_bytes:
        return "PPTX"
    if b"AndroidManifest.xml" in header_bytes:
        return "APK"
    if b"META-INF/" in header_bytes:
        return "JAR"
    return "ZIP"


def _match_offset_signatures(
    header_bytes: bytes, offset_rules: Sequence[dict]
) -> tuple[str, str] | None:
    """Check non-zero offset and compound container magic rules."""
    for rule in offset_rules:
        offset = int(rule["offset"])
        prefix = bytes.fromhex(rule["prefix_hex"])
        end = offset + len(prefix)
        if len(header_bytes) < end or header_bytes[offset:end] != prefix:
            continue

        sub_offset = rule.get("sub_offset")
        sub_hex = rule.get("sub_hex")
        if sub_offset is not None and sub_hex is not None:
            sub_bytes = bytes.fromhex(sub_hex)
            sub_end = int(sub_offset) + len(sub_bytes)
            if len(header_bytes) < sub_end or header_bytes[int(sub_offset):sub_end] != sub_bytes:
                continue
            sig_label = f"{rule['prefix_hex']}@{offset}+{sub_hex}@{sub_offset}"
        else:
            sig_label = f"{rule['prefix_hex']}@{offset}"

        return str(rule["file_type"]), sig_label
    return None


def lookup_signature(
    header_bytes: bytes,
    sig_db: SignatureDatabase | dict[str, str],
    file_path: Path | None = None,
) -> tuple[str, str]:
    """Identify true file type from leading header bytes using the signature table.

    Accepts either a full SignatureDatabase or a plain dict[hex_bytes -> file_type].

    Returns:
        Tuple of (detected_file_type, matched_signature_label).
    """
    if not header_bytes:
        return "EMPTY", ""

    if isinstance(sig_db, SignatureDatabase):
        hex_table = sig_db.hex_signatures
        offset_rules = sig_db.offset_signatures
    else:
        hex_table = dict(
            sorted(
                ((k.upper().replace(" ", ""), v.upper()) for k, v in sig_db.items()),
                key=lambda item: len(item[0]),
                reverse=True,
            )
        )
        offset_rules = ()

    # 1. Check compound / offset signatures first (RIFF WAV/AVI/WEBP, MP4 ftyp, TAR ustar).
    offset_match = _match_offset_signatures(header_bytes, offset_rules)
    if offset_match is not None:
        return offset_match

    # 2. Check prefix hex signature dictionary (longest match first).
    header_hex_full = header_bytes[:64].hex().upper()
    for sig_hex, file_type in hex_table.items():
        if header_hex_full.startswith(sig_hex):
            # Guard 2-byte pure ASCII prefixes ('MZ', 'BM') against colliding with plain text.
            if (
                sig_hex in SHORT_ASCII_SIGNATURES
                and len(header_bytes) >= 10
                and is_likely_plain_text(header_bytes)
            ):
                continue

            if file_type == "ZIP":
                refined = _disambiguate_zip_container(header_bytes, file_path)
                sig_label = sig_hex if refined == "ZIP" else f"{sig_hex} ({refined})"
                return refined, sig_label

            return file_type, sig_hex

    # 3. Check plain text fallback (including indented XML/HTML/SVG markup) when no binary signature matched.
    if is_likely_plain_text(header_bytes):
        decoded = _decode_text_sample(header_bytes) or ""
        snippet = decoded.lstrip()[:64].lower()
        if snippet.startswith(("<!doctype html", "<html")):
            return "HTML", "TEXT_MARKUP_HTML"
        if snippet.startswith(("<?xml", "<svg")):
            return "XML", "TEXT_MARKUP_XML"
        return "TEXT", "TEXT_HEURISTIC"

    return "UNKNOWN", ""


def determine_claimed_type(file_path: Path, sig_db: SignatureDatabase) -> tuple[str, str]:
    """Derive claimed extension and canonical claimed type from filename."""
    ext = file_path.suffix.lower()
    if not ext:
        return "(none)", "NONE"
    clean_ext = ext.lstrip(".")
    claimed_type = sig_db.extension_to_type.get(clean_ext, clean_ext.upper())
    return ext, claimed_type


def evaluate_mismatch(
    claimed_extension: str,
    claimed_type: str,
    detected_type: str,
    sig_db: SignatureDatabase,
    read_error: str | None = None,
) -> tuple[str, bool, str]:
    """Compare claimed file extension against detected true file type."""
    if read_error is not None or detected_type == "UNREADABLE":
        return "UNREADABLE", False, read_error or "File could not be read."

    if detected_type == "EMPTY":
        return "EMPTY", False, "Empty file (0 bytes); no header bytes available."

    if detected_type == "UNKNOWN":
        return (
            "UNKNOWN",
            False,
            "No known magic signature matched; file may be raw binary, encrypted, or corrupted.",
        )

    if claimed_extension == "(none)":
        if detected_type == "TEXT":
            return "MATCH", False, "Extensionless plain text file."
        return (
            "MISMATCH",
            True,
            f"Missing extension: file has no extension but magic bytes identify {detected_type}.",
        )

    clean_ext = claimed_extension.lstrip(".")
    compatible_types = sig_db.extension_compatible_types.get(clean_ext)

    if compatible_types is not None:
        if detected_type in compatible_types:
            return (
                "MATCH",
                False,
                f"Verified: magic bytes ({detected_type}) match extension {claimed_extension}.",
            )
        return (
            "MISMATCH",
            True,
            f"Disguised file: extension claims {claimed_type} ({claimed_extension}) "
            f"but binary header identifies {detected_type}.",
        )

    # Extension is not in known mappings (e.g. .dat, .bak, .tmp, .xyz)
    if detected_type == claimed_type:
        return (
            "MATCH",
            False,
            f"Verified: magic bytes ({detected_type}) match extension {claimed_extension}.",
        )

    return (
        "MISMATCH",
        True,
        f"Disguised file: uncommon/masking extension {claimed_extension} "
        f"hides actual {detected_type} content.",
    )


def compute_risk_level(
    status: str,
    detected_type: str,
    sig_db: SignatureDatabase,
) -> str:
    """Assign forensic risk severity based on verification status and detected type."""
    if status == "EMPTY":
        return "Info"
    if status == "UNREADABLE":
        return "Medium"
    if status in ("MATCH", "UNKNOWN"):
        return "Low"

    # MISMATCH risk escalation
    if detected_type in {"EXE", "ELF", "MACHO", "JAR", "APK", "WASM", "CLASS"}:
        return "Critical"
    if detected_type in {"ZIP", "RAR", "7Z", "GZIP", "BZIP2", "XZ", "TAR", "SQLITE", "OLE2", "PCAP", "PCAPNG"}:
        return "High"

    base_risk = sig_db.file_types.get(detected_type, {}).get("risk", "Medium")
    return "Medium" if base_risk == "Low" else str(base_risk)


def scan_file(
    file_path: str | Path,
    sig_db: SignatureDatabase | None = None,
) -> ScanResult:
    """Inspect a single file in binary mode and return a ScanResult tuple."""
    db = sig_db if sig_db is not None else load_signatures()
    path = Path(os.path.abspath(str(file_path)))

    claimed_ext, claimed_type = determine_claimed_type(path, db)
    header_bytes, file_size, read_error = safe_read_header(path, num_bytes=HEADER_READ_BYTES)

    if read_error is not None:
        detected_type = "UNREADABLE"
        matched_sig = ""
        header_hex = ""
    elif file_size == 0:
        detected_type = "EMPTY"
        matched_sig = ""
        header_hex = ""
    else:
        detected_type, matched_sig = lookup_signature(header_bytes, db, file_path=path)
        header_hex = bytes_to_hex(header_bytes, max_bytes=HEADER_PREVIEW_BYTES, spaced=True)

    status, is_mismatch, notes = evaluate_mismatch(
        claimed_extension=claimed_ext,
        claimed_type=claimed_type,
        detected_type=detected_type,
        sig_db=db,
        read_error=read_error,
    )
    risk_level = compute_risk_level(status, detected_type, db)

    return ScanResult(
        file_path=str(path),
        file_name=path.name,
        folder_path=str(path.parent),
        file_size=file_size,
        claimed_extension=claimed_ext,
        claimed_type=claimed_type,
        detected_type=detected_type,
        matched_signature=matched_sig,
        header_hex=header_hex,
        status=status,
        is_mismatch=is_mismatch,
        risk_level=risk_level,
        notes=notes,
    )


def scan_directory(
    directory_path: str | Path,
    sig_db: SignatureDatabase | None = None,
    recursive: bool = True,
    exclude_dirs: Iterable[str] | None = None,
    progress_callback: Callable[[int, int, str], None] | None = None,
    cancel_check: Callable[[], bool] | None = None,
) -> list[ScanResult]:
    """Scan all files in a directory and return a list of ScanResult tuples.

    Args:
        directory_path: Target directory to scan.
        sig_db: Optional pre-loaded SignatureDatabase.
        recursive: Whether to descend into subdirectories.
        exclude_dirs: Optional folder names to skip (e.g. {'.git', '.venv'}).
        progress_callback: Optional callback invoked as (current_index, total_count, file_name).
        cancel_check: Optional predicate returning True to abort scanning early.

    Returns:
        List of ScanResult tuples ordered deterministically by file path.
    """
    root = Path(os.path.abspath(str(directory_path)))
    if not root.exists():
        raise FileNotFoundError(f"Directory does not exist: {directory_path}")
    if not root.is_dir():
        raise NotADirectoryError(f"Path is not a directory: {directory_path}")

    db = sig_db if sig_db is not None else load_signatures()
    excluded = {name.lower() for name in (exclude_dirs or ())}
    results: list[ScanResult] = []
    unreadable_dirs: list[OSError] = []
    file_targets: list[Path] = []

    def _on_walk_error(err: OSError) -> None:
        unreadable_dirs.append(err)

    if recursive:
        for current_root, dir_names, file_names in os.walk(root, onerror=_on_walk_error):
            if cancel_check is not None and cancel_check():
                break
            dir_names[:] = sorted(d for d in dir_names if d.lower() not in excluded)
            for fname in sorted(file_names):
                file_targets.append(Path(current_root) / fname)
    else:
        try:
            for entry in sorted(root.iterdir(), key=lambda p: p.name.lower()):
                if (entry.is_file() or entry.is_symlink()) and not entry.is_dir():
                    file_targets.append(entry)
        except OSError as dir_err:
            unreadable_dirs.append(dir_err)

    total = len(file_targets)
    for idx, fpath in enumerate(file_targets, start=1):
        if cancel_check is not None and cancel_check():
            break
        results.append(scan_file(fpath, sig_db=db))
        if progress_callback is not None:
            progress_callback(idx, total, fpath.name)

    for dir_err in unreadable_dirs:
        err_path = Path(dir_err.filename) if dir_err.filename else root
        results.append(
            ScanResult(
                file_path=str(err_path),
                file_name=err_path.name or str(err_path),
                folder_path=str(err_path.parent),
                file_size=-1,
                claimed_extension="(dir)",
                claimed_type="UNREADABLE",
                detected_type="UNREADABLE",
                matched_signature="",
                header_hex="",
                status="UNREADABLE",
                is_mismatch=False,
                risk_level="Medium",
                notes=f"Unreadable directory: {dir_err}",
            )
        )

    return results


def get_mismatched_files(results: Sequence[ScanResult]) -> list[ScanResult]:
    """Filter scan results down to files whose true signature mismatches their extension."""
    return [item for item in results if item.is_mismatch]
