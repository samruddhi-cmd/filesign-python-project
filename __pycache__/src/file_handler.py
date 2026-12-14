"""File I/O, JSON signature loading, CSV export/import, and safe binary reading."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, NamedTuple, Sequence


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SIGNATURES_PATH = PROJECT_ROOT / "config" / "signatures.json"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "output"

SCAN_RESULT_FIELDS = (
    "file_path",
    "file_name",
    "folder_path",
    "file_size",
    "claimed_extension",
    "claimed_type",
    "detected_type",
    "matched_signature",
    "header_hex",
    "status",
    "is_mismatch",
    "risk_level",
    "notes",
)


class ScanResult(NamedTuple):
    """Immutable tuple representing the forensic verification result of one file."""

    file_path: str
    file_name: str
    folder_path: str
    file_size: int
    claimed_extension: str
    claimed_type: str
    detected_type: str
    matched_signature: str
    header_hex: str
    status: str
    is_mismatch: bool
    risk_level: str
    notes: str


class SignatureDatabase(NamedTuple):
    """Loaded signature lookup structures backed by config/signatures.json."""

    hex_signatures: dict[str, str]
    offset_signatures: tuple[dict[str, Any], ...]
    file_types: dict[str, dict[str, Any]]
    extension_to_type: dict[str, str]
    extension_compatible_types: dict[str, frozenset[str]]


def _normalize_hex(hex_str: str) -> str:
    """Validate and normalize a hex signature string to uppercase without whitespace."""
    cleaned = "".join(hex_str.split()).upper()
    if not cleaned:
        raise ValueError("Empty hex signature encountered in signature database.")
    bytes.fromhex(cleaned)
    return cleaned


def load_signatures(
    config_path: str | Path | None = None,
) -> SignatureDatabase:
    """Load and validate magic byte signatures from a JSON file.

    Args:
        config_path: Optional path to signatures JSON file. Defaults to config/signatures.json.

    Returns:
        SignatureDatabase containing the hex->type dictionary and auxiliary metadata.

    Raises:
        FileNotFoundError: If the signature configuration file does not exist.
        ValueError: If the JSON schema or hex values are invalid.
    """
    path = Path(config_path) if config_path is not None else DEFAULT_SIGNATURES_PATH
    if not path.exists():
        raise FileNotFoundError(f"Signature database not found at: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in signature database '{path}': {exc}") from exc
    except OSError as exc:
        raise OSError(f"Failed to read signature database '{path}': {exc}") from exc

    if not isinstance(data, dict) or "hex_signatures" not in data:
        raise ValueError(
            f"Signature database '{path}' must be a JSON object with a 'hex_signatures' mapping."
        )

    raw_hex_sigs = data["hex_signatures"]
    if not isinstance(raw_hex_sigs, dict) or not raw_hex_sigs:
        raise ValueError("'hex_signatures' must be a non-empty dictionary of hex -> file type.")

    hex_signatures: dict[str, str] = {}
    for hex_key, file_type in raw_hex_sigs.items():
        norm_hex = _normalize_hex(str(hex_key))
        hex_signatures[norm_hex] = str(file_type).strip().upper()

    # Sort descending by signature length so longest (most specific) prefix wins first.
    hex_signatures = dict(
        sorted(hex_signatures.items(), key=lambda item: len(item[0]), reverse=True)
    )

    raw_offsets = data.get("offset_signatures", [])
    if not isinstance(raw_offsets, list):
        raise ValueError("'offset_signatures' must be a list of rule objects.")

    normalized_offsets: list[dict[str, Any]] = []
    for rule in raw_offsets:
        if not isinstance(rule, dict):
            raise ValueError("Each offset signature rule must be a JSON object.")
        norm_rule = {
            "offset": int(rule["offset"]),
            "prefix_hex": _normalize_hex(str(rule["prefix_hex"])),
            "sub_offset": int(rule["sub_offset"]) if "sub_offset" in rule else None,
            "sub_hex": _normalize_hex(str(rule["sub_hex"])) if "sub_hex" in rule else None,
            "file_type": str(rule["file_type"]).strip().upper(),
            "description": str(rule.get("description", "")),
        }
        normalized_offsets.append(norm_rule)

    file_types_raw = data.get("file_types", {})
    if not isinstance(file_types_raw, dict):
        raise ValueError("'file_types' must be a JSON object.")

    file_types: dict[str, dict[str, Any]] = {}
    extension_to_type: dict[str, str] = {}
    compat_builder: dict[str, set[str]] = {}

    for type_name, meta in file_types_raw.items():
        canonical = str(type_name).strip().upper()
        extensions = [str(ext).lstrip(".").lower() for ext in meta.get("extensions", [])]
        file_types[canonical] = {
            "description": str(meta.get("description", canonical)),
            "extensions": extensions,
            "category": str(meta.get("category", "Other")),
            "risk": str(meta.get("risk", "Medium")),
        }
        for ext in extensions:
            compat_builder.setdefault(ext, set()).add(canonical)
            # Prefer specific format type over generic TEXT fallback for claimed_type display.
            if ext not in extension_to_type or canonical != "TEXT":
                extension_to_type[ext] = canonical

    extension_compatible_types = {
        ext: frozenset(types) for ext, types in compat_builder.items()
    }

    return SignatureDatabase(
        hex_signatures=hex_signatures,
        offset_signatures=tuple(normalized_offsets),
        file_types=file_types,
        extension_to_type=extension_to_type,
        extension_compatible_types=extension_compatible_types,
    )


def load_signature_table(config_path: str | Path | None = None) -> dict[str, str]:
    """Return the pure dictionary mapping hex magic bytes -> file type."""
    return load_signatures(config_path).hex_signatures


def safe_read_header(
    file_path: str | Path, num_bytes: int = 4096
) -> tuple[bytes, int, str | None]:
    """Safely read leading bytes of a file in binary mode.

    Handles empty files, permission errors, locked files, broken symlinks, and OS errors.

    Args:
        file_path: Path to target file.
        num_bytes: Maximum leading bytes to read (default 4096).

    Returns:
        Tuple of (header_bytes, file_size_bytes, error_message_or_none).
    """
    path = Path(file_path)
    try:
        if not path.exists():
            return b"", -1, "File does not exist or is a broken symlink."
        if path.is_dir():
            return b"", -1, "Target path is a directory, not a file."

        file_size = path.stat().st_size
        if file_size == 0:
            return b"", 0, None

        with path.open("rb") as handle:
            header = handle.read(num_bytes)
        return header, file_size, None

    except PermissionError as exc:
        return b"", -1, f"Permission denied / file locked: {exc}"
    except OSError as exc:
        return b"", -1, f"Unreadable file (OS error): {exc}"


def export_results_to_csv(
    results: Sequence[ScanResult | tuple[Any, ...]],
    output_path: str | Path,
) -> Path:
    """Export scan results (tuples / ScanResult) to a UTF-8 CSV file.

    Args:
        results: Sequence of ScanResult tuples.
        output_path: Destination CSV path.

    Returns:
        Resolved Path to the written CSV file.
    """
    dest = Path(output_path)
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(SCAN_RESULT_FIELDS)
            for row in results:
                writer.writerow(tuple(row))
    except OSError as exc:
        raise OSError(f"Failed to export CSV to '{dest}': {exc}") from exc

    return dest.resolve()


def load_results_from_csv(csv_path: str | Path) -> list[ScanResult]:
    """Load previously exported ScanResult rows from a CSV file.

    Args:
        csv_path: Path to CSV file generated by export_results_to_csv.

    Returns:
        List of ScanResult tuples.
    """
    path = Path(csv_path)
    if not path.is_file():
        raise FileNotFoundError(f"CSV file not found: {path}")

    results: list[ScanResult] = []
    try:
        with path.open("r", newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                return results
            missing = [col for col in SCAN_RESULT_FIELDS if col not in reader.fieldnames]
            if missing:
                raise ValueError(f"CSV missing expected columns: {', '.join(missing)}")

            for row in reader:
                results.append(
                    ScanResult(
                        file_path=row["file_path"],
                        file_name=row["file_name"],
                        folder_path=row["folder_path"],
                        file_size=int(row["file_size"]),
                        claimed_extension=row["claimed_extension"],
                        claimed_type=row["claimed_type"],
                        detected_type=row["detected_type"],
                        matched_signature=row["matched_signature"],
                        header_hex=row["header_hex"],
                        status=row["status"],
                        is_mismatch=str(row["is_mismatch"]).strip().lower() == "true",
                        risk_level=row["risk_level"],
                        notes=row["notes"],
                    )
                )
    except OSError as exc:
        raise OSError(f"Failed to read CSV '{path}': {exc}") from exc

    return results
