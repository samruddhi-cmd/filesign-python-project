"""Pandas-powered forensic data analysis for FileSign scan results."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

import pandas as pd

from src.file_handler import SCAN_RESULT_FIELDS, ScanResult


@dataclass(frozen=True)
class AnalysisSummary:
    """Structured container holding all forensic metrics and pandas tables."""

    total_files: int
    matched_files: int
    mismatched_files: int
    unknown_files: int
    empty_files: int
    unreadable_files: int
    mismatch_rate_pct: float
    total_bytes: int
    mismatched_bytes: int
    df_all: pd.DataFrame
    df_mismatches: pd.DataFrame
    mismatches_by_claimed_type: pd.DataFrame
    mismatches_by_real_type: pd.DataFrame
    disguise_pairs: pd.DataFrame
    top_folders: pd.DataFrame
    real_vs_claimed_comparison: pd.DataFrame
    detected_type_distribution: pd.DataFrame
    status_distribution: pd.DataFrame
    risk_breakdown: pd.DataFrame
    claimed_vs_real_matrix: pd.DataFrame


def results_to_dataframe(results: Sequence[ScanResult | tuple[Any, ...]]) -> pd.DataFrame:
    """Convert a sequence of ScanResult tuples into a typed pandas DataFrame."""
    if not results:
        df = pd.DataFrame(columns=list(SCAN_RESULT_FIELDS))
        df["file_size"] = df["file_size"].astype("int64")
        df["is_mismatch"] = df["is_mismatch"].astype("bool")
        return df

    df = pd.DataFrame([tuple(item) for item in results], columns=list(SCAN_RESULT_FIELDS))
    df["file_size"] = pd.to_numeric(df["file_size"], errors="coerce").fillna(0).astype("int64")
    df["is_mismatch"] = df["is_mismatch"].astype("bool")
    return df


def _shorten_folder_labels(folder_series: pd.Series) -> pd.Series:
    """Convert full folder paths to compact labels relative to their common root."""
    if folder_series.empty:
        return folder_series

    unique_paths = [p for p in folder_series.unique() if isinstance(p, str) and p]
    if not unique_paths:
        return folder_series

    if len(unique_paths) == 1:
        single = Path(unique_paths[0]).name or unique_paths[0]
        return folder_series.map(lambda _: single)

    try:
        common = os.path.commonpath(unique_paths)
    except ValueError:
        return folder_series.map(lambda p: Path(p).name or p)

    def _rel_label(path_str: str) -> str:
        rel = os.path.relpath(path_str, common)
        if rel == ".":
            return f"{Path(common).name} (root)" if Path(common).name else "(root)"
        return rel.replace("\\", "/")

    return folder_series.map(_rel_label)


def analyze_results(
    results: Sequence[ScanResult | tuple[Any, ...]],
    top_n_folders: int = 10,
) -> AnalysisSummary:
    """Perform comprehensive pandas forensic analysis on file scan results.

    Args:
        results: Sequence of ScanResult tuples produced by scanner.
        top_n_folders: Maximum number of folders to include in top_folders ranking.

    Returns:
        AnalysisSummary with scalar KPIs and aggregated pandas DataFrames.
    """
    df_all = results_to_dataframe(results)
    if not df_all.empty:
        df_all["folder_label"] = _shorten_folder_labels(df_all["folder_path"])
    else:
        df_all["folder_label"] = pd.Series(dtype="object")

    total_files = int(len(df_all))
    status_counts = df_all["status"].value_counts() if total_files else pd.Series(dtype="int64")

    matched_files = int(status_counts.get("MATCH", 0))
    mismatched_files = int(df_all["is_mismatch"].sum()) if total_files else 0
    unknown_files = int(status_counts.get("UNKNOWN", 0))
    empty_files = int(status_counts.get("EMPTY", 0))
    unreadable_files = int(status_counts.get("UNREADABLE", 0))

    mismatch_rate_pct = round((mismatched_files / total_files) * 100.0, 2) if total_files else 0.0
    valid_sizes = df_all.loc[df_all["file_size"] >= 0, "file_size"] if total_files else pd.Series(dtype="int64")
    total_bytes = int(valid_sizes.sum()) if not valid_sizes.empty else 0

    df_mismatches = df_all[df_all["is_mismatch"]].copy()
    valid_mismatch_sizes = (
        df_mismatches.loc[df_mismatches["file_size"] >= 0, "file_size"]
        if not df_mismatches.empty
        else pd.Series(dtype="int64")
    )
    mismatched_bytes = int(valid_mismatch_sizes.sum()) if not valid_mismatch_sizes.empty else 0

    # 1. Mismatches by claimed (disguise) type
    if not df_mismatches.empty:
        by_claimed = (
            df_mismatches.groupby("claimed_type", as_index=False)
            .size()
            .rename(columns={"size": "mismatch_count"})
            .sort_values(["mismatch_count", "claimed_type"], ascending=[False, True])
            .reset_index(drop=True)
        )
        by_claimed["percentage"] = (by_claimed["mismatch_count"] / mismatched_files * 100.0).round(2)
    else:
        by_claimed = pd.DataFrame(columns=["claimed_type", "mismatch_count", "percentage"])

    # 2. Mismatches by real (detected) type
    if not df_mismatches.empty:
        by_real = (
            df_mismatches.groupby("detected_type", as_index=False)
            .size()
            .rename(columns={"size": "mismatch_count"})
            .sort_values(["mismatch_count", "detected_type"], ascending=[False, True])
            .reset_index(drop=True)
        )
        by_real["percentage"] = (by_real["mismatch_count"] / mismatched_files * 100.0).round(2)
    else:
        by_real = pd.DataFrame(columns=["detected_type", "mismatch_count", "percentage"])

    # 3. Disguise pairs (Real Type -> Claimed Type)
    if not df_mismatches.empty:
        disguise_pairs = (
            df_mismatches.groupby(["detected_type", "claimed_type"], as_index=False)
            .agg(
                count=("file_name", "count"),
                highest_risk=("risk_level", lambda s: sorted(set(s), key=_risk_rank)[0]),
            )
            .sort_values(["count", "detected_type", "claimed_type"], ascending=[False, True, True])
            .reset_index(drop=True)
        )
        disguise_pairs["percentage"] = (disguise_pairs["count"] / mismatched_files * 100.0).round(2)
    else:
        disguise_pairs = pd.DataFrame(
            columns=["detected_type", "claimed_type", "count", "highest_risk", "percentage"]
        )

    # 4. Folders with the most disguised files
    if total_files:
        folder_stats = (
            df_all.groupby(["folder_path", "folder_label"], as_index=False)
            .agg(
                total_files=("file_name", "count"),
                disguised_files=("is_mismatch", "sum"),
            )
        )
        folder_stats["disguised_files"] = folder_stats["disguised_files"].astype(int)
        folder_stats["disguise_rate_pct"] = (
            folder_stats["disguised_files"] / folder_stats["total_files"] * 100.0
        ).round(2)
        top_folders = (
            folder_stats[folder_stats["disguised_files"] > 0]
            .sort_values(["disguised_files", "disguise_rate_pct", "folder_label"], ascending=[False, False, True])
            .head(top_n_folders)
            .reset_index(drop=True)
        )
    else:
        top_folders = pd.DataFrame(
            columns=["folder_path", "folder_label", "total_files", "disguised_files", "disguise_rate_pct"]
        )

    # 5. Real vs Claimed type comparison across all readable/non-empty files
    if total_files:
        claimed_counts = df_all["claimed_type"].value_counts().rename("claimed_count")
        claimed_counts.index.name = "file_type"
        detected_counts = df_all["detected_type"].value_counts().rename("real_count")
        detected_counts.index.name = "file_type"
        real_vs_claimed = (
            pd.concat([claimed_counts, detected_counts], axis=1)
            .fillna(0)
            .astype(int)
            .reset_index()
        )
        real_vs_claimed["difference"] = real_vs_claimed["real_count"] - real_vs_claimed["claimed_count"]
        real_vs_claimed["total_mentions"] = real_vs_claimed["claimed_count"] + real_vs_claimed["real_count"]
        real_vs_claimed = (
            real_vs_claimed.sort_values(["total_mentions", "file_type"], ascending=[False, True])
            .drop(columns=["total_mentions"])
            .reset_index(drop=True)
        )
    else:
        real_vs_claimed = pd.DataFrame(
            columns=["file_type", "claimed_count", "real_count", "difference"]
        )

    # 6. Overall detected file type distribution (for pie chart)
    if total_files:
        detected_dist = (
            df_all.groupby("detected_type", as_index=False)
            .size()
            .rename(columns={"size": "file_count"})
            .sort_values(["file_count", "detected_type"], ascending=[False, True])
            .reset_index(drop=True)
        )
        detected_dist["percentage"] = (detected_dist["file_count"] / total_files * 100.0).round(2)
    else:
        detected_dist = pd.DataFrame(columns=["detected_type", "file_count", "percentage"])

    # 7. Status distribution
    if total_files:
        status_dist = (
            df_all.groupby("status", as_index=False)
            .size()
            .rename(columns={"size": "file_count"})
            .sort_values(["file_count", "status"], ascending=[False, True])
            .reset_index(drop=True)
        )
        status_dist["percentage"] = (status_dist["file_count"] / total_files * 100.0).round(2)
    else:
        status_dist = pd.DataFrame(columns=["status", "file_count", "percentage"])

    # 8. Risk breakdown among disguised files
    if not df_mismatches.empty:
        risk_breakdown = (
            df_mismatches.groupby("risk_level", as_index=False)
            .size()
            .rename(columns={"size": "count"})
        )
        risk_breakdown["_order"] = risk_breakdown["risk_level"].map(_risk_rank)
        risk_breakdown = (
            risk_breakdown.sort_values("_order")
            .drop(columns=["_order"])
            .reset_index(drop=True)
        )
    else:
        risk_breakdown = pd.DataFrame(columns=["risk_level", "count"])

    # 9. Cross-tabulation matrix: Claimed Type vs Real Detected Type (mismatches only)
    if not df_mismatches.empty:
        claimed_vs_real_matrix = pd.crosstab(
            df_mismatches["claimed_type"],
            df_mismatches["detected_type"],
            margins=True,
            margins_name="Total",
        )
    else:
        claimed_vs_real_matrix = pd.DataFrame()

    return AnalysisSummary(
        total_files=total_files,
        matched_files=matched_files,
        mismatched_files=mismatched_files,
        unknown_files=unknown_files,
        empty_files=empty_files,
        unreadable_files=unreadable_files,
        mismatch_rate_pct=mismatch_rate_pct,
        total_bytes=total_bytes,
        mismatched_bytes=mismatched_bytes,
        df_all=df_all,
        df_mismatches=df_mismatches,
        mismatches_by_claimed_type=by_claimed,
        mismatches_by_real_type=by_real,
        disguise_pairs=disguise_pairs,
        top_folders=top_folders,
        real_vs_claimed_comparison=real_vs_claimed,
        detected_type_distribution=detected_dist,
        status_distribution=status_dist,
        risk_breakdown=risk_breakdown,
        claimed_vs_real_matrix=claimed_vs_real_matrix,
    )


def _risk_rank(level: str) -> int:
    """Sort key placing Critical highest and Info lowest."""
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    return order.get(level, 5)
