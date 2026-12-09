
from pathlib import Path
import uuid

import numpy as np
import pandas as pd


DATASET_PATH = Path("data/processed/nist_integrated_timeline.csv")

REQUIRED_COLUMNS = [
    "timestamp",
    "source",
    "event_type",
    "evidence_id",
    "timestamp_usable_for_correlation",
]


def _is_usable_timestamp(series):
    """Identify records with usable timestamps."""
    return (
        series.astype(str)
        .str.strip()
        .str.lower()
        .isin(["true", "1", "yes"])
    )


def _classify_source(series):
    """Identify Windows and NTFS source records."""
    source = series.astype(str).str.lower()

    windows_mask = source.str.contains("windows", na=False)
    ntfs_mask = source.str.contains("ntfs", na=False)

    return windows_mask, ntfs_mask


def analyze_dataset_correlations(
    dataset_path=DATASET_PATH,
    time_window_minutes=5,
    chunksize=100000,
    max_matches_per_event=3,
    max_results=50000,
):
    """
    Analyze cross-source temporal associations using CSV chunks.

    For every Windows event, find up to the closest N NTFS records
    within the configured time window.

    Temporal proximity does not verify common identity, user,
    device, or session.

    Returns a summary dictionary containing the results list.
    """

    dataset_path = Path(dataset_path)

    if not dataset_path.exists():
        raise FileNotFoundError(
            f"Dataset file not found: {dataset_path}"
        )

    if time_window_minutes <= 0:
        raise ValueError(
            "time_window_minutes must be greater than zero."
        )

    if chunksize <= 0:
        raise ValueError(
            "chunksize must be greater than zero."
        )

    if max_matches_per_event <= 0:
        raise ValueError(
            "max_matches_per_event must be greater than zero."
        )

    if max_results <= 0:
        raise ValueError(
            "max_results must be greater than zero."
        )

    window_delta = pd.Timedelta(
        minutes=time_window_minutes
    )

    pending_windows = pd.DataFrame()
    ntfs_buffer = pd.DataFrame()

    results = []

    total_scanned = 0
    windows_scanned = 0
    ntfs_scanned = 0
    unusable_timestamps = 0

    previous_last_timestamp = None
    result_limit_reached = False

    def finalize_windows(windows_to_process, available_ntfs):
        """Match ready Windows events with their closest NTFS records."""

        nonlocal result_limit_reached

        if windows_to_process.empty or available_ntfs.empty:
            return

        # Convert UTC timestamps to timezone-naive NumPy values
        # for efficient timestamp searching.
        ntfs_times = (
            available_ntfs["timestamp"]
            .dt.tz_localize(None)
            .to_numpy(dtype="datetime64[ns]")
        )

        for window_row in windows_to_process.itertuples(index=False):

            if len(results) >= max_results:
                result_limit_reached = True
                break

            event_time = window_row.timestamp

            lower_time = (
                event_time - window_delta
            ).tz_localize(None).to_datetime64()

            upper_time = (
                event_time + window_delta
            ).tz_localize(None).to_datetime64()

            left_position = np.searchsorted(
                ntfs_times,
                lower_time,
                side="left",
            )

            right_position = np.searchsorted(
                ntfs_times,
                upper_time,
                side="right",
            )

            if left_position >= right_position:
                continue

            candidates = available_ntfs.iloc[
                left_position:right_position
            ].copy()

            if candidates.empty:
                continue

            candidates["difference_seconds"] = (
                candidates["timestamp"] - event_time
            ).abs().dt.total_seconds()

            # Select the closest N records without sorting
            # the entire candidate collection.
            candidates = candidates.nsmallest(
                max_matches_per_event,
                columns="difference_seconds",
                keep="first",
            )

            for ntfs_row in candidates.itertuples(index=False):

                if len(results) >= max_results:
                    result_limit_reached = True
                    break

                difference_seconds = float(
                    ntfs_row.difference_seconds
                )

                results.append({
                    "correlation_id": str(uuid.uuid4()),
                    "windows_evidence_id": window_row.evidence_id,
                    "ntfs_evidence_id": ntfs_row.evidence_id,
                    "windows_event_type": window_row.event_type,
                    "ntfs_event_type": ntfs_row.event_type,
                    "windows_timestamp": event_time,
                    "ntfs_timestamp": ntfs_row.timestamp,
                    "time_difference_seconds": difference_seconds,
                    "time_difference_minutes": (
                        difference_seconds / 60
                    ),
                    "correlation_window_minutes": (
                        time_window_minutes
                    ),
                    "correlation_method": (
                        "Global Top-N Cross-Source Temporal Association"
                    ),
                    "identity_verified": False,
                    "match_type": (
                        "Temporal Candidate - Identity Unverified"
                    ),
                })

            if result_limit_reached:
                break

    # The context manager closes the CSV reader even if an error occurs.
    with pd.read_csv(
        dataset_path,
        usecols=REQUIRED_COLUMNS,
        chunksize=chunksize,
        dtype={
            "source": "string",
            "event_type": "string",
            "evidence_id": "string",
        },
        low_memory=False,
    ) as reader:

        for chunk_number, chunk in enumerate(reader, start=1):

            total_scanned += len(chunk)

            chunk["timestamp"] = pd.to_datetime(
                chunk["timestamp"],
                errors="coerce",
                utc=True,
            )

            usable_mask = (
                chunk["timestamp"].notna()
                & _is_usable_timestamp(
                    chunk["timestamp_usable_for_correlation"]
                )
            )

            unusable_timestamps += int(
                (~usable_mask).sum()
            )

            chunk = chunk.loc[usable_mask].copy()

            if chunk.empty:
                continue

            # Validate ordering inside the current chunk.
            if not chunk["timestamp"].is_monotonic_increasing:
                raise ValueError(
                    f"Chunk {chunk_number} is not chronologically sorted."
                )

            first_timestamp = chunk["timestamp"].iloc[0]
            last_timestamp = chunk["timestamp"].iloc[-1]

            # Validate ordering between consecutive chunks.
            if (
                previous_last_timestamp is not None
                and first_timestamp < previous_last_timestamp
            ):
                raise ValueError(
                    "Dataset is not chronologically sorted across chunks."
                )

            previous_last_timestamp = last_timestamp

            windows_mask, ntfs_mask = _classify_source(
                chunk["source"]
            )

            windows_chunk = chunk.loc[
                windows_mask
            ].copy()

            ntfs_chunk = chunk.loc[
                ntfs_mask
            ].copy()

            windows_scanned += len(windows_chunk)
            ntfs_scanned += len(ntfs_chunk)

            # Keep Windows events until their full forward window
            # has been read from the dataset.
            if not windows_chunk.empty:

                if pending_windows.empty:
                    pending_windows = windows_chunk
                else:
                    pending_windows = pd.concat(
                        [pending_windows, windows_chunk],
                        ignore_index=True,
                    )

            # Retain NTFS records that may match pending Windows events.
            if not ntfs_chunk.empty:

                if ntfs_buffer.empty:
                    ntfs_buffer = ntfs_chunk
                else:
                    ntfs_buffer = pd.concat(
                        [ntfs_buffer, ntfs_chunk],
                        ignore_index=True,
                    )

            if not ntfs_buffer.empty:
                ntfs_buffer = ntfs_buffer.sort_values(
                    "timestamp",
                    kind="stable",
                ).reset_index(drop=True)

            if pending_windows.empty:
                continue

            safe_cutoff = last_timestamp - window_delta

            ready_mask = (
                pending_windows["timestamp"] <= safe_cutoff
            )

            ready_windows = pending_windows.loc[
                ready_mask
            ].copy()

            pending_windows = pending_windows.loc[
                ~ready_mask
            ].copy()

            finalize_windows(
                ready_windows,
                ntfs_buffer,
            )

            if result_limit_reached:
                break

            # Discard NTFS records that cannot match future pending events.
            if not pending_windows.empty:

                retention_cutoff = (
                    pending_windows["timestamp"].min()
                    - window_delta
                )

            else:

                retention_cutoff = safe_cutoff

            ntfs_buffer = ntfs_buffer.loc[
                ntfs_buffer["timestamp"] >= retention_cutoff
            ].copy().reset_index(drop=True)

    # Process Windows events that remain after the final chunk.
    if not result_limit_reached and not pending_windows.empty:

        finalize_windows(
            pending_windows,
            ntfs_buffer,
        )

    # Convert the results to a list of dictionaries for the test
    # and other modules that expect report["results"].
    summary = {
        "dataset_path": str(dataset_path),
        "total_records_scanned": total_scanned,
        "windows_records_scanned": windows_scanned,
        "ntfs_records_scanned": ntfs_scanned,
        "unusable_timestamps_excluded": unusable_timestamps,
        "correlations_found": len(results),
        "total_correlations": len(results),
        "time_window_minutes": time_window_minutes,
        "max_matches_per_event": max_matches_per_event,
        "max_results": max_results,
        "result_limit_reached": result_limit_reached,
        "identity_verified": False,
        "correlation_method": (
            "Global Top-N Cross-Source Temporal Association"
        ),
        "results": results,
    }

    return summary
