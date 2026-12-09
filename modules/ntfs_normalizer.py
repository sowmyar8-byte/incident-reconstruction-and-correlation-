
import os
import pandas as pd


REQUIRED_COLUMNS = [
    "id",
    "timestamp",
    "epochtime",
    "filename",
    "inode"
]

OPTIONAL_COLUMNS = [
    "datetime",
    "file_path",
    "name",
    "file_type",
    "file_size",
    "sha_256",
    "directory",
    "file_executable",
    "file_graphic",
    "file_documents",
    "lnk_shell_items",
    "usnjrnl",
    "NTFS_USN_change",
    "is_allocated"
]


def normalize_ntfs_chunk(df):
    """
    Normalize one chunk of NTFS forensic records.

    Original timestamps and metadata are preserved.
    Timestamp quality is flagged conservatively.
    """

    if df.empty:
        return pd.DataFrame()

    missing = [
        column for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing required NTFS columns: {missing}"
        )

    result = df.copy()

    # Preserve original timestamp information.
    result["original_timestamp"] = result["timestamp"]
    result["original_datetime"] = (
        result["datetime"]
        if "datetime" in result.columns
        else None
    )

    # Parse timestamp without assuming timezone.
    result["timestamp"] = pd.to_datetime(
        result["timestamp"],
        errors="coerce"
    )

    # Preserve the original epoch value.
    result["original_epoch"] = result["epochtime"]

    result["epochtime"] = pd.to_numeric(
        result["epochtime"],
        errors="coerce"
    )

    # Remove records without usable identifiers or timestamps.
    result["id"] = (
        result["id"].astype("string").str.strip()
    )

    result = result.dropna(
        subset=["id", "timestamp"]
    ).copy()

    result = result[result["id"] != ""].copy()

    if result.empty:
        return pd.DataFrame()

    # Identify suspected placeholder timestamps.
    placeholder = result["epochtime"].eq(1)

    result["timestamp_quality"] = "Parsed - Unverified"
    result.loc[
        placeholder,
        "timestamp_quality"
    ] = "Suspected Placeholder"

    result["timestamp_usable_for_correlation"] = (
        ~placeholder
    )

    # Keep event meaning conservative.
    result["event_type"] = "NTFS File-System Record"

    result["description"] = (
        "A timestamped NTFS forensic artefact was recorded. "
        "The timestamp meaning requires further investigation."
    )

    # Use original dataset identifiers as evidence identifiers.
    result["evidence_id"] = "NTFS-" + result["id"].astype(str)

    result["source"] = "NTFS File System"

    # Preserve useful original forensic fields.
    output_columns = [
        "timestamp",
        "original_timestamp",
        "original_datetime",
        "original_epoch",
        "timestamp_quality",
        "timestamp_usable_for_correlation",
        "source",
        "event_type",
        "description",
        "evidence_id",
        "id",
        "filename",
        "inode"
    ]

    output_columns.extend([
        column for column in OPTIONAL_COLUMNS
        if column in result.columns
        and column not in output_columns
    ])

    return (
        result[output_columns]
        .reset_index(drop=True)
    )


def normalize_ntfs_csv(
    input_path,
    output_path,
    chunksize=100000
):
    """
    Normalize a large NTFS CSV file in chunks.

    This avoids loading the entire dataset into memory.
    """

    if not os.path.exists(input_path):
        raise FileNotFoundError(
            f"Input file not found: {input_path}"
        )

    os.makedirs(
        os.path.dirname(output_path),
        exist_ok=True
    )

    if os.path.exists(output_path):
        os.remove(output_path)

    total_input = 0
    total_output = 0
    total_placeholders = 0
    first_chunk = True

    for chunk in pd.read_csv(
        input_path,
        chunksize=chunksize,
        low_memory=False
    ):
        total_input += len(chunk)

        normalized = normalize_ntfs_chunk(chunk)

        if normalized.empty:
            continue

        total_output += len(normalized)

        total_placeholders += int(
            (
                normalized["timestamp_quality"]
                == "Suspected Placeholder"
            ).sum()
        )

        normalized.to_csv(
            output_path,
            mode="w" if first_chunk else "a",
            header=first_chunk,
            index=False
        )

        first_chunk = False

    return {
        "input_records": total_input,
        "normalized_records": total_output,
        "excluded_records": total_input - total_output,
        "suspected_placeholder_timestamps": total_placeholders,
        "output_path": output_path
    }
