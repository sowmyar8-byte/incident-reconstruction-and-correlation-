
import os
import csv
import sqlite3
import tempfile

import pandas as pd


WINDOWS_EVENTS_PATH = os.path.join(
    "data", "processed",
    "nist_windows_events_normalized.csv"
)

NTFS_EVENTS_PATH = os.path.join(
    "data", "processed",
    "nist_ntfs_normalized.csv"
)

OUTPUT_PATH = os.path.join(
    "data", "processed",
    "nist_integrated_timeline.csv"
)

CHUNK_SIZE = 100000

STANDARD_COLUMNS = [
    "timestamp",
    "source",
    "event_type",
    "description",
    "evidence_id",
    "timestamp_quality",
    "timestamp_usable_for_correlation"
]


def quote_identifier(name):
    return '"' + str(name).replace('"', '""') + '"'


def get_all_columns(windows_path, ntfs_path):
    windows_columns = pd.read_csv(
        windows_path, nrows=0
    ).columns.tolist()

    ntfs_columns = pd.read_csv(
        ntfs_path, nrows=0
    ).columns.tolist()

    for required in ["timestamp", "evidence_id"]:
        if required not in windows_columns:
            raise ValueError(
                f"Windows dataset is missing: {required}"
            )

    for required in [
        "timestamp",
        "evidence_id",
        "timestamp_usable_for_correlation"
    ]:
        if required not in ntfs_columns:
            raise ValueError(
                f"NTFS dataset is missing: {required}"
            )

    columns = list(STANDARD_COLUMNS)

    for column in windows_columns + ntfs_columns:
        if column not in columns:
            columns.append(column)

    return columns


def prepare_windows_chunk(df):
    result = df.copy()

    parsed = pd.to_datetime(
        result["timestamp"],
        errors="coerce",
        utc=True
    )

    result["_sort_key"] = parsed.astype("int64")

    if "timestamp_quality" not in result.columns:
        result["timestamp_quality"] = "Parsed - Unverified"

    result["timestamp_usable_for_correlation"] = True

    return result, parsed.notna()


def prepare_ntfs_chunk(df):
    result = df.copy()

    parsed = pd.to_datetime(
        result["timestamp"],
        errors="coerce",
        utc=True
    )

    result["_sort_key"] = parsed.astype("int64")

    usable = (
        result["timestamp_usable_for_correlation"]
        .astype("string")
        .str.strip()
        .str.lower()
        .isin(["true", "1", "yes"])
    )

    result["timestamp_usable_for_correlation"] = usable

    return result, parsed.notna()


def integrate_evidence(
    windows_path=WINDOWS_EVENTS_PATH,
    ntfs_path=NTFS_EVENTS_PATH,
    output_path=OUTPUT_PATH,
    chunksize=CHUNK_SIZE
):
    """
    Integrate Windows and NTFS records using SQLite-based
    disk sorting while preserving source metadata.
    """

    if chunksize <= 0:
        raise ValueError("chunksize must be greater than zero.")

    for path in [windows_path, ntfs_path]:
        if not os.path.isfile(path):
            raise FileNotFoundError(
                f"Evidence file not found: {path}"
            )

    output_dir = os.path.dirname(output_path) or "."
    os.makedirs(output_dir, exist_ok=True)

    columns = get_all_columns(
        windows_path,
        ntfs_path
    )

    windows_count = 0
    windows_excluded = 0
    ntfs_count = 0
    ntfs_excluded = 0
    ntfs_unusable = 0

    temp_output = None

    with tempfile.TemporaryDirectory(
        prefix="nexustrace_integration_",
        dir=output_dir
    ) as temp_dir:

        database_path = os.path.join(
            temp_dir, "integration.sqlite"
        )

        connection = sqlite3.connect(database_path)

        try:
            definitions = [
                f"{quote_identifier(column)} TEXT"
                for column in columns
            ]

            definitions.extend([
                '"_sort_key" INTEGER NOT NULL',
                '"_sequence" INTEGER PRIMARY KEY AUTOINCREMENT'
            ])

            connection.execute(
                "CREATE TABLE records (" +
                ", ".join(definitions) +
                ")"
            )

            insert_columns = (
                [quote_identifier(c) for c in columns]
                + ['"_sort_key"']
            )

            placeholders = ", ".join(
                ["?"] * (len(columns) + 1)
            )

            insert_sql = (
                "INSERT INTO records (" +
                ", ".join(insert_columns) +
                ") VALUES (" + placeholders + ")"
            )

            def insert_chunks(path, dataset_type):
                nonlocal windows_count
                nonlocal windows_excluded
                nonlocal ntfs_count
                nonlocal ntfs_excluded
                nonlocal ntfs_unusable

                for chunk in pd.read_csv(
                    path,
                    chunksize=chunksize,
                    low_memory=False
                ):

                    if dataset_type == "windows":
                        chunk, valid_timestamp = (
                            prepare_windows_chunk(chunk)
                        )
                    else:
                        chunk, valid_timestamp = (
                            prepare_ntfs_chunk(chunk)
                        )

                    valid_id = (
                        chunk["evidence_id"].notna()
                        & chunk["evidence_id"]
                        .astype("string")
                        .str.strip()
                        .ne("")
                    )

                    valid = valid_timestamp & valid_id

                    if dataset_type == "ntfs":
                        usable = (
                            chunk[
                                "timestamp_usable_for_correlation"
                            ]
                        )

                        ntfs_unusable += int(
                            (valid_timestamp & valid_id & ~usable).sum()
                        )

                        valid &= usable

                        ntfs_excluded += (
                            len(chunk) - int(valid.sum())
                        )
                    else:
                        windows_excluded += (
                            len(chunk) - int(valid.sum())
                        )

                    chunk = chunk.loc[valid].copy()

                    if chunk.empty:
                        continue

                    if dataset_type == "windows":
                        windows_count += len(chunk)
                    else:
                        ntfs_count += len(chunk)

                    chunk = chunk.drop(
                        columns=["_sort_key"],
                        errors="ignore"
                    ).copy()

                    chunk["_sort_key"] = (
                        pd.to_datetime(
                            chunk["timestamp"],
                            errors="coerce",
                            utc=True
                        ).astype("int64")
                    )

                    for column in columns:
                        if column not in chunk.columns:
                            chunk[column] = None

                    chunk = chunk[columns + ["_sort_key"]]

                    def clean_value(value):
                        if pd.isna(value):
                            return None
                        return str(value)

                    rows = (
                        tuple(clean_value(value) for value in row)
                        for row in chunk.itertuples(
                            index=False,
                            name=None
                        )
                    )

                    connection.executemany(
                        insert_sql,
                        rows
                    )

                    connection.commit()

            insert_chunks(windows_path, "windows")
            insert_chunks(ntfs_path, "ntfs")

            total = windows_count + ntfs_count

            if total == 0:
                raise ValueError(
                    "No usable evidence records were found."
                )

            # Write to a temporary output first.
            fd, temp_output = tempfile.mkstemp(
                prefix="nexustrace_timeline_",
                suffix=".csv",
                dir=output_dir
            )
            os.close(fd)

            select_columns = ", ".join(
                quote_identifier(column)
                for column in columns
            )

            query = (
                f"SELECT {select_columns} FROM records "
                "ORDER BY _sort_key, _sequence"
            )

            cursor = connection.execute(query)

            with open(
                temp_output,
                "w",
                newline="",
                encoding="utf-8"
            ) as output_file:

                writer = csv.writer(output_file)
                writer.writerow(columns)

                while True:
                    rows = cursor.fetchmany(chunksize)

                    if not rows:
                        break

                    writer.writerows(rows)

                output_file.flush()
                os.fsync(output_file.fileno())

        finally:
            connection.close()

        # Publish only after the database and output are complete.
        os.replace(temp_output, output_path)
        temp_output = None

    return {
        "windows_records": windows_count,
        "windows_records_excluded": windows_excluded,
        "ntfs_records": ntfs_count,
        "ntfs_records_excluded": ntfs_excluded,
        "ntfs_unusable_timestamps": ntfs_unusable,
        "total_integrated_records": (
            windows_count + ntfs_count
        ),
        "preserved_metadata_columns": len(columns),
        "output_path": output_path
    }


if __name__ == "__main__":
    print("\nNEXUSTRACE - METADATA-AWARE EVIDENCE INTEGRATION")
    print("=" * 60)

    result = integrate_evidence()

    print("\nINTEGRATION SUMMARY")
    print("-" * 45)

    for key, value in result.items():
        print(f"{key}: {value}")

    print("\nPASS: Evidence integration completed.")
