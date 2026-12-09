
from pathlib import Path
import pandas as pd


def main():

    dataset_folder = Path("data/raw/public_dataset")

    matching_files = list(
        dataset_folder.rglob("NIST_Data_Leakage_Case_file.csv")
    )

    if not matching_files:
        raise FileNotFoundError(
            "NIST_Data_Leakage_Case_file.csv was not found."
        )

    dataset_path = matching_files[0]

    print("NIST NTFS File-System Inspection")
    print("--------------------------------")
    print(f"Dataset: {dataset_path.name}")
    print(f"File size: {dataset_path.stat().st_size / (1024 * 1024):.2f} MB")

    # Read a small sample to inspect the structure.
    sample = pd.read_csv(
        dataset_path,
        nrows=5,
        low_memory=False
    )

    print("\nDataset Columns:")
    for column in sample.columns:
        print("-", column)

    print("\nSample Records:")
    print(
        sample[
            [
                column for column in [
                    "filename",
                    "file_path",
                    "name",
                    "typef",
                    "timestamp",
                    "epochtime",
                    "file_size",
                    "sha_256"
                ]
                if column in sample.columns
            ]
        ].to_string(index=False)
    )

    # Read only the columns needed for statistics.
    required_columns = [
        "timestamp",
        "file_type",
        "file_executable",
        "file_graphic",
        "file_documents",
        "directory",
        "is_allocated",
        "sha_256"
    ]

    header = pd.read_csv(
        dataset_path,
        nrows=0
    ).columns.tolist()

    available_columns = [
        column for column in required_columns
        if column in header
    ]

    statistics = pd.read_csv(
        dataset_path,
        usecols=available_columns,
        low_memory=False
    )

    print("\nTotal File-System Records:")
    print(len(statistics))

    # Inspect timestamp quality.
    timestamps = pd.to_datetime(
        statistics["timestamp"],
        errors="coerce"
    )

    print("\nTimestamp Statistics:")
    print("Valid timestamps:", timestamps.notna().sum())
    print("Invalid timestamps:", timestamps.isna().sum())

    print("\nMost Frequent Timestamps:")
    print(
        statistics["timestamp"]
        .value_counts()
        .head(10)
        .to_string()
    )

    # Count file categories.
    for column in [
        "file_type",
        "file_executable",
        "file_graphic",
        "file_documents",
        "directory",
        "is_allocated"
    ]:
        if column in statistics.columns:
            print(f"\n{column} Distribution:")
            print(
                statistics[column]
                .value_counts(dropna=False)
                .head(10)
                .to_string()
            )

    # Inspect SHA-256 availability.
    if "sha_256" in statistics.columns:
        hashes = (
            statistics["sha_256"]
            .fillna("")
            .astype(str)
            .str.strip()
        )

        print("\nSHA-256 Statistics:")
        print("Records with hash:", (hashes != "").sum())
        print("Records without hash:", (hashes == "").sum())

    print("\nNTFS inspection completed.")


if __name__ == "__main__":
    main()
