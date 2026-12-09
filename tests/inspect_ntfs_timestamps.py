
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

    print("NIST NTFS TIMESTAMP INVESTIGATION")
    print("=" * 55)
    print(f"Dataset: {dataset_path.name}")

    total_records = 0
    invalid_timestamps = 0
    timestamp_counts = {}
    year_counts = {}
    epoch_counts = {}
    sample_records = []

    # Read the large CSV in manageable chunks.
    for chunk in pd.read_csv(
        dataset_path,
        usecols=["timestamp", "datetime", "epochtime", "filename"],
        chunksize=100000,
        low_memory=False
    ):

        total_records += len(chunk)

        timestamps = pd.to_datetime(
            chunk["timestamp"],
            errors="coerce"
        )

        invalid_timestamps += timestamps.isna().sum()

        # Count timestamps by calendar year.
        years = timestamps.dropna().dt.year.value_counts()

        for year, count in years.items():
            year_counts[int(year)] = (
                year_counts.get(int(year), 0) + int(count)
            )

        # Count exact timestamp values.
        counts = (
            chunk["timestamp"]
            .fillna("MISSING")
            .astype(str)
            .value_counts()
        )

        for timestamp, count in counts.items():
            timestamp_counts[timestamp] = (
                timestamp_counts.get(timestamp, 0) + int(count)
            )

        # Identify likely epoch placeholder values.
        for value in chunk["epochtime"].dropna().astype(str):
            epoch_counts[value] = epoch_counts.get(value, 0) + 1

        # Keep a few examples for manual inspection.
        if len(sample_records) < 20:
            remaining = 20 - len(sample_records)

            sample_records.extend(
                chunk[
                    ["filename", "timestamp", "datetime", "epochtime"]
                ]
                .head(remaining)
                .to_dict(orient="records")
            )

    print("\n1. RECORD SUMMARY")
    print("-" * 40)
    print("Total records:", total_records)
    print("Invalid timestamps:", invalid_timestamps)
    print(
        "Valid timestamps:",
        total_records - invalid_timestamps
    )

    print("\n2. RECORDS BY YEAR")
    print("-" * 40)

    for year, count in sorted(year_counts.items()):
        print(f"{year}: {count}")

    print("\n3. MOST FREQUENT TIMESTAMPS")
    print("-" * 40)

    for timestamp, count in sorted(
        timestamp_counts.items(),
        key=lambda item: item[1],
        reverse=True
    )[:15]:
        print(f"{timestamp}: {count}")

    print("\n4. SUSPECTED PLACEHOLDER TIMESTAMPS")
    print("-" * 40)

    placeholder_values = [
        "1970-01-01 00:00:01",
        "1980-01-01 00:00:00",
        "1980-01-01 08:00:00"
    ]

    for value in placeholder_values:
        print(
            f"{value}: {timestamp_counts.get(value, 0)} records"
        )

    print("\n5. MOST FREQUENT EPOCH VALUES")
    print("-" * 40)

    for value, count in sorted(
        epoch_counts.items(),
        key=lambda item: item[1],
        reverse=True
    )[:10]:
        print(f"{value}: {count}")

    print("\n6. SAMPLE TIMESTAMP RECORDS")
    print("-" * 40)

    for record in sample_records:
        print(record)

    print("\nTimestamp investigation completed.")


if __name__ == "__main__":
    main()
