
import pandas as pd

DATASET_PATH = "data/processed/nist_integrated_timeline.csv"


def inspect_dataset():
    source_counts = {}
    total_records = 0
    previous_max = None
    chronological = True
    earliest = None
    latest = None

    print("\nNEXUSTRACE - FULL DATASET INSPECTION")
    print("=" * 55)

    for chunk in pd.read_csv(
        DATASET_PATH,
        usecols=["timestamp", "source"],
        chunksize=100000,
        low_memory=False
    ):
        total_records += len(chunk)

        counts = chunk["source"].value_counts(dropna=False)

        for source, count in counts.items():
            source_counts[source] = (
                source_counts.get(source, 0) + int(count)
            )

        timestamps = pd.to_datetime(
            chunk["timestamp"],
            errors="coerce",
            utc=True
        ).dropna()

        if timestamps.empty:
            continue

        chunk_min = timestamps.min()
        chunk_max = timestamps.max()

        earliest = (
            chunk_min if earliest is None
            else min(earliest, chunk_min)
        )

        latest = (
            chunk_max if latest is None
            else max(latest, chunk_max)
        )

        if not timestamps.is_monotonic_increasing:
            chronological = False

        if previous_max is not None and chunk_min < previous_max:
            chronological = False

        previous_max = chunk_max

    print(f"\nTotal records: {total_records:,}")

    print("\nRecords by source:")
    for source, count in source_counts.items():
        print(f"{source}: {count:,}")

    print("\nTimestamp range:")
    print("Earliest:", earliest)
    print("Latest:", latest)

    print(
        "\nChronological order:",
        "SORTED" if chronological else "NOT SORTED"
    )


if __name__ == "__main__":
    inspect_dataset()
