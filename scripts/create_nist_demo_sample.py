import pandas as pd
from pathlib import Path

SOURCE_FILE = "data/processed/nist_integrated_timeline.csv"
OUTPUT_FILE = "data/raw/uploads/NexusTrace_NIST_demo_sample.csv"

START = pd.Timestamp("2015-03-22 14:30:00")
END = pd.Timestamp("2015-03-22 15:00:00")

TARGET_IDS = {"4624", "4625", "4648", "4720", "4728"}

print("Step 1: Finding incident event timestamps...")

target_times = set()

for chunk in pd.read_csv(
    SOURCE_FILE,
    usecols=["timestamp", "source", "original_event_id"],
    chunksize=100000,
    low_memory=False
):
    chunk["timestamp"] = pd.to_datetime(
        chunk["timestamp"], errors="coerce"
    )

    ids = (
        chunk["original_event_id"]
        .astype(str)
        .str.replace(r"\.0$", "", regex=True)
    )

    mask = (
        chunk["source"].eq("Windows Event Log")
        & chunk["timestamp"].between(START, END)
        & ids.isin(TARGET_IDS)
    )

    target_times.update(chunk.loc[mask, "timestamp"].dropna())

target_times = sorted(target_times)

print("Incident timestamps found:", len(target_times))

if not target_times:
    raise RuntimeError("No target incident timestamps found.")

print("\nStep 2: Extracting Windows records and nearby NTFS records...")

windows_parts = []
best_ntfs = {}

for chunk in pd.read_csv(
    SOURCE_FILE,
    chunksize=100000,
    low_memory=False
):
    chunk["timestamp"] = pd.to_datetime(
        chunk["timestamp"], errors="coerce"
    )

    usable = (
        chunk["timestamp_usable_for_correlation"]
        .astype(str).str.lower().eq("true")
    )

    windows_mask = (
        chunk["source"].eq("Windows Event Log")
        & chunk["timestamp"].between(START, END)
        & usable
    )

    if windows_mask.any():
        windows_parts.append(chunk.loc[windows_mask].copy())

    ntfs_mask = (
        chunk["source"].eq("NTFS File System")
        & usable
        & chunk["timestamp"].notna()
    )

    ntfs = chunk.loc[ntfs_mask]

    if ntfs.empty:
        continue

    for target_time in target_times:
        nearby = ntfs[
            ntfs["timestamp"].between(
                target_time - pd.Timedelta(minutes=10),
                target_time + pd.Timedelta(minutes=10)
            )
        ].copy()

        if nearby.empty:
            continue

        nearby["_distance"] = (
            nearby["timestamp"] - target_time
        ).abs().dt.total_seconds()

        previous = best_ntfs.get(target_time)

        if previous is not None:
            nearby = pd.concat(
                [previous, nearby],
                ignore_index=True
            )

        best_ntfs[target_time] = (
            nearby.sort_values("_distance")
            .drop_duplicates(subset=["evidence_id"])
            .head(12)
        )

print("\nStep 3: Combining selected records...")

if not windows_parts:
    raise RuntimeError("No Windows records were extracted.")

windows_df = pd.concat(windows_parts, ignore_index=True)

ntfs_parts = list(best_ntfs.values())

if ntfs_parts:
    ntfs_df = pd.concat(ntfs_parts, ignore_index=True)
    ntfs_df = ntfs_df.drop(columns=["_distance"], errors="ignore")
    ntfs_df = ntfs_df.drop_duplicates(subset=["evidence_id"])
else:
    ntfs_df = pd.DataFrame(columns=windows_df.columns)

sample = pd.concat(
    [windows_df, ntfs_df],
    ignore_index=True
)

sample = sample.drop_duplicates(subset=["evidence_id"])
sample = sample.sort_values("timestamp")

Path(OUTPUT_FILE).parent.mkdir(parents=True, exist_ok=True)

sample.to_csv(OUTPUT_FILE, index=False)

print("\n========== SAMPLE CREATED ==========")
print("Windows records:", len(windows_df))
print("NTFS records:", len(ntfs_df))
print("Total records:", len(sample))
print("File size (MB):", round(
    Path(OUTPUT_FILE).stat().st_size / (1024 * 1024), 2
))
print("Output:", OUTPUT_FILE)

print("\nSOURCE DISTRIBUTION:")
print(sample["source"].value_counts())

print("\nINCIDENT EVENT DISTRIBUTION:")
print(
    sample.loc[
        sample["source"] == "Windows Event Log",
        "original_event_id"
    ].value_counts()
)