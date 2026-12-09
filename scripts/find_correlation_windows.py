import pandas as pd
import numpy as np

file_path = "data/processed/nist_integrated_timeline.csv"

windows_times = []
ntfs_times = []

print("Scanning NIST timestamps...")

for chunk in pd.read_csv(
    file_path,
    usecols=["timestamp", "source", "timestamp_usable_for_correlation"],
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

    valid = chunk["timestamp"].notna() & usable

    windows = chunk.loc[
        valid & chunk["source"].eq("Windows Event Log"),
        "timestamp"
    ]

    ntfs = chunk.loc[
        valid & chunk["source"].eq("NTFS File System"),
        "timestamp"
    ]

    windows_times.extend(windows.tolist())
    ntfs_times.extend(ntfs.tolist())

windows_ns = np.sort(
    np.array(windows_times, dtype="datetime64[ns]")
)

ntfs_ns = np.sort(
    np.array(ntfs_times, dtype="datetime64[ns]")
)

window_ns = np.timedelta64(10, "m")

best_time = None
best_count = 0

for timestamp in windows_ns:
    left = np.searchsorted(ntfs_ns, timestamp - window_ns)
    right = np.searchsorted(ntfs_ns, timestamp + window_ns)

    count = right - left

    if count > best_count:
        best_count = count
        best_time = timestamp

print("\n--- BEST CROSS-SOURCE MATCHING WINDOW ---")
print("Windows timestamp:", best_time)
print("NTFS records within +/- 10 minutes:", best_count)
print("Total Windows records:", len(windows_ns))
print("Total NTFS records:", len(ntfs_ns))