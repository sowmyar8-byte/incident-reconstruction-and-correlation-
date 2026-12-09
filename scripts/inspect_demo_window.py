import pandas as pd

file_path = "data/processed/nist_integrated_timeline.csv"

start = pd.Timestamp("2015-03-22 14:59:37")
end = pd.Timestamp("2015-03-22 15:19:37")

event_counts = {}
total_ntfs = 0

for chunk in pd.read_csv(file_path, chunksize=100000, low_memory=False):
    chunk["timestamp"] = pd.to_datetime(
        chunk["timestamp"], errors="coerce"
    )

    mask = (
        chunk["timestamp"].between(start, end)
        & chunk["timestamp_usable_for_correlation"]
            .astype(str).str.lower().eq("true")
    )

    selected = chunk.loc[mask]

    windows = selected[
        selected["source"] == "Windows Event Log"
    ]

    ntfs = selected[
        selected["source"] == "NTFS File System"
    ]

    total_ntfs += len(ntfs)

    if not windows.empty:
        counts = windows["original_event_id"].value_counts()
        for event_id, count in counts.items():
            event_counts[str(event_id)] = (
                event_counts.get(str(event_id), 0) + int(count)
            )

print("NTFS records in window:", total_ntfs)
print("\nWindows event ID counts:")
print(event_counts)