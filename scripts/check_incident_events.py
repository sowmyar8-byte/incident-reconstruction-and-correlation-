import pandas as pd
from collections import Counter

file_path = "data/processed/nist_integrated_timeline.csv"

target_ids = {"4624", "4625", "4648", "4720", "4728"}
counts = Counter()

for chunk in pd.read_csv(
    file_path,
    usecols=["source", "original_event_id"],
    chunksize=100000,
    low_memory=False
):
    windows = chunk[chunk["source"] == "Windows Event Log"]

    ids = (
        windows["original_event_id"]
        .dropna()
        .astype(str)
        .str.replace(r"\.0$", "", regex=True)
    )

    counts.update(ids[ids.isin(target_ids)])

print("\nNIST INCIDENT EVENT COUNTS")
for event_id in sorted(target_ids):
    print(f"{event_id}: {counts[event_id]}")