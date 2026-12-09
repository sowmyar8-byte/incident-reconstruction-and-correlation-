import pandas as pd
from collections import Counter

file_path = "data/processed/nist_integrated_timeline.csv"

source_counts = Counter()
usable_counts = Counter()
total_records = 0

for chunk in pd.read_csv(file_path, chunksize=100000, low_memory=False):
    total_records += len(chunk)

    source_counts.update(
        chunk["source"].fillna("Missing").astype(str)
    )

    usable = (
        chunk["timestamp_usable_for_correlation"]
        .astype(str)
        .str.lower()
        .eq("true")
    )

    for source, count in chunk.loc[usable].groupby("source").size().items():
        usable_counts[source] += count

print("\nTOTAL RECORDS:", total_records)
print("\nSOURCE COUNTS:")
print(source_counts)

print("\nUSABLE TIMESTAMP COUNTS:")
print(usable_counts)