import pandas as pd

file_path = "data/processed/nist_integrated_timeline.csv"

fields = [
    "computer_name",
    "user_sid",
    "execution_process_id",
    "file_path",
    "filename",
    "timestamp_usable_for_correlation"
]

stats = {}

for chunk in pd.read_csv(file_path, chunksize=100000, low_memory=False):
    for source, group in chunk.groupby("source"):
        if source not in stats:
            stats[source] = {
                field: 0 for field in fields
            }
            stats[source]["total"] = 0

        stats[source]["total"] += len(group)

        for field in fields:
            if field in group.columns:
                stats[source][field] += group[field].notna().sum()

for source, values in stats.items():
    print(f"\n--- {source} ---")
    print("Total records:", values["total"])

    for field in fields:
        count = values[field]
        print(f"{field}: {count} non-empty values")
        