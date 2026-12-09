import pandas as pd

file_path = "data/processed/nist_integrated_timeline.csv"

ranges = {}

for chunk in pd.read_csv(file_path, chunksize=100000, low_memory=False):
    chunk["timestamp"] = pd.to_datetime(
        chunk["timestamp"], errors="coerce"
    )

    for source, group in chunk.groupby("source"):
        dates = group["timestamp"].dropna()

        if dates.empty:
            continue

        if source not in ranges:
            ranges[source] = [dates.min(), dates.max()]
        else:
            ranges[source][0] = min(ranges[source][0], dates.min())
            ranges[source][1] = max(ranges[source][1], dates.max())

for source, (start, end) in ranges.items():
    print(f"\n{source}")
    print("Earliest:", start)
    print("Latest:  ", end)