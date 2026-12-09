import pandas as pd

file_path = "data/processed/nist_integrated_timeline.csv"

start = pd.Timestamp("2015-03-22 14:30:00")
end = pd.Timestamp("2015-03-22 15:00:00")

selected = []

for chunk in pd.read_csv(
    file_path,
    usecols=[
        "timestamp",
        "source",
        "event_type",
        "original_event_id",
        "evidence_id",
        "user_sid",
        "computer_name"
    ],
    chunksize=100000,
    low_memory=False
):
    chunk["timestamp"] = pd.to_datetime(
        chunk["timestamp"], errors="coerce"
    )

    mask = (
        chunk["source"].eq("Windows Event Log")
        & chunk["timestamp"].between(start, end)
    )

    rows = chunk.loc[mask].copy()

    if not rows.empty:
        selected.append(rows)

df = pd.concat(selected, ignore_index=True)

print("Windows records in selected period:", len(df))

print("\nEVENT ID COUNTS:")
print(df["original_event_id"].value_counts().sort_index())

print("\nTARGET INCIDENT EVENTS:")
targets = ["4624", "4625", "4648", "4720", "4728"]

df["event_id"] = (
    df["original_event_id"]
    .astype(str)
    .str.replace(r"\.0$", "", regex=True)
)

print(
    df[df["event_id"].isin(targets)][
        [
            "timestamp",
            "event_id",
            "event_type",
            "user_sid",
            "evidence_id"
        ]
    ].sort_values("timestamp").to_string(index=False)
)