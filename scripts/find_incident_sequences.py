import pandas as pd

file_path = "data/processed/nist_integrated_timeline.csv"

target_ids = {"4624", "4625", "4648", "4720", "4728"}
patterns = [
    ("4625", "4624", "Failed Login -> Successful Login"),
    ("4720", "4728", "Account Created -> Group Addition"),
    ("4648", "4624", "Explicit Credential Logon -> Successful Login"),
]

events = []

for chunk in pd.read_csv(
    file_path,
    usecols=[
        "timestamp",
        "source",
        "original_event_id",
        "user_sid",
        "evidence_id",
        "event_type"
    ],
    chunksize=100000,
    low_memory=False
):
    windows = chunk[chunk["source"] == "Windows Event Log"].copy()

    windows["event_id"] = (
        windows["original_event_id"]
        .astype(str)
        .str.replace(r"\.0$", "", regex=True)
    )

    windows = windows[windows["event_id"].isin(target_ids)]

    if not windows.empty:
        events.append(windows)

df = pd.concat(events, ignore_index=True)

df["timestamp"] = pd.to_datetime(
    df["timestamp"], errors="coerce"
)

df = df.dropna(subset=["timestamp"])
df = df.sort_values("timestamp")

print("Total target events:", len(df))

for first, second, label in patterns:
    a = df[df["event_id"] == first]
    b = df[df["event_id"] == second]

    matches = []

    for _, event_a in a.iterrows():
        candidates = b[
            (b["timestamp"] >= event_a["timestamp"])
            & (
                b["timestamp"]
                <= event_a["timestamp"] + pd.Timedelta(minutes=10)
            )
        ]

        for _, event_b in candidates.iterrows():
            sid_a = event_a["user_sid"]
            sid_b = event_b["user_sid"]

            same_sid = (
                pd.notna(sid_a)
                and pd.notna(sid_b)
                and str(sid_a) == str(sid_b)
            )

            matches.append({
                "first_time": event_a["timestamp"],
                "second_time": event_b["timestamp"],
                "difference_minutes": round(
                    (event_b["timestamp"] - event_a["timestamp"]).total_seconds() / 60,
                    2
                ),
                "first_sid": sid_a,
                "second_sid": sid_b,
                "same_sid": same_sid,
                "first_evidence": event_a["evidence_id"],
                "second_evidence": event_b["evidence_id"]
            })

    print(f"\n--- {label} ---")
    print("Candidate sequences:", len(matches))

    for match in matches[:5]:
        print(match)