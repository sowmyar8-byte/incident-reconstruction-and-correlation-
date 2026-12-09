
from pathlib import Path
import pandas as pd

dataset_folder = Path("data/raw/public_dataset")

files = list(
    dataset_folder.rglob("NIST_Data_Leakage_Case_evt.csv")
)

if not files:
    print("NIST event-log CSV not found.")
    raise SystemExit

file_path = files[0]

print("Dataset:", file_path.name)

df = pd.read_csv(file_path)

print("\nTotal event records:", len(df))

print("\nTop 20 Event IDs:")
print(
    df["event_id"]
    .value_counts(dropna=False)
    .head(20)
)

print("\nTop 15 Event Sources:")
print(
    df["source_name"]
    .value_counts(dropna=False)
    .head(15)
)

print("\nEvent Channels:")
print(
    df["channel"]
    .value_counts(dropna=False)
    .head(10)
)

timestamps = pd.to_datetime(
    df["timestamp"],
    errors="coerce"
)

print("\nTimestamp range:")
print("Earliest:", timestamps.min())
print("Latest:", timestamps.max())

print("\nMissing timestamps:", timestamps.isna().sum())

print("\nInspection completed.")
