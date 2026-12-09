from pathlib import Path
import pandas as pd

dataset_folder = Path("data/raw/public_dataset")

files = list(
    dataset_folder.rglob("NIST_Data_Leakage_Case_evt.csv")
)

if not files:
    print("NIST event dataset not found.")
    raise SystemExit

df = pd.read_csv(files[0])

security_event_ids = [
    "4624",  # Successful logon
    "4625",  # Failed logon
    "4634",  # Logoff
    "4648",  # Explicit credentials used
    "4672",  # Special privileges assigned
    "4688",  # Process creation
    "4697",  # Service installed
    "4720",  # User account created
    "4728",  # Member added to security-enabled global group
    "1102"   # Security audit log cleared
]

df["event_id"] = (
    df["event_id"].astype(str).str.strip()
)

print("=" * 65)
print("NEXUSTRACE - SECURITY EVENT ANALYSIS")
print("=" * 65)

for event_id in security_event_ids:

    matching = df[df["event_id"] == event_id]

    print(f"\nEvent ID: {event_id}")
    print("Records:", len(matching))

    if not matching.empty:
        print(
            matching[
                [
                    "timestamp",
                    "source_name",
                    "channel",
                    "computer_name",
                    "user_sid"
                ]
            ].head(3).to_string(index=False)
        )

print("\n" + "=" * 65)
print("SECURITY EVENT INSPECTION COMPLETED")
print("=" * 65)