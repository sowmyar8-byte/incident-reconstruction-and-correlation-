
from pathlib import Path
import pandas as pd

from modules.windows_event_normalizer import normalize_windows_events


def main():

    dataset_folder = Path("data/raw/public_dataset")

    matching_files = list(
        dataset_folder.rglob("NIST_Data_Leakage_Case_evt.csv")
    )

    if not matching_files:
        raise FileNotFoundError(
            "NIST_Data_Leakage_Case_evt.csv was not found. "
            "Check the public_dataset folder."
        )

    dataset_path = matching_files[0]

    print("NIST Dataset Normalization Test")
    print("--------------------------------")
    print(f"Dataset: {dataset_path.name}")

    # Load the original dataset.
    original_df = pd.read_csv(dataset_path)

    original_count = len(original_df)

    print(f"Original records: {original_count}")

    # Normalize Windows event records.
    normalized_df = normalize_windows_events(original_df)

    normalized_count = len(normalized_df)
    excluded_count = original_count - normalized_count

    print(f"Normalized records: {normalized_count}")
    print(f"Excluded records: {excluded_count}")

    # Validate the normalized output.
    required_output_columns = [
        "timestamp",
        "source",
        "event_type",
        "description",
        "evidence_id",
        "original_event_id"
    ]

    for column in required_output_columns:
        assert column in normalized_df.columns, (
            f"Missing output column: {column}"
        )

    assert normalized_df["timestamp"].notna().all()
    assert normalized_df["evidence_id"].notna().all()
    assert normalized_df["evidence_id"].is_unique

    print("\nPASS: Required normalized columns exist")
    print("PASS: All retained timestamps are valid")
    print("PASS: Evidence identifiers are unique")

    # Display mapped event counts.
    print("\nNormalized Event Type Counts:")
    print(normalized_df["event_type"].value_counts().head(15))

    # Display important event ID counts.
    print("\nImportant Windows Event IDs:")

    for event_id in ["4624", "4625", "4634", "4648", "4672", "4720", "4728"]:
        count = (
            normalized_df["original_event_id"] == event_id
        ).sum()

        print(f"Event ID {event_id}: {count}")

    # Check the source classification.
    assert (
        normalized_df["source"] == "Windows Event Log"
    ).all()

    print("\nPASS: Evidence source classification is consistent")

    # Save a small normalized preview, not the complete dataset.
    preview_path = Path(
        "data/processed/nist_normalized_preview.csv"
    )

    preview_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    normalized_df.head(100).to_csv(
        preview_path,
        index=False
    )

    print(f"\nPreview saved to: {preview_path}")
    print("\nNIST normalization test completed successfully.")


if __name__ == "__main__":
    main()
