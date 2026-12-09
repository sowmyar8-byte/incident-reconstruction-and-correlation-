
import os
import pandas as pd

from modules.windows_event_normalizer import normalize_windows_events


INPUT_PATH = os.path.join(
    "data",
    "raw",
    "public_dataset",
    "Dataset of Windows operating system forensics artefacts",
    "Dataset of Windows operating system forensics artefacts",
    "NIST_Data_Leakage_Case",
    "NIST_Data_Leakage_Case_evt.csv"
)

OUTPUT_PATH = os.path.join(
    "data",
    "processed",
    "nist_windows_events_normalized.csv"
)


def prepare_event_dataset(
    input_path=INPUT_PATH,
    output_path=OUTPUT_PATH,
    chunksize=50000
):
    """Normalize Windows Event Log records and save the result."""

    if not os.path.exists(input_path):
        raise FileNotFoundError(
            f"Input dataset not found: {input_path}"
        )

    os.makedirs(
        os.path.dirname(output_path),
        exist_ok=True
    )

    if os.path.exists(output_path):
        os.remove(output_path)

    total_input = 0
    total_normalized = 0
    first_chunk = True

    for chunk in pd.read_csv(
        input_path,
        chunksize=chunksize,
        low_memory=False
    ):
        total_input += len(chunk)

        normalized = normalize_windows_events(chunk)

        if normalized.empty:
            continue

        total_normalized += len(normalized)

        normalized.to_csv(
            output_path,
            mode="w" if first_chunk else "a",
            header=first_chunk,
            index=False
        )

        first_chunk = False

    if first_chunk:
        raise ValueError(
            "No valid Windows Event Log records were produced."
        )

    return {
        "input_records": total_input,
        "normalized_records": total_normalized,
        "excluded_records": total_input - total_normalized,
        "output_path": output_path,
        "output_size_mb": round(
            os.path.getsize(output_path) / (1024 * 1024),
            2
        )
    }


if __name__ == "__main__":
    print("\nNEXUSTRACE - WINDOWS EVENT DATASET PREPARATION")
    print("=" * 55)

    result = prepare_event_dataset()

    print("\nPREPARATION SUMMARY")
    print("-" * 40)
    print("Input records:", result["input_records"])
    print("Normalized records:", result["normalized_records"])
    print("Excluded records:", result["excluded_records"])
    print("Output file:", result["output_path"])
    print("Output size:", result["output_size_mb"], "MB")

    print("\nPASS: Windows Event Log dataset prepared.")
