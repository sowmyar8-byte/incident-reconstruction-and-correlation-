
import os

from modules.ntfs_normalizer import normalize_ntfs_csv


INPUT_PATH = os.path.join(
    "data",
    "raw",
    "public_dataset",
    "Dataset of Windows operating system forensics artefacts",
    "Dataset of Windows operating system forensics artefacts",
    "NIST_Data_Leakage_Case",
    "NIST_Data_Leakage_Case_file.csv"
)

OUTPUT_PATH = os.path.join(
    "data",
    "processed",
    "nist_ntfs_normalized.csv"
)


def main():
    print("\nNEXUSTRACE - NTFS DATASET PREPARATION")
    print("=" * 50)

    print("Input dataset:", INPUT_PATH)
    print("Output dataset:", OUTPUT_PATH)
    print("\nStarting chunk-based normalization...")

    result = normalize_ntfs_csv(
        input_path=INPUT_PATH,
        output_path=OUTPUT_PATH,
        chunksize=100000
    )

    print("\nNORMALIZATION SUMMARY")
    print("-" * 40)

    print("Input records:", result["input_records"])
    print("Normalized records:", result["normalized_records"])
    print("Excluded records:", result["excluded_records"])

    print(
        "Suspected placeholder timestamps:",
        result["suspected_placeholder_timestamps"]
    )

    print("Output file:", result["output_path"])

    if not os.path.exists(OUTPUT_PATH):
        raise RuntimeError(
            "Normalized output file was not created."
        )

    print(
        "Output file size:",
        round(os.path.getsize(OUTPUT_PATH) / (1024 * 1024), 2),
        "MB"
    )

    print("\nPASS: NTFS dataset preparation completed.")


if __name__ == "__main__":
    main()
