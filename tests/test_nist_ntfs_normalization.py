
import os
import pandas as pd

from modules.ntfs_normalizer import normalize_ntfs_chunk


DATASET_PATH = os.path.join(
    "data",
    "raw",
    "public_dataset",
    "Dataset of Windows operating system forensics artefacts",
    "Dataset of Windows operating system forensics artefacts",
    "NIST_Data_Leakage_Case",
    "NIST_Data_Leakage_Case_file.csv"
)


def test_nist_ntfs_dataset():
    print("\nNIST NTFS REAL DATASET TEST")
    print("-" * 45)

    if not os.path.exists(DATASET_PATH):
        raise FileNotFoundError(
            f"Dataset not found: {DATASET_PATH}"
        )

    total_input = 0
    total_normalized = 0
    total_placeholders = 0
    total_chunks = 0
    evidence_ids = set()

    for chunk in pd.read_csv(
        DATASET_PATH,
        chunksize=100000,
        low_memory=False
    ):
        total_chunks += 1
        total_input += len(chunk)

        normalized = normalize_ntfs_chunk(chunk)

        total_normalized += len(normalized)

        if not normalized.empty:
            total_placeholders += int(
                (
                    normalized["timestamp_quality"]
                    == "Suspected Placeholder"
                ).sum()
            )

            evidence_ids.update(
                normalized["evidence_id"].tolist()
            )

            assert (
                normalized["source"] == "NTFS File System"
            ).all()

            assert normalized["timestamp"].notna().all()

    print(f"Chunks processed: {total_chunks}")
    print(f"Original records: {total_input}")
    print(f"Normalized records: {total_normalized}")
    print(f"Excluded records: {total_input - total_normalized}")
    print(
        "Suspected placeholder timestamps:",
        total_placeholders
    )
    print(f"Unique evidence IDs: {len(evidence_ids)}")

    assert total_input > 0
    assert total_normalized > 0
    assert len(evidence_ids) == total_normalized

    print("\nPASS: Real NIST NTFS dataset processed in chunks")
    print("PASS: Normalized records contain valid timestamps")
    print("PASS: Evidence identifiers are unique")
    print("PASS: NTFS source classification is consistent")

    print("\nNIST NTFS dataset test completed successfully.")


if __name__ == "__main__":
    test_nist_ntfs_dataset()
