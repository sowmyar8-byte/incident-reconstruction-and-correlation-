
import pandas as pd

from modules.ntfs_normalizer import normalize_ntfs_chunk


def create_sample_data():
    return pd.DataFrame({
        "id": ["101", "102", "103", "104"],
        "timestamp": [
            "2012-07-26 01:26:46",
            "1970-01-01 00:00:01",
            "2015-03-25 11:13:28",
            "invalid_timestamp"
        ],
        "epochtime": [
            1343266006.0,
            1.0,
            1427282008.0,
            100.0
        ],
        "filename": [
            "powershell.exe",
            "$MFT",
            "document.docx",
            "unknown.txt"
        ],
        "inode": [1001, 1002, 1003, 1004],
        "file_path": [
            "C:\\Windows\\System32\\powershell.exe",
            "",
            "C:\\Users\\Test\\document.docx",
            ""
        ],
        "file_executable": [1, 0, 0, 0],
        "sha_256": [
            "abc123",
            None,
            "def456",
            None
        ]
    })


def test_valid_records_are_retained():
    result = normalize_ntfs_chunk(create_sample_data())

    assert len(result) == 3
    print("PASS: Invalid timestamps are excluded")


def test_source_and_event_type():
    result = normalize_ntfs_chunk(create_sample_data())

    assert (result["source"] == "NTFS File System").all()
    assert (
        result["event_type"] == "NTFS File-System Record"
    ).all()

    print("PASS: Evidence source and event type are normalized")


def test_placeholder_timestamp():
    result = normalize_ntfs_chunk(create_sample_data())

    placeholder = result[
        result["evidence_id"] == "NTFS-102"
    ]

    assert len(placeholder) == 1
    assert (
        placeholder.iloc[0]["timestamp_quality"]
        == "Suspected Placeholder"
    )
    assert not bool(
        placeholder.iloc[0]["timestamp_usable_for_correlation"]
    )

    print("PASS: Suspected placeholder timestamp is flagged")


def test_original_metadata_is_preserved():
    result = normalize_ntfs_chunk(create_sample_data())

    record = result[
        result["evidence_id"] == "NTFS-101"
    ].iloc[0]

    assert record["filename"] == "powershell.exe"
    assert record["inode"] == 1001
    assert record["original_epoch"] == 1343266006.0
    assert record["sha_256"] == "abc123"

    print("PASS: Original forensic metadata is preserved")


def test_evidence_identifiers():
    result = normalize_ntfs_chunk(create_sample_data())

    assert result["evidence_id"].is_unique
    assert result["evidence_id"].str.startswith("NTFS-").all()

    print("PASS: Evidence identifiers are unique and prefixed")


def test_missing_columns():
    sample = create_sample_data().drop(columns=["inode"])

    try:
        normalize_ntfs_chunk(sample)
    except ValueError:
        print("PASS: Missing required columns are detected")
    else:
        raise AssertionError(
            "Expected ValueError for missing required columns"
        )


if __name__ == "__main__":
    test_valid_records_are_retained()
    test_source_and_event_type()
    test_placeholder_timestamp()
    test_original_metadata_is_preserved()
    test_evidence_identifiers()
    test_missing_columns()

    print("\nAll NTFS normalizer tests passed.")
