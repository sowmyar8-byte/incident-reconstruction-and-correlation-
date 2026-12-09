import sys
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from modules.correlation_engine import correlate_events


def create_test_data():
    return pd.DataFrame([
        {
            "timestamp": "2025-01-01T10:00:00Z",
            "source": "Windows Event Log",
            "event_type": "File Access Event",
            "evidence_id": "WIN-001",
            "computer_name": "PC-01",
            "timestamp_usable_for_correlation": True
        },
        {
            "timestamp": "2025-01-01T10:03:00Z",
            "source": "NTFS File System",
            "event_type": "File System Record",
            "evidence_id": "NTFS-001",
            "computer_name": None,
            "timestamp_usable_for_correlation": True
        },
        {
            "timestamp": "2025-01-01T10:30:00Z",
            "source": "Windows Event Log",
            "event_type": "Login Event",
            "evidence_id": "WIN-002",
            "computer_name": "PC-02",
            "timestamp_usable_for_correlation": True
        },
        {
            "timestamp": "2025-01-01T10:02:00Z",
            "source": "NTFS File System",
            "event_type": "Unusable Timestamp Record",
            "evidence_id": "NTFS-002",
            "computer_name": None,
            "timestamp_usable_for_correlation": False
        }
    ])


def test_cross_source_temporal_matching():
    results = correlate_events(create_test_data(), time_window_minutes=10)

    assert len(results) == 1
    assert set(results[0]["sources"]) == {
        "Windows Event Log",
        "NTFS File System"
    }
    assert results[0]["time_difference_minutes"] == 3
    assert results[0]["identity_verified"] is False


def test_unusable_timestamp_is_excluded():
    results = correlate_events(create_test_data(), time_window_minutes=10)

    all_ids = [
        evidence_id
        for result in results
        for evidence_id in result["evidence_ids"]
    ]

    assert "NTFS-002" not in all_ids


def test_events_outside_window_do_not_match():
    data = create_test_data().iloc[[0, 2]].copy()

    results = correlate_events(data, time_window_minutes=10)

    assert results == []


def test_maximum_results_limit():
    data = pd.DataFrame([
        {
            "timestamp": f"2025-01-01T10:{minute:02d}:00Z",
            "source": source,
            "event_type": "Test Event",
            "evidence_id": f"{source}-{minute}",
            "timestamp_usable_for_correlation": True
        }
        for source in ["Windows Event Log", "NTFS File System"]
        for minute in range(3)
    ])

    results = correlate_events(
        data,
        time_window_minutes=10,
        max_results=2
    )

    assert len(results) == 2


def test_shared_entity_context():
    data = pd.DataFrame([
        {
            "timestamp": "2025-01-01T10:00:00Z",
            "source": "Windows Event Log",
            "event_type": "Event A",
            "evidence_id": "WIN-010",
            "computer_name": "PC-01"
        },
        {
            "timestamp": "2025-01-01T10:02:00Z",
            "source": "NTFS File System",
            "event_type": "Event B",
            "evidence_id": "NTFS-010",
            "computer_name": "PC-01"
        }
    ])

    results = correlate_events(data)

    assert len(results) == 1
    assert results[0]["matched_entities"]["computer_name"] == "PC-01"
    assert results[0]["identity_verified"] is False


if __name__ == "__main__":
    tests = [
        test_cross_source_temporal_matching,
        test_unusable_timestamp_is_excluded,
        test_events_outside_window_do_not_match,
        test_maximum_results_limit,
        test_shared_entity_context
    ]

    for test in tests:
        test()
        print(f"PASS: {test.__name__}")

    print("\nAll correlation engine tests passed.")
    
from modules.dataset_correlation import analyze_dataset_correlations


def test_large_dataset_correlation():
    import tempfile
    from pathlib import Path

    sample = pd.DataFrame([
        {
            "timestamp": "2025-01-01T10:00:00Z",
            "source": "Windows Event Log",
            "event_type": "Login Event",
            "evidence_id": "WIN-TEST-01",
            "timestamp_usable_for_correlation": True
        },
        {
            "timestamp": "2025-01-01T10:03:00Z",
            "source": "NTFS File System",
            "event_type": "File Record",
            "evidence_id": "NTFS-TEST-01",
            "timestamp_usable_for_correlation": True
        },
        {
            "timestamp": "2025-01-01T10:30:00Z",
            "source": "NTFS File System",
            "event_type": "Distant File Record",
            "evidence_id": "NTFS-TEST-02",
            "timestamp_usable_for_correlation": True
        },
        {
            "timestamp": "1970-01-01T00:00:01Z",
            "source": "NTFS File System",
            "event_type": "Placeholder Timestamp",
            "evidence_id": "NTFS-TEST-03",
            "timestamp_usable_for_correlation": False
        }
    ])

    with tempfile.TemporaryDirectory() as temp_dir:
        path = Path(temp_dir) / "sample.csv"
        sample.to_csv(path, index=False)

        report = analyze_dataset_correlations(
            dataset_path=str(path),
            time_window_minutes=5,
            chunksize=2,
            max_results=20
        )

    assert report["total_records_scanned"] == 4
    assert report["correlations_found"] == 1
    assert report["results"][0]["windows_evidence_id"] == "WIN-TEST-01"
    assert report["results"][0]["ntfs_evidence_id"] == "NTFS-TEST-01"
    assert report["results"][0]["time_difference_minutes"] == 3
    assert report["results"][0]["identity_verified"] is False

    print("PASS: test_large_dataset_correlation")

