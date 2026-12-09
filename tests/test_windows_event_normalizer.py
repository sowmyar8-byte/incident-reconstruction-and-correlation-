
import pandas as pd

from modules.windows_event_normalizer import normalize_windows_events


def run_tests():

    sample_data = pd.DataFrame({
        "id": [101, 102, 103, 104, 105],
        "timestamp": [
            "2015-03-22 14:34:24",
            "2015-03-22 14:51:18",
            "2015-03-22 15:56:45",
            "2015-03-22 16:00:00",
            "2015-03-22 16:05:00"
        ],
        "event_id": [4624, 4625, 4634, 4720, 99999],
        "source_name": [
            "Microsoft-Windows-Security-Auditing",
            "EventSystem",
            "Microsoft-Windows-Security-Auditing",
            "Microsoft-Windows-Security-Auditing",
            "Unknown Provider"
        ],
        "channel": [
            "Security",
            "Application",
            "Security",
            "Security",
            "System"
        ],
        "computer_name": [
            "informant-PC",
            "informant-PC",
            "informant-PC",
            "informant-PC",
            "informant-PC"
        ],
        "user_sid": [
            "S-1-5-18",
            None,
            "S-1-5-21-1000",
            "S-1-5-21-1001",
            None
        ],
        "execution_process_id": [100, 200, 300, 400, 500],
        "recovered": [0, 0, 0, 0, 0]
    })

    result = normalize_windows_events(sample_data)

    # Test 1: All valid records are retained.
    assert len(result) == 5
    print("PASS: Valid records are retained")

    # Test 2: Event ID mappings work.
    assert result.iloc[0]["event_type"] == "Successful Login"
    print("PASS: Known event IDs are mapped")

    # Test 3: Original event IDs are preserved.
    assert result.iloc[0]["original_event_id"] == "4624"
    print("PASS: Original event IDs are preserved")

    # Test 4: Unknown event IDs are retained.
    unknown = result[
        result["original_event_id"] == "99999"
    ]
    assert len(unknown) == 1
    assert unknown.iloc[0]["event_type"] == "Windows Event 99999"
    print("PASS: Unknown event IDs are retained")

    # Test 5: Evidence identifiers are generated.
    assert result["evidence_id"].notna().all()
    assert result["evidence_id"].is_unique
    print("PASS: Evidence identifiers are unique")

    # Test 6: Original event source and channel are preserved.
    failed_login = result[
        result["original_event_id"] == "4625"
    ].iloc[0]

    assert failed_login["source_name"] == "EventSystem"
    assert failed_login["channel"] == "Application"
    print("PASS: Original source and channel are preserved")

    # Test 7: Invalid timestamps are removed.
    invalid_data = sample_data.copy()
    invalid_data.loc[0, "timestamp"] = "invalid timestamp"

    invalid_result = normalize_windows_events(invalid_data)

    assert len(invalid_result) == 4
    print("PASS: Invalid timestamps are excluded")

    # Test 8: Missing required columns are rejected.
    incomplete_data = sample_data.drop(columns=["event_id"])

    try:
        normalize_windows_events(incomplete_data)
        raise AssertionError("Missing column was not detected")
    except ValueError:
        print("PASS: Missing required columns are detected")

    print("\nAll Windows event normalizer tests passed.")


if __name__ == "__main__":
    run_tests()
