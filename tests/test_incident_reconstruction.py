
import sys
from pathlib import Path

import pandas as pd

# Add the NexusTrace project root to Python's import path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from modules.incident_reconstruction import reconstruct_incidents


def test_failed_login_followed_by_successful_login():

    data = {
        "timestamp": [
            "2026-11-04T09:00:00Z",
            "2026-11-04T09:05:00Z"
        ],
        "event_type": [
            "Failed Login",
            "Successful Login"
        ],
        "evidence_id": ["EV-001", "EV-002"],
        "source": [
            "Windows Security Log",
            "Windows Security Log"
        ]
    }

    df = pd.DataFrame(data)
    incidents = reconstruct_incidents(df)

    assert len(incidents) == 1
    assert incidents[0]["incident_type"] == "Authentication Sequence"
    assert incidents[0]["evidence_ids"] == ["EV-001", "EV-002"]
    assert incidents[0]["time_difference_minutes"] == 5

    print("PASS: Authentication sequence test")


def test_events_outside_time_window():

    data = {
        "timestamp": [
            "2026-11-04T09:00:00Z",
            "2026-11-04T09:30:00Z"
        ],
        "event_type": [
            "Failed Login",
            "Successful Login"
        ],
        "evidence_id": ["EV-003", "EV-004"],
        "source": [
            "Windows Security Log",
            "Windows Security Log"
        ]
    }

    df = pd.DataFrame(data)
    incidents = reconstruct_incidents(df)

    assert len(incidents) == 0

    print("PASS: Time-window validation test")


if __name__ == "__main__":
    test_failed_login_followed_by_successful_login()
    test_events_outside_time_window()

    print("\nAll incident reconstruction tests passed.")
