
import pandas as pd


# Windows Security Event ID mappings.
# These mappings identify event categories, not confirmed attacks.
EVENT_MAPPINGS = {
    "4624": {
        "event_type": "Successful Login",
        "description": "A Windows logon event was recorded."
    },
    "4625": {
        "event_type": "Failed Login",
        "description": "A Windows logon failure event was recorded."
    },
    "4634": {
        "event_type": "Logoff",
        "description": "A Windows logoff event was recorded."
    },
    "4648": {
        "event_type": "Explicit Credential Logon",
        "description": "A logon attempt using explicit credentials was recorded."
    },
    "4672": {
        "event_type": "Special Privilege Assignment",
        "description": "Special privileges were assigned to a logon."
    },
    "4720": {
        "event_type": "User Account Created",
        "description": "A user account creation event was recorded."
    },
    "4728": {
        "event_type": "Group Membership Changed",
        "description": (
            "A member was added to a security-enabled global group."
        )
    }
}


REQUIRED_COLUMNS = [
    "id",
    "timestamp",
    "event_id",
    "source_name",
    "channel",
    "computer_name"
]


def normalize_windows_events(df):
    """
    Convert Windows event-log records into NexusTrace's
    normalized evidence format.

    Original event identifiers and forensic context are preserved.
    Unmapped event IDs are retained as Windows events.
    """

    if df.empty:
        return pd.DataFrame()

    # Validate required columns.
    missing_columns = [
        column for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required Windows event columns: {missing_columns}"
        )

    result = df.copy()

    # Preserve original event identifiers as strings.
    result["event_id"] = (
        result["event_id"]
        .astype("string")
        .str.strip()
    )

    # Parse mixed timestamp formats without assuming UTC.
    result["timestamp"] = pd.to_datetime(
        result["timestamp"],
        format="mixed",
        errors="coerce"
    )

    # Remove records with invalid timestamps or missing IDs.
    result = result.dropna(
        subset=["timestamp", "id", "event_id"]
    ).copy()

    result["id"] = (
        result["id"]
        .astype(str)
        .str.strip()
    )

    result = result[
        (result["id"] != "") &
        (result["event_id"] != "")
    ].copy()

    # Normalize event source and channel text.
    for column in ["source_name", "channel", "computer_name"]:
        result[column] = (
            result[column]
            .fillna("Unknown")
            .astype(str)
            .str.strip()
        )

    # Map known and unknown Windows event IDs.
    def get_event_mapping(event_id):
        return EVENT_MAPPINGS.get(
            event_id,
            {
                "event_type": f"Windows Event {event_id}",
                "description": (
                    f"Windows event ID {event_id} was recorded. "
                    "Further investigation may be required."
                )
            }
        )

    result["event_type"] = result["event_id"].map(
        lambda event_id: get_event_mapping(event_id)["event_type"]
    )

    result["description"] = result["event_id"].map(
        lambda event_id: get_event_mapping(event_id)["description"]
    )

    # Preserve the original dataset ID as the evidence identifier.
    result["evidence_id"] = "WIN-" + result["id"]

    # Identify the logical evidence source.
    result["source"] = "Windows Event Log"

    # Preserve the original event context.
    result["original_event_id"] = result["event_id"]

    # Retain available forensic context fields.
    normalized_columns = [
        "timestamp",
        "source",
        "event_type",
        "description",
        "evidence_id",
        "original_event_id",
        "source_name",
        "channel",
        "computer_name",
        "user_sid",
        "execution_process_id",
        "recovered"
    ]

    available_columns = [
        column for column in normalized_columns
        if column in result.columns
    ]

    return (
        result[available_columns]
        .sort_values("timestamp", kind="stable")
        .reset_index(drop=True)
    )
