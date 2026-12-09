
import math
import pandas as pd

from modules.forensic_ontology import (
    classify_forensic_record,
    get_cross_role_affinity,
)


ENTITY_COLUMNS = [
    "computer_name",
    "user_sid",
    "file_path",
    "filename",
    "execution_process_id"
]


def correlate_events(
    df,
    time_window_minutes=10,
    max_matches_per_event=3,
    max_results=500
):
    """
    Identify cross-source temporal associations.

    Results are investigative leads, not proof of
    identity, causation, or a confirmed incident.

    The function is intended for manageable uploaded
    datasets, not the complete 1.9-million-row timeline.
    """

    if df.empty:
        return []

    if (
        isinstance(time_window_minutes, bool)
        or not isinstance(time_window_minutes, (int, float))
        or not math.isfinite(time_window_minutes)
        or time_window_minutes <= 0
    ):
        raise ValueError("Time window must be a positive finite number.")

    for value, name in [
        (max_matches_per_event, "max_matches_per_event"),
        (max_results, "max_results")
    ]:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{name} must be a positive integer.")

    required = [
        "timestamp",
        "source",
        "event_type",
        "evidence_id"
    ]

    missing = [column for column in required if column not in df.columns]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    events = df.copy()

    for column in ["source", "event_type", "evidence_id"]:
        events[column] = events[column].astype("string").str.strip()

        if events[column].isna().any() or events[column].eq("").any():
            raise ValueError(f"Missing or empty values found in {column}.")

    events["timestamp"] = pd.to_datetime(
        events["timestamp"],
        errors="coerce",
        utc=True
    )

    if events["timestamp"].isna().any():
        raise ValueError("Invalid timestamps found.")

    # Respect the dataset's timestamp usability indicator.
    if "timestamp_usable_for_correlation" in events.columns:
        usable = events["timestamp_usable_for_correlation"]

        if usable.dtype != bool:
            usable = (
                usable.astype("string")
                .str.strip()
                .str.lower()
                .map({"true": True, "false": False})
            )

        events = events.loc[usable.fillna(False)].copy()

    events = events.sort_values("timestamp").reset_index(drop=True)

    if events["source"].nunique() < 2:
        return []

    window = pd.Timedelta(minutes=time_window_minutes)

    # Store records by source for cross-source comparisons.
    source_groups = {
        source: group.reset_index(drop=True)
        for source, group in events.groupby("source", sort=True)
    }

    results = []
    result_number = 1

    source_names = list(source_groups.keys())

    for source_index, source_a in enumerate(source_names):
        group_a = source_groups[source_a]

        for source_b in source_names[source_index + 1:]:
            group_b = source_groups[source_b]

            timestamps_b = group_b["timestamp"]
            roles_a = [classify_forensic_record(row) for _, row in group_a.iterrows()]
            roles_b = [classify_forensic_record(row) for _, row in group_b.iterrows()]
            tau = max(1.5, float(time_window_minutes) / 2.5)

            for idx_a, (_, event_a) in enumerate(group_a.iterrows()):
                role_a = roles_a[idx_a]
                lower = event_a["timestamp"] - window
                upper = event_a["timestamp"] + window

                start = timestamps_b.searchsorted(lower, side="left")
                end = timestamps_b.searchsorted(upper, side="right")

                candidates = group_b.iloc[start:end]

                if candidates.empty:
                    continue

                # Rank candidates in-window by Hawkes Semantic Bridge score, then proximity.
                scored_rows = []
                for pos_offset, (_, event_b) in enumerate(candidates.iterrows()):
                    role_b = roles_b[start + pos_offset]
                    diff_min = abs((event_b["timestamp"] - event_a["timestamp"]).total_seconds()) / 60.0
                    affinity = get_cross_role_affinity(
                        role_a["forensic_role"],
                        role_b["forensic_role"],
                    )
                    hawkes_decay = math.exp(-diff_min / tau)
                    salience_mean = 0.5 * (role_a["role_salience"] + role_b["role_salience"])
                    pre_score = (0.55 * affinity + 0.45 * salience_mean) * hawkes_decay
                    scored_rows.append((pre_score, diff_min, event_b, role_b, affinity, hawkes_decay, salience_mean))

                scored_rows.sort(key=lambda item: (-item[0], item[1]))

                for pre_score, difference, event_b, role_b, affinity, hawkes_decay, salience_mean in scored_rows[:max_matches_per_event]:

                    matched_entities = {}

                    for column in ENTITY_COLUMNS:
                        if column not in events.columns:
                            continue

                        value_a = event_a.get(column)
                        value_b = event_b.get(column)

                        if pd.isna(value_a) or pd.isna(value_b):
                            continue

                        value_a = str(value_a).strip()
                        value_b = str(value_b).strip()

                        if value_a and value_a == value_b:
                            matched_entities[column] = value_a

                    event_records = []

                    for event in [event_a, event_b]:
                        event_records.append({
                            "evidence_id": str(event["evidence_id"]),
                            "source": str(event["source"]),
                            "event_type": str(event["event_type"]),
                            "timestamp": event["timestamp"].isoformat()
                        })

                    entity_boost = 0.25 if matched_entities else 0.0
                    semantic_bridge_score = round(
                        min(1.0, pre_score + entity_boost),
                        4,
                    )

                    if matched_entities:
                        bridge_type = "Entity-Supported Context"
                    elif "VSS_SHADOW_COPY" in role_a["artifact_flags"] or "VSS_SHADOW_COPY" in role_b["artifact_flags"]:
                        bridge_type = "Shadow-Volume Anchor"
                    elif semantic_bridge_score >= 0.40:
                        bridge_type = "Semantic-Causal Bridge"
                    else:
                        bridge_type = "Temporal Proximity"

                    if event_a["timestamp"] <= event_b["timestamp"]:
                        causal_direction = f"{role_a['forensic_role']} -> {role_b['forensic_role']}"
                    else:
                        causal_direction = f"{role_b['forensic_role']} -> {role_a['forensic_role']}"

                    results.append({
                        "cluster_id": f"NT-CL-{result_number:04d}",
                        "event_count": 2,
                        "sources": [source_a, source_b],
                        "evidence_ids": [
                            event_a["evidence_id"],
                            event_b["evidence_id"]
                        ],
                        "events": event_records,
                        "matched_entities": matched_entities,
                        "correlation_window_minutes": time_window_minutes,
                        "time_difference_minutes": round(difference, 4),
                        "semantic_bridge_score": semantic_bridge_score,
                        "hawkes_temporal_weight": round(hawkes_decay, 4),
                        "role_affinity": round(affinity, 4),
                        "forensic_roles": [
                            role_a["forensic_role"],
                            role_b["forensic_role"],
                        ],
                        "bridge_type": bridge_type,
                        "causal_direction": causal_direction,
                        "correlation_method": (
                            "Temporal + Shared Entity Context"
                            if matched_entities
                            else f"Hawkes Semantic Bridge ({bridge_type})"
                        ),
                        "confidence": (
                            "High Investigative Priority"
                            if semantic_bridge_score >= 0.55
                            else "Requires Investigation"
                        ),
                        "correlation_reason": (
                            "Records from two different evidence sources "
                            "occurred within the configured time window. "
                            + (
                                "Matching entity values were observed. "
                                if matched_entities
                                else "Cross-schema semantic ontology bridged disjoint artifacts. "
                            )
                            + f"Bridge score: {semantic_bridge_score:.2f} ({causal_direction})."
                        ),
                        "identity_verified": False,
                        "status": "Requires Review"
                    })

                    result_number += 1

                    if len(results) >= max_results:
                        results.sort(
                            key=lambda item: (
                                -item["semantic_bridge_score"],
                                item["time_difference_minutes"],
                            )
                        )
                        return results

    results.sort(
        key=lambda item: (
            -item["semantic_bridge_score"],
            item["time_difference_minutes"],
        )
    )
    return results
