
import math
import re

import pandas as pd


def _clean_value(value):
    """Normalize values and safely handle missing data."""

    if value is None:
        return ""

    try:
        if pd.isna(value):
            return ""
    except (TypeError, ValueError):
        pass

    value = str(value).strip()

    if value.lower() in ("", "nan", "none", "null", "nat"):
        return ""

    return value


def _get_event_id(row):
    """Identify supported Windows event IDs."""

    original_id = _clean_value(
        row.get("original_event_id", "")
    )

    if original_id:
        match = re.search(
            r"\b(4624|4625|4648|4720|4728)\b",
            original_id
        )

        if match:
            return match.group(1)

    event_type = _clean_value(
        row.get("event_type", "")
    ).lower()

    name_mapping = {
        "failed login": "4625",
        "failed logon": "4625",
        "successful login": "4624",
        "successful logon": "4624",
        "explicit credential logon": "4648",
        "user account created": "4720",
        "member added to security-enabled group": "4728",
        "group membership changed": "4728",
    }

    if event_type in name_mapping:
        return name_mapping[event_type]

    match = re.search(
        r"\b(4624|4625|4648|4720|4728)\b",
        event_type
    )

    return match.group(1) if match else ""


def _get_source(row):
    """Return the available evidence source."""

    source_name = _clean_value(
        row.get("source_name", "")
    )

    if source_name:
        return source_name

    source = _clean_value(
        row.get("source", "")
    )

    return source if source else "Unknown Source"


def _compare_attributes(row_i, row_j):
    """
    Compare meaningful attributes between two events.

    Matching User SIDs indicate identity-attribute support.
    Matching non-zero process IDs indicate contextual support.
    Computer names are retained as environmental context only.
    """

    matched_attributes = []
    contextual_attributes = []

    # Computer name: environmental context only.
    computer_i = _clean_value(
        row_i.get("computer_name", "")
    )

    computer_j = _clean_value(
        row_j.get("computer_name", "")
    )

    if computer_i and computer_i == computer_j:
        contextual_attributes.append("computer_name")

    # User SID comparison.
    sid_i = _clean_value(
        row_i.get("user_sid", "")
    )

    sid_j = _clean_value(
        row_j.get("user_sid", "")
    )

    if sid_i and sid_i == sid_j:
        matched_attributes.append("user_sid")

    # Process ID comparison.
    pid_i = _clean_value(
        row_i.get("execution_process_id", "")
    )

    pid_j = _clean_value(
        row_j.get("execution_process_id", "")
    )

    invalid_pids = ("", "0", "0.0")

    if (
        pid_i not in invalid_pids
        and pid_j not in invalid_pids
        and pid_i == pid_j
    ):
        matched_attributes.append(
            "execution_process_id"
        )

    # Assign evidence classification.
    if "user_sid" in matched_attributes:
        classification = "Identity Attribute Supported"
        strength = 3

    elif "execution_process_id" in matched_attributes:
        classification = "Attribute Supported"
        strength = 2

    else:
        classification = "Temporal Only"
        strength = 1

    return {
        "matched_attributes": matched_attributes,
        "contextual_attributes": contextual_attributes,
        "user_sid_matched": (
            "user_sid" in matched_attributes
        ),
        "evidence_classification": classification,
        "strength": strength,
    }


def reconstruct_incidents(df, time_window_minutes=10):
    """
    Reconstruct possible incidents using evidence-aware
    candidate ranking and one-to-one event pairing.

    Results represent investigative candidates, not
    confirmed incidents or proof of causation.
    """

    incidents = []

    # Validate input.
    if not isinstance(df, pd.DataFrame):
        raise TypeError(
            "Input evidence must be a pandas DataFrame."
        )

    if (
        isinstance(time_window_minutes, bool)
        or not isinstance(time_window_minutes, (int, float))
    ):
        raise ValueError(
            "Time window must be a positive number."
        )

    if not math.isfinite(float(time_window_minutes)):
        raise ValueError(
            "Time window must be finite."
        )

    if time_window_minutes <= 0:
        raise ValueError(
            "Time window must be greater than zero."
        )

    if df.empty or "timestamp" not in df.columns:
        return incidents

    df = df.copy()

    # Respect the dataset's timestamp usability indicator.
    if "timestamp_usable_for_correlation" in df.columns:

        usable = (
            df["timestamp_usable_for_correlation"]
            .astype("string")
            .str.strip()
            .str.lower()
            .isin(["true", "1", "yes"])
        )

        df = df.loc[usable].copy()

    # Normalize timestamps.
    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        errors="coerce",
        utc=True
    )

    df = df.dropna(
        subset=["timestamp"]
    ).copy()

    if df.empty:
        return incidents

    df = df.sort_values(
        "timestamp",
        kind="stable"
    ).reset_index(drop=True)

    # Supported incident patterns.
    patterns = {
        "4625": {
            "target": "4624",
            "incident_type": "Authentication Sequence",
            "event_sequence": [
                "Failed Login",
                "Successful Login",
            ],
            "explanation": (
                "A failed login attempt was followed by a "
                "successful login within the configured "
                "time window. This sequence requires "
                "investigation and does not establish "
                "that the events were caused by the same actor."
            ),
        },

        "4720": {
            "target": "4728",
            "incident_type": (
                "Account Creation Followed by Group Addition"
            ),
            "event_sequence": [
                "User Account Created",
                "Member Added to Security-Enabled Group",
            ],
            "explanation": (
                "A user-account creation event was followed "
                "by a security-group membership addition "
                "within the configured time window."
            ),
        },

        "4648": {
            "target": "4624",
            "incident_type": (
                "Explicit Credentials Followed by Logon"
            ),
            "event_sequence": [
                "Explicit Credential Logon",
                "Successful Logon",
            ],
            "explanation": (
                "Explicit credential use was followed by "
                "a successful logon within the configured "
                "time window."
            ),
        },
    }

    event_ids = [
        _get_event_id(row)
        for _, row in df.iterrows()
    ]

    paired_indices = set()

    # Process events chronologically.
    for i, row_i in df.iterrows():

        if i in paired_indices:
            continue

        pattern = patterns.get(event_ids[i])

        if pattern is None:
            continue

        start_time = row_i["timestamp"]

        candidates = []

        # Evaluate all eligible target events.
        for j in range(i + 1, len(df)):

            if j in paired_indices:
                continue

            if event_ids[j] != pattern["target"]:
                continue

            row_j = df.iloc[j]

            diff_mins = (
                row_j["timestamp"] - start_time
            ).total_seconds() / 60.0

            if diff_mins < 0:
                continue

            if diff_mins > time_window_minutes:
                break

            attribute_result = _compare_attributes(
                row_i,
                row_j
            )

            candidates.append({
                "index": j,
                "row": row_j,
                "time_difference": diff_mins,
                "attribute_result": attribute_result,
            })

        if not candidates:
            continue

        # Rank by evidence strength, then temporal proximity.
        candidates.sort(
            key=lambda candidate: (
                -candidate["attribute_result"]["strength"],
                candidate["time_difference"],
            )
        )

        best_candidate = candidates[0]

        j = best_candidate["index"]
        row_j = best_candidate["row"]

        attribute_result = (
            best_candidate["attribute_result"]
        )

        # Preserve existing dashboard fields.
        incident = {
            "incident_type": pattern["incident_type"],

            "start_time": start_time.isoformat(),

            "end_time": row_j["timestamp"].isoformat(),

            "evidence_ids": [
                _clean_value(
                    row_i.get("evidence_id", "")
                ),
                _clean_value(
                    row_j.get("evidence_id", "")
                ),
            ],

            "event_sequence": pattern["event_sequence"],

            "sources": [
                _get_source(row_i),
                _get_source(row_j),
            ],

            "time_difference_minutes": round(
                best_candidate["time_difference"],
                2
            ),

            "correlation_window_minutes": (
                time_window_minutes
            ),

            "explanation": pattern["explanation"],

            "investigation_status": "Requires Review",

            "pairing_method": (
                "Evidence-Aware Candidate Ranking"
            ),

            # Compatibility field. This is deliberately
            # false because matching attributes do not
            # verify a person's real-world identity.
            "identity_verified": False,

            "user_sid_matched": (
                attribute_result["user_sid_matched"]
            ),

            "evidence_classification": (
                attribute_result["evidence_classification"]
            ),

            "matched_attributes": (
                attribute_result["matched_attributes"]
            ),

            "contextual_attributes": (
                attribute_result["contextual_attributes"]
            ),

            "match_type": (
                attribute_result["evidence_classification"]
            ),
        }

        incidents.append(incident)

        # One-to-one pairing.
        paired_indices.add(i)
        paired_indices.add(j)

    return incidents


def reconstruct_multi_hop_chains(df, time_window_minutes=10):
    """
    Discover multi-hop (3+ event) causal chains and anti-forensic sequences
    across Windows Security logs and NTFS file-system artifacts.
    """
    if not isinstance(df, pd.DataFrame) or df.empty or "timestamp" not in df.columns:
        return []

    work = df.copy()
    work["timestamp"] = pd.to_datetime(work["timestamp"], errors="coerce", utc=True)
    work = work.dropna(subset=["timestamp"]).sort_values("timestamp", kind="stable").reset_index(drop=True)
    if work.empty:
        return []

    event_ids = [_get_event_id_extended(row) for _, row in work.iterrows()]
    chains = []
    used_indices = set()

    # 1. Account Provisioning & Privilege Manipulation Chains
    acct_set = {"4720", "4722", "4724", "4728", "4732", "4738"}
    acct_labels = {
        "4720": "Account Created (4720)",
        "4722": "Account Enabled (4722)",
        "4724": "Password Reset (4724)",
        "4728": "Global Group Added (4728)",
        "4732": "Local Group Modified (4732)",
        "4738": "Account Changed (4738)",
    }

    i = 0
    while i < len(work):
        if i in used_indices or event_ids[i] not in acct_set:
            i += 1
            continue
        start_ts = work.iloc[i]["timestamp"]
        chain_idx = [i]
        seen_eids_in_chain = {event_ids[i]}
        for j in range(i + 1, len(work)):
            if j in used_indices:
                continue
            dt = (work.iloc[j]["timestamp"] - start_ts).total_seconds() / 60.0
            if dt > time_window_minutes:
                break
            eid_j = event_ids[j]
            if eid_j in acct_set and (eid_j not in seen_eids_in_chain or dt <= 0.5):
                chain_idx.append(j)
                seen_eids_in_chain.add(eid_j)
                if len(chain_idx) >= 8:
                    break
        if len(seen_eids_in_chain) >= 3:
            rows = [work.iloc[idx] for idx in chain_idx]
            span = (rows[-1]["timestamp"] - rows[0]["timestamp"]).total_seconds() / 60.0
            sids = {_clean_value(r.get("user_sid")) for r in rows if _clean_value(r.get("user_sid"))}
            chains.append({
                "incident_type": "Multi-Hop Account & Privilege Chain",
                "hop_count": len(rows),
                "distinct_stages": len(seen_eids_in_chain),
                "start_time": rows[0]["timestamp"].isoformat(),
                "end_time": rows[-1]["timestamp"].isoformat(),
                "evidence_ids": [_clean_value(r.get("evidence_id")) for r in rows],
                "event_sequence": [acct_labels.get(event_ids[idx], f"Event {event_ids[idx]}") for idx in chain_idx],
                "sources": sorted({_get_source(r) for r in rows}),
                "time_difference_minutes": round(span, 2),
                "correlation_window_minutes": time_window_minutes,
                "explanation": (
                    f"Reconstructed a {len(rows)}-step account manipulation episode spanning "
                    f"{len(seen_eids_in_chain)} distinct security stages within {span:.2f} minutes."
                ),
                "investigation_status": "Requires Review",
                "pairing_method": "Multi-Hop Causal Chain Synthesis",
                "identity_verified": False,
                "user_sid_matched": len(sids) == 1 and all(_clean_value(r.get("user_sid")) for r in rows),
                "evidence_classification": "Multi-Hop Sequence",
            })
            used_indices.update(chain_idx)
        i += 1

    # 2. Authentication -> Special Privilege Escalation (4625/4648 -> 4624 -> 4672)
    for i in range(len(work)):
        if i in used_indices or event_ids[i] not in ("4625", "4648", "4624"):
            continue
        start_ts = work.iloc[i]["timestamp"]
        seq_idx = [i]
        has_4624 = event_ids[i] == "4624"
        has_4672 = False
        for j in range(i + 1, len(work)):
            if j in used_indices:
                continue
            dt = (work.iloc[j]["timestamp"] - start_ts).total_seconds() / 60.0
            if dt > min(time_window_minutes, 5.0):
                break
            ej = event_ids[j]
            if not has_4624 and ej == "4624":
                seq_idx.append(j)
                has_4624 = True
            elif has_4624 and not has_4672 and ej == "4672":
                seq_idx.append(j)
                has_4672 = True
                break
        if len(seq_idx) >= 3 or (event_ids[i] == "4624" and has_4672):
            rows = [work.iloc[idx] for idx in seq_idx]
            span = (rows[-1]["timestamp"] - rows[0]["timestamp"]).total_seconds() / 60.0
            chains.append({
                "incident_type": "Logon & Special Privilege Escalation Chain",
                "hop_count": len(rows),
                "distinct_stages": len(rows),
                "start_time": rows[0]["timestamp"].isoformat(),
                "end_time": rows[-1]["timestamp"].isoformat(),
                "evidence_ids": [_clean_value(r.get("evidence_id")) for r in rows],
                "event_sequence": [_clean_value(r.get("event_type")) for r in rows],
                "sources": sorted({_get_source(r) for r in rows}),
                "time_difference_minutes": round(span, 2),
                "correlation_window_minutes": time_window_minutes,
                "explanation": (
                    "Authentication event(s) culminated in Special Privilege Assignment (4672) "
                    "within the tight escalation window."
                ),
                "investigation_status": "Requires Review",
                "pairing_method": "Multi-Hop Causal Chain Synthesis",
                "identity_verified": False,
                "user_sid_matched": False,
                "evidence_classification": "Multi-Hop Sequence",
            })
            used_indices.update(seq_idx)

    # 3. Clock Modification Window (4616 -> adjacent cross-source events)
    for i in range(len(work)):
        if event_ids[i] != "4616":
            continue
        ts_4616 = work.iloc[i]["timestamp"]
        nearby_idx = [i]
        for j in range(i + 1, len(work)):
            dt = (work.iloc[j]["timestamp"] - ts_4616).total_seconds() / 60.0
            if dt > 2.0:
                break
            if event_ids[j] != "4616":
                nearby_idx.append(j)
                if len(nearby_idx) >= 4:
                    break
        if len(nearby_idx) >= 2:
            rows = [work.iloc[idx] for idx in nearby_idx]
            span = (rows[-1]["timestamp"] - rows[0]["timestamp"]).total_seconds() / 60.0
            chains.append({
                "incident_type": "System Clock Modification Episode (4616)",
                "hop_count": len(rows),
                "distinct_stages": len(rows),
                "start_time": rows[0]["timestamp"].isoformat(),
                "end_time": rows[-1]["timestamp"].isoformat(),
                "evidence_ids": [_clean_value(r.get("evidence_id")) for r in rows],
                "event_sequence": [_clean_value(r.get("event_type")) for r in rows],
                "sources": sorted({_get_source(r) for r in rows}),
                "time_difference_minutes": round(span, 2),
                "correlation_window_minutes": time_window_minutes,
                "explanation": (
                    "Windows Event 4616 (System Time Changed) occurred immediately prior to "
                    "subsequent telemetry/filesystem events; verify for clock skew or timestomping."
                ),
                "investigation_status": "Requires Review",
                "pairing_method": "Anti-Forensic Clock Anchor",
                "identity_verified": False,
                "user_sid_matched": False,
                "evidence_classification": "Anti-Forensic Clock Indicator",
            })

    return chains


def _get_event_id_extended(row):
    """Extended event ID extraction supporting additional security & lifecycle IDs."""
    base_id = _get_event_id(row)
    if base_id:
        return base_id
    original_id = _clean_value(row.get("original_event_id", ""))
    if original_id:
        m = re.search(r"\b(4616|4634|4672|4722|4724|4732|4733|4738|7036)\b", original_id)
        if m:
            return m.group(1)
    etype = _clean_value(row.get("event_type", "")).lower()
    extra_map = {
        "special privilege assignment": "4672",
        "group membership changed": "4728",
        "logoff": "4634",
    }
    if etype in extra_map:
        return extra_map[etype]
    m = re.search(r"\b(4616|4634|4672|4722|4724|4732|4733|4738|7036)\b", etype)
    return m.group(1) if m else ""
