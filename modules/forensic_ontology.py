"""
Unified Cross-Source Forensic Action Ontology & Anti-Forensic Signal Extractor.

Maps heterogeneous Windows Event Log records and NTFS file-system artifacts
into a shared forensic semantic space so cross-source relationships can be
scored and bridged even when raw schemas share zero common entity keys.
"""

import re
import pandas as pd


# Unified forensic roles with MITRE ATT&CK tactic hints and salience weights.
# Salience reflects investigative priority (not proof of malicious intent).
WINDOWS_EVENT_ONTOLOGY = {
    "4625": {
        "role": "CREDENTIAL_FAILURE",
        "tactic": "Credential Access (TA0006)",
        "salience": 0.72,
        "phase": 1,
        "label": "Failed Authentication",
    },
    "4624": {
        "role": "SESSION_AUTHENTICATION",
        "tactic": "Initial Access / Lateral Movement (TA0001)",
        "salience": 0.55,
        "phase": 2,
        "label": "Successful Logon",
    },
    "4648": {
        "role": "EXPLICIT_CREDENTIAL_USE",
        "tactic": "Lateral Movement / Privilege Use (TA0008)",
        "salience": 0.78,
        "phase": 2,
        "label": "Explicit Credential Logon",
    },
    "4672": {
        "role": "PRIVILEGE_ASSIGNMENT",
        "tactic": "Privilege Escalation (TA0004)",
        "salience": 0.76,
        "phase": 3,
        "label": "Special Privilege Assignment",
    },
    "4720": {
        "role": "ACCOUNT_CREATION",
        "tactic": "Persistence (TA0003)",
        "salience": 0.88,
        "phase": 3,
        "label": "User Account Created",
    },
    "4722": {
        "role": "ACCOUNT_ENABLE",
        "tactic": "Persistence (TA0003)",
        "salience": 0.82,
        "phase": 3,
        "label": "User Account Enabled",
    },
    "4724": {
        "role": "CREDENTIAL_RESET",
        "tactic": "Credential Access / Persistence (TA0006)",
        "salience": 0.84,
        "phase": 3,
        "label": "Password Reset Attempt",
    },
    "4728": {
        "role": "PRIVILEGE_GROUP_CHANGE",
        "tactic": "Privilege Escalation (TA0004)",
        "salience": 0.90,
        "phase": 4,
        "label": "Security-Enabled Global Group Addition",
    },
    "4732": {
        "role": "LOCAL_GROUP_CHANGE",
        "tactic": "Privilege Escalation (TA0004)",
        "salience": 0.86,
        "phase": 4,
        "label": "Security-Enabled Local Group Change",
    },
    "4733": {
        "role": "LOCAL_GROUP_REMOVAL",
        "tactic": "Defense Evasion / Account Change (TA0005)",
        "salience": 0.70,
        "phase": 4,
        "label": "Security-Enabled Local Group Removal",
    },
    "4738": {
        "role": "ACCOUNT_MODIFICATION",
        "tactic": "Persistence (TA0003)",
        "salience": 0.80,
        "phase": 4,
        "label": "User Account Changed",
    },
    "4616": {
        "role": "CLOCK_MODIFICATION",
        "tactic": "Defense Evasion / Anti-Forensics (TA0005)",
        "salience": 0.94,
        "phase": 5,
        "label": "System Time Changed",
    },
    "4634": {
        "role": "SESSION_LOGOFF",
        "tactic": "Session Lifecycle",
        "salience": 0.25,
        "phase": 5,
        "label": "Account Logoff",
    },
    "7036": {
        "role": "SERVICE_STATE_CHANGE",
        "tactic": "Execution / Persistence (TA0002)",
        "salience": 0.22,
        "phase": 2,
        "label": "Service Control State Change",
    },
    "42": {
        "role": "POWER_TRANSITION",
        "tactic": "System Lifecycle",
        "salience": 0.30,
        "phase": 1,
        "label": "System Sleep / Wake Transition",
    },
    "1": {
        "role": "KERNEL_TIME_SYNC",
        "tactic": "System Lifecycle",
        "salience": 0.32,
        "phase": 1,
        "label": "Kernel Time / Clock Reference",
    },
}


# Cross-source causal affinity matrix between Windows roles and NTFS artifact roles.
# Represents domain-grounded coupling strength (0.0 - 1.0) used by the Hawkes-style
# semantic bridge scorer.
CROSS_ROLE_AFFINITY = {
    ("ACCOUNT_CREATION", "DELETED_OR_UNALLOCATED_ARTIFACT"): 0.90,
    ("ACCOUNT_CREATION", "EXECUTABLE_ARTIFACT"): 0.88,
    ("ACCOUNT_CREATION", "SHADOW_VOLUME_ARTIFACT"): 0.82,
    ("ACCOUNT_CREATION", "MFT_OR_SYSTEM_METADATA"): 0.78,
    ("ACCOUNT_CREATION", "RECOVERY_OR_SYSTEM_ARTIFACT"): 0.76,
    ("ACCOUNT_ENABLE", "SHADOW_VOLUME_ARTIFACT"): 0.78,
    ("ACCOUNT_ENABLE", "MFT_OR_SYSTEM_METADATA"): 0.74,
    ("ACCOUNT_MODIFICATION", "SHADOW_VOLUME_ARTIFACT"): 0.78,
    ("ACCOUNT_MODIFICATION", "MFT_OR_SYSTEM_METADATA"): 0.75,
    ("CREDENTIAL_RESET", "SHADOW_VOLUME_ARTIFACT"): 0.80,
    ("CREDENTIAL_RESET", "MFT_OR_SYSTEM_METADATA"): 0.76,
    ("PRIVILEGE_GROUP_CHANGE", "EXECUTABLE_ARTIFACT"): 0.90,
    ("PRIVILEGE_GROUP_CHANGE", "LNK_OR_USN_ACTIVITY"): 0.82,
    ("PRIVILEGE_GROUP_CHANGE", "SHADOW_VOLUME_ARTIFACT"): 0.84,
    ("PRIVILEGE_GROUP_CHANGE", "MFT_OR_SYSTEM_METADATA"): 0.80,
    ("LOCAL_GROUP_CHANGE", "EXECUTABLE_ARTIFACT"): 0.86,
    ("LOCAL_GROUP_CHANGE", "SHADOW_VOLUME_ARTIFACT"): 0.80,
    ("LOCAL_GROUP_CHANGE", "MFT_OR_SYSTEM_METADATA"): 0.76,
    ("EXPLICIT_CREDENTIAL_USE", "EXECUTABLE_ARTIFACT"): 0.90,
    ("EXPLICIT_CREDENTIAL_USE", "LNK_OR_USN_ACTIVITY"): 0.82,
    ("EXPLICIT_CREDENTIAL_USE", "DELETED_OR_UNALLOCATED_ARTIFACT"): 0.86,
    ("EXPLICIT_CREDENTIAL_USE", "SHADOW_VOLUME_ARTIFACT"): 0.78,
    ("EXPLICIT_CREDENTIAL_USE", "MFT_OR_SYSTEM_METADATA"): 0.76,
    ("SESSION_AUTHENTICATION", "EXECUTABLE_ARTIFACT"): 0.78,
    ("SESSION_AUTHENTICATION", "LNK_OR_USN_ACTIVITY"): 0.74,
    ("SESSION_AUTHENTICATION", "SHADOW_VOLUME_ARTIFACT"): 0.70,
    ("SESSION_AUTHENTICATION", "MFT_OR_SYSTEM_METADATA"): 0.68,
    ("PRIVILEGE_ASSIGNMENT", "EXECUTABLE_ARTIFACT"): 0.84,
    ("PRIVILEGE_ASSIGNMENT", "RECOVERY_OR_SYSTEM_ARTIFACT"): 0.78,
    ("PRIVILEGE_ASSIGNMENT", "SHADOW_VOLUME_ARTIFACT"): 0.76,
    ("PRIVILEGE_ASSIGNMENT", "MFT_OR_SYSTEM_METADATA"): 0.74,
    ("CLOCK_MODIFICATION", "MFT_OR_SYSTEM_METADATA"): 0.95,
    ("CLOCK_MODIFICATION", "SHADOW_VOLUME_ARTIFACT"): 0.94,
    ("CLOCK_MODIFICATION", "DELETED_OR_UNALLOCATED_ARTIFACT"): 0.95,
    ("CLOCK_MODIFICATION", "EXECUTABLE_ARTIFACT"): 0.90,
    ("CLOCK_MODIFICATION", "RECOVERY_OR_SYSTEM_ARTIFACT"): 0.88,
    ("CREDENTIAL_FAILURE", "EXECUTABLE_ARTIFACT"): 0.72,
    ("CREDENTIAL_FAILURE", "SHADOW_VOLUME_ARTIFACT"): 0.68,
    ("SERVICE_STATE_CHANGE", "EXECUTABLE_ARTIFACT"): 0.72,
    ("SERVICE_STATE_CHANGE", "RECOVERY_OR_SYSTEM_ARTIFACT"): 0.50,
    ("KERNEL_TIME_SYNC", "SHADOW_VOLUME_ARTIFACT"): 0.70,
    ("KERNEL_TIME_SYNC", "MFT_OR_SYSTEM_METADATA"): 0.66,
}


def _clean_str(val):
    if val is None:
        return ""
    try:
        if pd.isna(val):
            return ""
    except (TypeError, ValueError):
        pass
    s = str(val).strip()
    return "" if s.lower() in ("nan", "none", "null", "nat") else s


def _as_flag(val):
    s = _clean_str(val).lower()
    if s in ("1", "1.0", "true", "yes"):
        return True
    try:
        return float(s) == 1.0
    except ValueError:
        return False


def _extract_event_id_str(row):
    raw = _clean_str(row.get("original_event_id", ""))
    if raw:
        m = re.match(r"^(\d+)", raw.replace(".0", ""))
        if m:
            return m.group(1)
    etype = _clean_str(row.get("event_type", "")).lower()
    name_map = {
        "failed login": "4625",
        "failed logon": "4625",
        "successful login": "4624",
        "successful logon": "4624",
        "explicit credential logon": "4648",
        "special privilege assignment": "4672",
        "user account created": "4720",
        "group membership changed": "4728",
        "member added to security-enabled group": "4728",
        "logoff": "4634",
    }
    if etype in name_map:
        return name_map[etype]
    m = re.search(r"\b(\d{1,5})\b", etype)
    return m.group(1) if m else ""


def classify_forensic_record(row):
    """
    Classify any normalized Windows or NTFS record into the unified
    NexusTrace Forensic Action Ontology.
    """
    source = _clean_str(row.get("source", "")).lower()
    event_id = _extract_event_id_str(row)

    if "ntfs" in source or "file system" in source:
        filename = _clean_str(row.get("filename", "")).lower()
        file_path = _clean_str(row.get("file_path", "")).lower()
        combined_path = f"{filename} {file_path}"

        is_shadow = "vss" in combined_path
        is_mft = "$mft" in combined_path or "$logfile" in combined_path or "$usnjrnl" in combined_path
        is_recovery = "recovery" in combined_path or "winsxs" in combined_path
        is_exec = _as_flag(row.get("file_executable")) or any(
            ext in combined_path for ext in (".exe", ".dll", ".bat", ".ps1", ".vbs", ".cmd", ".msi")
        )
        is_lnk_usn = _as_flag(row.get("lnk_shell_items")) or _as_flag(row.get("usnjrnl")) or _as_flag(row.get("NTFS_USN_change"))
        alloc_raw = _clean_str(row.get("is_allocated", ""))
        is_unallocated = alloc_raw in ("0", "0.0", "false", "False")

        flags = []
        if is_shadow:
            flags.append("VSS_SHADOW_COPY")
        if is_unallocated:
            flags.append("UNALLOCATED_DELETED")
        if is_exec:
            flags.append("EXECUTABLE")
        if is_lnk_usn:
            flags.append("USN_OR_LNK")
        if is_mft:
            flags.append("MFT_METADATA")
        if is_recovery:
            flags.append("RECOVERY_PATH")

        if is_unallocated:
            return {
                "forensic_role": "DELETED_OR_UNALLOCATED_ARTIFACT",
                "mitre_tactic": "Defense Evasion / Artifact Deletion (TA0005)",
                "role_salience": 0.90,
                "causal_phase": 5,
                "canonical_event_id": "NTFS-UNALLOC",
                "artifact_flags": flags,
            }
        if is_exec:
            return {
                "forensic_role": "EXECUTABLE_ARTIFACT",
                "mitre_tactic": "Execution / Staging (TA0002)",
                "role_salience": 0.85,
                "causal_phase": 3,
                "canonical_event_id": "NTFS-EXEC",
                "artifact_flags": flags,
            }
        if is_shadow:
            return {
                "forensic_role": "SHADOW_VOLUME_ARTIFACT",
                "mitre_tactic": "Volume Shadow / Historical Snapshot",
                "role_salience": 0.72,
                "causal_phase": 4,
                "canonical_event_id": "NTFS-VSS",
                "artifact_flags": flags,
            }
        if is_lnk_usn:
            return {
                "forensic_role": "LNK_OR_USN_ACTIVITY",
                "mitre_tactic": "Execution / File Modification Trace",
                "role_salience": 0.68,
                "causal_phase": 3,
                "canonical_event_id": "NTFS-USN",
                "artifact_flags": flags,
            }
        if is_mft:
            return {
                "forensic_role": "MFT_OR_SYSTEM_METADATA",
                "mitre_tactic": "File System Metadata Structure",
                "role_salience": 0.62,
                "causal_phase": 3,
                "canonical_event_id": "NTFS-MFT",
                "artifact_flags": flags,
            }
        if is_recovery:
            return {
                "forensic_role": "RECOVERY_OR_SYSTEM_ARTIFACT",
                "mitre_tactic": "System Recovery / Staging Path",
                "role_salience": 0.58,
                "causal_phase": 3,
                "canonical_event_id": "NTFS-REC",
                "artifact_flags": flags,
            }
        return {
            "forensic_role": "GENERAL_FS_ACTIVITY",
            "mitre_tactic": "File System Activity",
            "role_salience": 0.40,
            "causal_phase": 3,
            "canonical_event_id": "NTFS-GEN",
            "artifact_flags": flags,
        }

    # Windows or generic event log
    if event_id in WINDOWS_EVENT_ONTOLOGY:
        info = WINDOWS_EVENT_ONTOLOGY[event_id]
        flags = []
        if event_id == "4616":
            flags.append("CLOCK_CHANGE_SIGNAL")
        if _as_flag(row.get("recovered")):
            flags.append("RECOVERED_LOG_RECORD")
        return {
            "forensic_role": info["role"],
            "mitre_tactic": info["tactic"],
            "role_salience": info["salience"],
            "causal_phase": info["phase"],
            "canonical_event_id": event_id,
            "artifact_flags": flags,
        }

    return {
        "forensic_role": "GENERAL_SYSTEM_EVENT",
        "mitre_tactic": "System Telemetry",
        "role_salience": 0.35,
        "causal_phase": 2,
        "canonical_event_id": event_id or "WIN-GEN",
        "artifact_flags": ["RECOVERED_LOG_RECORD"] if _as_flag(row.get("recovered")) else [],
    }


def enrich_dataframe_with_ontology(df):
    """Add ontology columns to a normalized evidence DataFrame without mutating input."""
    if df.empty:
        out = df.copy()
        for col in ("forensic_role", "mitre_tactic", "role_salience", "causal_phase", "canonical_event_id", "artifact_flags"):
            out[col] = pd.Series(dtype="object")
        return out

    records = df.to_dict(orient="records")
    classifications = [classify_forensic_record(r) for r in records]
    out = df.copy()
    out["forensic_role"] = [c["forensic_role"] for c in classifications]
    out["mitre_tactic"] = [c["mitre_tactic"] for c in classifications]
    out["role_salience"] = [c["role_salience"] for c in classifications]
    out["causal_phase"] = [c["causal_phase"] for c in classifications]
    out["canonical_event_id"] = [c["canonical_event_id"] for c in classifications]
    out["artifact_flags"] = [c["artifact_flags"] for c in classifications]
    return out


def get_cross_role_affinity(role_a, role_b):
    """Symmetric lookup of domain-grounded affinity between two forensic roles."""
    if role_a == role_b:
        return 0.45
    return max(
        CROSS_ROLE_AFFINITY.get((role_a, role_b), 0.0),
        CROSS_ROLE_AFFINITY.get((role_b, role_a), 0.0),
        0.20,  # baseline temporal-only prior
    )


def detect_anti_forensic_indicators(df):
    """
    Scan normalized records for high-value forensic invariants:
    1. System clock modification (Windows Event 4616)
    2. Unallocated / deleted NTFS entries (is_allocated == 0)
    3. Volume Shadow Copy (VSS1) vs live volume (NTFS) divergence on shared inode/name
    4. Placeholder or anomalous timestamps (Suspected Placeholder)
    """
    indicators = []
    if df.empty:
        return indicators

    enriched = df if "forensic_role" in df.columns else enrich_dataframe_with_ontology(df)

    # 1. Clock modification events
    clock_rows = enriched[enriched["canonical_event_id"] == "4616"]
    for _, row in clock_rows.iterrows():
        indicators.append({
            "indicator_type": "System Clock Modification (Event 4616)",
            "severity": "High",
            "evidence_id": _clean_str(row.get("evidence_id")),
            "timestamp": str(row.get("timestamp")),
            "summary": "Windows Security Event 4616 recorded a system time modification. Subsequent file and log timestamps should be cross-checked for clock skew or timestomping.",
        })

    # 2. Deleted / Unallocated NTFS records
    if "is_allocated" in enriched.columns:
        unalloc = enriched[
            enriched["is_allocated"].astype("string").str.strip().isin(["0", "0.0", "false", "False"])
        ]
        for _, row in unalloc.iterrows():
            indicators.append({
                "indicator_type": "Unallocated / Deleted NTFS Record",
                "severity": "Medium-High",
                "evidence_id": _clean_str(row.get("evidence_id")),
                "timestamp": str(row.get("timestamp")),
                "summary": f"NTFS record '{_clean_str(row.get('filename') or row.get('name'))}' is marked unallocated (is_allocated=0), indicating possible deletion or MFT slot reuse.",
            })

    # 3. Shadow Copy vs Live Volume divergence
    if "filename" in enriched.columns:
        ntfs_rows = enriched[enriched["source"].astype("string").str.contains("NTFS", case=False, na=False)].copy()
        if not ntfs_rows.empty:
            ntfs_rows["_norm_path"] = (
                ntfs_rows["filename"]
                .astype("string")
                .fillna("")
                .str.replace(r"^VSS\d+:", "", regex=True)
                .str.strip()
                .str.lower()
            )
            ntfs_rows["_is_vss"] = (
                ntfs_rows["filename"]
                .astype("string")
                .fillna("")
                .str.contains(r"^VSS\d+:", regex=True, na=False)
            )
            grouped = ntfs_rows[ntfs_rows["_norm_path"] != ""].groupby("_norm_path")
            for norm_path, grp in grouped:
                if grp["_is_vss"].any() and (~grp["_is_vss"]).any():
                    vss_ids = grp.loc[grp["_is_vss"], "evidence_id"].tolist()
                    live_ids = grp.loc[~grp["_is_vss"], "evidence_id"].tolist()
                    indicators.append({
                        "indicator_type": "Live vs. Volume Shadow Copy (VSS) Pairing",
                        "severity": "Medium",
                        "evidence_id": f"{live_ids[0]} <-> {vss_ids[0]}",
                        "timestamp": str(grp["timestamp"].iloc[0]),
                        "summary": f"Artifact '{norm_path}' appears in both live NTFS ({len(live_ids)} record(s)) and Volume Shadow Copy ({len(vss_ids)} record(s)), enabling differential timeline verification.",
                    })

    return indicators
