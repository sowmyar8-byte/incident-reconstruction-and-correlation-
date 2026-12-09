import json
import sys
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app import app
from modules.anomaly_detection import detect_anomalies
from modules.correlation_engine import correlate_events
from modules.forensic_ontology import (
    classify_forensic_record,
    detect_anti_forensic_indicators,
)
from modules.incident_reconstruction import reconstruct_multi_hop_chains
from modules.provenance_graph import build_forensic_provenance_graph


def _build_synthetic_case():
    rows = []
    base = pd.Timestamp("2026-06-01T10:00:00Z")
    # 22 mundane routine background events (Windows Event 7036 + normal FS)
    for k in range(22):
        rows.append({
            "timestamp": (base + pd.Timedelta(seconds=k * 45)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "Windows Event 7036",
            "original_event_id": "7036",
            "description": "Service entered running state.",
            "evidence_id": f"WIN-BG-{k:03d}",
            "computer_name": "HOST-1",
            "timestamp_usable_for_correlation": True,
        })

    # Multi-hop account manipulation + deleted executable + shadow copy + clock shift
    rows.extend([
        {
            "timestamp": (base + pd.Timedelta(minutes=4, seconds=0)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "User Account Created",
            "original_event_id": "4720",
            "description": "User account created.",
            "evidence_id": "WIN-ACT-1",
            "computer_name": "HOST-1",
            "user_sid": "S-1-5-21-999",
            "execution_process_id": "476",
            "timestamp_usable_for_correlation": True,
        },
        {
            "timestamp": (base + pd.Timedelta(minutes=4, seconds=5)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "Windows Event 4722",
            "original_event_id": "4722",
            "description": "User account enabled.",
            "evidence_id": "WIN-ACT-2",
            "computer_name": "HOST-1",
            "user_sid": "S-1-5-21-999",
            "execution_process_id": "476",
            "timestamp_usable_for_correlation": True,
        },
        {
            "timestamp": (base + pd.Timedelta(minutes=4, seconds=10)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "Group Membership Changed",
            "original_event_id": "4728",
            "description": "Member added to Administrators.",
            "evidence_id": "WIN-ACT-3",
            "computer_name": "HOST-1",
            "user_sid": "S-1-5-21-999",
            "execution_process_id": "476",
            "timestamp_usable_for_correlation": True,
        },
        {
            "timestamp": (base + pd.Timedelta(minutes=4, seconds=14)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "Windows Event 4616",
            "original_event_id": "4616",
            "description": "System time changed.",
            "evidence_id": "WIN-CLK-1",
            "computer_name": "HOST-1",
            "timestamp_usable_for_correlation": True,
        },
        {
            "timestamp": (base + pd.Timedelta(minutes=4, seconds=18)).isoformat(),
            "source": "NTFS File System",
            "event_type": "NTFS File-System Record",
            "description": "NTFS record.",
            "evidence_id": "NTFS-DEL-1",
            "filename": "NTFS:\\Users\\Public\\payload.exe",
            "file_executable": "1.0",
            "is_allocated": "0.0",
            "timestamp_usable_for_correlation": True,
        },
        {
            "timestamp": (base + pd.Timedelta(minutes=4, seconds=25)).isoformat(),
            "source": "NTFS File System",
            "event_type": "NTFS File-System Record",
            "description": "NTFS shadow record.",
            "evidence_id": "NTFS-VSS-1",
            "filename": "VSS1:NTFS:\\Users\\Public\\payload.exe",
            "file_executable": "1.0",
            "is_allocated": "1.0",
            "timestamp_usable_for_correlation": True,
        },
    ])
    return pd.DataFrame(rows)


def test_forensic_ontology_and_anti_forensic_signals():
    df = _build_synthetic_case()
    indicators = detect_anti_forensic_indicators(df)
    types = {item["indicator_type"] for item in indicators}
    assert "System Clock Modification (Event 4616)" in types
    assert "Unallocated / Deleted NTFS Record" in types
    assert "Live vs. Volume Shadow Copy (VSS) Pairing" in types

    ntfs_cls = classify_forensic_record(df[df["evidence_id"] == "NTFS-DEL-1"].iloc[0])
    assert ntfs_cls["forensic_role"] == "DELETED_OR_UNALLOCATED_ARTIFACT"
    assert ntfs_cls["role_salience"] >= 0.85


def test_hawkes_correlation_and_multi_hop_chains():
    df = _build_synthetic_case()
    corrs = correlate_events(df, time_window_minutes=10)
    assert len(corrs) > 0
    assert "semantic_bridge_score" in corrs[0]
    assert corrs[0]["semantic_bridge_score"] > 0.0

    chains = reconstruct_multi_hop_chains(df)
    chain_types = {c["incident_type"] for c in chains}
    assert "Multi-Hop Account & Privilege Chain" in chain_types
    assert "System Clock Modification Episode (4616)" in chain_types


def test_contextual_xai_anomaly_ensemble():
    df = _build_synthetic_case()
    anom_df = detect_anomalies(df, contamination=0.15)
    assert "top_drivers" in anom_df.columns
    assert "explanation_summary" in anom_df.columns
    assert "counterfactual_hint" in anom_df.columns
    assert "timeline_profile" in anom_df.attrs["model_info"]

    flagged = anom_df[anom_df["anomaly_label"] == "Anomaly"]
    flagged_ids = set(flagged["evidence_id"])
    # High-salience clock/deleted/account events should dominate over mundane 7036
    assert "WIN-CLK-1" in flagged_ids or "NTFS-DEL-1" in flagged_ids
    assert len(flagged.iloc[0]["top_drivers"]) == 3
    assert len(flagged.iloc[0]["counterfactual_hint"]) > 10


def test_provenance_graph_storylines():
    df = _build_synthetic_case()
    corrs = correlate_events(df)
    chains = reconstruct_multi_hop_chains(df)
    anom_df = detect_anomalies(df)
    pg = build_forensic_provenance_graph(
        df, correlations=corrs, incidents=chains, anomaly_df=anom_df
    )
    assert len(pg["storylines"]) >= 1
    top_sl = pg["storylines"][0]
    assert top_sl["cross_source"] is True
    assert top_sl["identity_verified"] is False
    assert len(top_sl["investigative_hypothesis"]) > 10
    assert len(top_sl["benign_counter_hypothesis"]) > 10
    assert len(top_sl["verification_checklist"]) >= 1
    assert pg["graph_metrics"]["cross_source_bridge_edges"] >= 1


def test_flask_routes_and_exports():
    client = app.test_client()
    r_home = client.get("/")
    assert r_home.status_code == 200
    home_html = r_home.data.decode("utf-8")
    for required_id in ("view-overview", "view-storyline", "view-records", "view-analytics", "view-anomalies", "anomaly-slider"):
        assert required_id in home_html, f"Missing SPA section/control: {required_id}"

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.get_json()["application"] == "NexusTrace-X"

    # Verify strict RFC-8259 JSON (no NaN/Infinity) on API responses
    def _reject_nan(val):
        raise ValueError(f"Illegal JSON constant: {val}")

    r_api_sample = client.post("/api/analyze-sample")
    assert r_api_sample.status_code == 200
    case_payload = json.loads(r_api_sample.data.decode("utf-8"), parse_constant=_reject_nan)
    case_id = case_payload["case_id"]
    assert case_payload["total_records"] == 914

    # Verify real multipart CSV upload replaces the active case cleanly
    import io
    nist_bytes = (PROJECT_ROOT / "data" / "raw" / "uploads" / "NexusTrace_NIST_demo_sample.csv").read_bytes()
    r_upload = client.post(
        "/api/analyze",
        data={"evidence_file": (io.BytesIO(nist_bytes), "custom_nist.csv")},
        content_type="multipart/form-data",
    )
    assert r_upload.status_code == 200
    upload_json = json.loads(r_upload.data.decode("utf-8"), parse_constant=_reject_nan)
    assert upload_json["total_records"] == 914

    # Generate a real ReportLab PDF and test uploading it TWICE (standalone + append)
    r_pdf_gen = client.get(f"/export/report/{case_id}")
    assert r_pdf_gen.status_code == 200
    pdf_bytes = r_pdf_gen.data

    r_pdf_up1 = client.post(
        "/api/analyze",
        data={"evidence_file": (io.BytesIO(pdf_bytes), "incident_report.pdf")},
        content_type="multipart/form-data",
    )
    assert r_pdf_up1.status_code == 200
    pdf_case1 = json.loads(r_pdf_up1.data.decode("utf-8"), parse_constant=_reject_nan)
    assert pdf_case1["total_records"] > 5
    assert pdf_case1["dataset_name"] == "incident_report.pdf"

    # Second upload of the same PDF appended onto the first PDF case
    r_pdf_up2 = client.post(
        "/api/analyze",
        data={
            "evidence_file": (io.BytesIO(pdf_bytes), "incident_report.pdf"),
            "append_case_id": pdf_case1["case_id"],
        },
        content_type="multipart/form-data",
    )
    assert r_pdf_up2.status_code == 200
    pdf_case2 = json.loads(r_pdf_up2.data.decode("utf-8"), parse_constant=_reject_nan)
    assert pdf_case2["total_records"] == pdf_case1["total_records"] * 2

    r_teacher = client.post("/api/analyze-teacher-demo")
    assert r_teacher.status_code == 200
    teacher_payload = json.loads(r_teacher.data.decode("utf-8"), parse_constant=_reject_nan)
    assert teacher_payload["total_records"] == 32
    assert len(teacher_payload["storylines"]) >= 1
    assert "delta_seconds" in teacher_payload["storylines"][0]["timeline_steps"][0]
    assert len(teacher_payload["anti_forensic_indicators"]) >= 3
    assert len(teacher_payload["anomalies"]) >= 1
    assert "source_counts" in case_payload
    assert "role_counts" in case_payload
    assert len(case_payload["records_preview"]) > 0
    assert "severity" in case_payload["records_preview"][0]

    for route in (
        f"/case/{case_id}",
        f"/case/{case_id}/graph",
        f"/case/{case_id}/ai-xai",
        f"/case/{case_id}/correlations",
        f"/case/{case_id}/evidence",
    ):
        resp = client.get(route)
        assert resp.status_code == 200, f"Failed route {route}"

    r_copilot = client.post(
        "/api/ai-copilot",
        json={"case_id": case_id, "query": "Summarize the top storyline and Markov transitions"},
    )
    assert r_copilot.status_code == 200
    assert "Top Storyline" in r_copilot.get_json()["answer"]

    r_pdf = client.get(f"/export/report/{case_id}")
    assert r_pdf.status_code == 200
    assert r_pdf.mimetype == "application/pdf"
    assert r_pdf.data[:4] == b"%PDF"
    assert "attachment" in r_pdf.headers.get("Content-Disposition", "")

    r_pdf_view = client.get(f"/export/report/{case_id}/view")
    assert r_pdf_view.status_code == 200
    assert r_pdf_view.mimetype == "application/pdf"
    assert r_pdf_view.data[:4] == b"%PDF"
    assert "inline" in r_pdf_view.headers.get("Content-Disposition", "")

    r_json = client.get(f"/export/json/{case_id}")
    assert r_json.status_code == 200
    payload = json.loads(r_json.data.decode("utf-8"))
    assert len(payload["storylines"]) >= 1
    assert len(payload["anti_forensic_indicators"]) >= 1
    assert len(payload["markov_analysis"]["transitions"]) >= 1
    assert len(payload["semantic_analysis"]["clusters"]) >= 2


if __name__ == "__main__":
    tests = [
        test_forensic_ontology_and_anti_forensic_signals,
        test_hawkes_correlation_and_multi_hop_chains,
        test_contextual_xai_anomaly_ensemble,
        test_provenance_graph_storylines,
        test_flask_routes_and_exports,
    ]
    for fn in tests:
        fn()
        print(f"PASS: {fn.__name__}")
    print("\nAll NexusTrace-X integration & research tests passed.")
