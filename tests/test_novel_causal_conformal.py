"""
Automated Unit & Integration Tests for NexusTrace-X Novel Algorithms:
  1. Asymmetric Hawkes Causal Excitation (symmetric routine burst suppression vs causal lift)
  2. Split-Conformal Anomaly Calibration validity bounds on held-out benign windows
  3. Zero-Ontology Ablation (CXAI-3.0 w/o forensic_role_risk)
  4. MDL Causal Braid Compression & Attribution Guard
  5. Updated Flask API + Forensic-Native Dual-Helix UI contract
"""

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app import app
from modules.anomaly_detection import detect_anomalies
from modules.braid_compressor import compress_causal_braids_mdl
from modules.causal_hawkes import compute_asymmetric_hawkes_links
from modules.conformal_calibrator import (
    compute_conformal_pvalues,
    evaluate_conformal_validity,
)


def _build_symmetric_routine_burst(n_pairs=24):
    """Build strictly symmetric alternating Windows Event 7036 + routine NTFS cache records."""
    rows = []
    base = pd.Timestamp("2026-07-15T10:00:00Z")
    for k in range(n_pairs):
        t_w = base + pd.Timedelta(seconds=k * 12)
        t_n = base + pd.Timedelta(seconds=k * 12 + 5)
        rows.append({
            "timestamp": t_w.isoformat(),
            "source": "Windows Event Log",
            "event_type": "Windows Event 7036",
            "original_event_id": "7036",
            "description": "Service Control Manager entered running state.",
            "evidence_id": f"SYM-WIN-{k:03d}",
            "timestamp_usable_for_correlation": True,
        })
        rows.append({
            "timestamp": t_n.isoformat(),
            "source": "NTFS File System",
            "event_type": "NTFS File-System Record",
            "description": "Routine temporary file flush.",
            "evidence_id": f"SYM-NTFS-{k:03d}",
            "filename": f"NTFS:\\Windows\\Temp\\cache_{k % 3}.tmp",
            "timestamp_usable_for_correlation": True,
        })
    return pd.DataFrame(rows)


def _build_causal_intrusion_burst():
    """Build asymmetric causal Windows trigger -> NTFS executable staging sequence inside background."""
    df_bg = _build_symmetric_routine_burst(n_pairs=18)
    base = pd.Timestamp("2026-07-15T12:30:00Z")
    atk_rows = [
        {
            "timestamp": (base + pd.Timedelta(seconds=0)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "Failed Login",
            "original_event_id": "4625",
            "description": "Failed logon attempt.",
            "evidence_id": "CAUSAL-WIN-4625",
            "user_sid": "S-1-5-21-500",
            "execution_process_id": "812",
            "timestamp_usable_for_correlation": True,
        },
        {
            "timestamp": (base + pd.Timedelta(seconds=2)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "Successful Login",
            "original_event_id": "4624",
            "description": "Successful logon.",
            "evidence_id": "CAUSAL-WIN-4624",
            "user_sid": "S-1-5-21-500",
            "execution_process_id": "812",
            "timestamp_usable_for_correlation": True,
        },
        {
            "timestamp": (base + pd.Timedelta(seconds=4)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "Special Privilege Assignment",
            "original_event_id": "4672",
            "description": "Special privileges assigned.",
            "evidence_id": "CAUSAL-WIN-4672",
            "user_sid": "S-1-5-21-500",
            "execution_process_id": "812",
            "timestamp_usable_for_correlation": True,
        },
        {
            "timestamp": (base + pd.Timedelta(seconds=7)).isoformat(),
            "source": "NTFS File System",
            "event_type": "NTFS File-System Record",
            "description": "Staged executable dropped after logon escalation.",
            "evidence_id": "CAUSAL-NTFS-DROP",
            "filename": "NTFS:\\Users\\Public\\beacon_drop.exe",
            "file_executable": "1.0",
            "is_allocated": "0.0",
            "user_sid": "",
            "timestamp_usable_for_correlation": True,
        },
    ]
    return pd.concat([df_bg, pd.DataFrame(atk_rows)], ignore_index=True)


def test_symmetric_background_suppression():
    df = _build_symmetric_routine_burst(n_pairs=24)
    res = compute_asymmetric_hawkes_links(df, time_window_minutes=10.0, use_ontology=False)
    cands = res["all_candidate_links"]
    assert len(cands) > 0, "Expected candidate pairs in symmetric burst"
    # Interior pairs must yield near-zero Delta_lambda and high mathematical suppression rate
    interior = [c for c in cands if c["win_id"] not in ("SYM-WIN-000", "SYM-WIN-001", "SYM-WIN-022", "SYM-WIN-023")]
    assert len(interior) > 0
    mean_interior_lift = abs(float(np.mean([c["delta_lambda"] for c in interior])))
    assert mean_interior_lift < 0.08, f"Expected near-zero interior Delta_lambda, got {mean_interior_lift}"
    assert res["summary"]["suppression_rate_pct"] >= 60.0, (
        f"Expected majority symmetric background suppression without blacklists, got {res['summary']['suppression_rate_pct']}%"
    )


def test_causal_sequence_positive_delta_lambda():
    df = _build_causal_intrusion_burst()
    res = compute_asymmetric_hawkes_links(df, time_window_minutes=10.0, use_ontology=True)
    causal_links = res["causal_links"]
    atk_links = [
        lk for lk in causal_links
        if lk["win_id"].startswith("CAUSAL-WIN-") and lk["ntfs_id"] == "CAUSAL-NTFS-DROP"
    ]
    assert len(atk_links) >= 2, f"Expected causal W->N links for intrusion burst, got {len(atk_links)}"
    for lk in atk_links:
        assert lk["delta_lambda"] > 0.20, f"Expected strong positive Delta_lambda, got {lk['delta_lambda']}"
        assert lk["lambda_forward"] > lk["lambda_reverse"]
        assert lk["attribution_status"] == "TEMPORAL_LEAD_ONLY"
        assert lk["epoch_placeholder_check"] == "VERIFIED_VALID"


def test_split_conformal_calibration_validity():
    rng = np.random.default_rng(123)
    # 20 independent trials of exchangeable benign calibration vs benign held-out test splits
    empirical_fprs = []
    alpha = 0.05
    for _ in range(20):
        cal_scores = rng.uniform(0.0, 1.0, size=200)
        benign_test = rng.uniform(0.0, 1.0, size=200)
        p_vals = compute_conformal_pvalues(benign_test, cal_scores)
        assert np.all((p_vals > 0.0) & (p_vals <= 1.0))
        empirical_fprs.append(float(np.mean(p_vals <= alpha)))

    mean_fpr = float(np.mean(empirical_fprs))
    # By exact finite-sample split-conformal theory, E[FPR] <= alpha (around 0.0497)
    assert mean_fpr <= alpha + 0.015, f"Conformal calibration violated validity bound: mean FPR={mean_fpr:.4f} > alpha={alpha}"

    # Verify evaluate_conformal_validity utility with mixed attack tail
    y_true = np.array([0] * 100 + [1] * 10)
    cal = np.linspace(0.01, 0.35, 199)
    scores = np.concatenate([rng.uniform(0.01, 0.35, 100), rng.uniform(0.70, 0.99, 10)])
    pv = compute_conformal_pvalues(scores, cal)
    metrics = evaluate_conformal_validity(y_true, pv, alpha=0.05)
    assert metrics["recall"] >= 0.90
    assert metrics["empirical_benign_fpr"] <= 0.10


def test_zero_ontology_ablation_and_mdl_braids():
    df = _build_causal_intrusion_burst()
    anom_zero = detect_anomalies(df, contamination=0.10, include_ontology=False, alpha=0.05)
    assert anom_zero.attrs["model_info"]["include_ontology"] is False
    assert "forensic_role_risk" not in anom_zero.attrs["model_info"]["features"]
    assert "conformal_p_value" in anom_zero.columns
    assert "nonconformity_score" in anom_zero.columns
    assert "top_drivers" in anom_zero.columns

    # MDL compression test
    hwk = compute_asymmetric_hawkes_links(df, time_window_minutes=10.0, use_ontology=True)
    mdl = compress_causal_braids_mdl(df, hwk["causal_links"], anomaly_df=anom_zero, file_hash="testsha256")
    assert mdl["mdl_metrics"]["braid_count"] >= 1
    assert mdl["mdl_metrics"]["mdl_compression_ratio"] > 1.0
    top_braid = mdl["braids"][0]
    assert "h0_benign" in top_braid and "h1_intrusion" in top_braid
    assert top_braid["sha256_root"] == "testsha256"


def test_updated_forensic_native_ui_contract():
    client = app.test_client()
    r_home = client.get("/")
    assert r_home.status_code == 200
    html = r_home.data.decode("utf-8")
    for token in ("dual-helix-svg", "conformal-phase-svg", "conformal-alpha-slider", "Dual-Helix Causal Braid"):
        assert token in html, f"Missing forensic-native UI element: {token}"

    r_demo = client.post("/api/analyze-teacher-demo")
    assert r_demo.status_code == 200
    payload = json.loads(r_demo.data.decode("utf-8"))
    assert "causal_links" in payload
    assert "mdl_braids" in payload
    assert "phase_space_points" in payload
    assert payload["mdl_metrics"]["mdl_compression_ratio"] >= 1.0


if __name__ == "__main__":
    for fn in (
        test_symmetric_background_suppression,
        test_causal_sequence_positive_delta_lambda,
        test_split_conformal_calibration_validity,
        test_zero_ontology_ablation_and_mdl_braids,
        test_updated_forensic_native_ui_contract,
    ):
        fn()
        print(f"PASS: {fn.__name__}")
    print("\nAll novel causal Hawkes, conformal calibration, MDL braid & UI tests passed.")
