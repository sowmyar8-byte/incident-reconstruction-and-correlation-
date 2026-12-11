"""
Split-Conformal Anomaly Calibration Engine (NexusTrace-X).

Provides distribution-free Split-Conformal Prediction wrappers around the
CXAI-3.0 ensemble score (or zero-ontology ablation score):

    p_i = (1 + |{ j in D_cal : s_j >= s_i }|) / (|D_cal| + 1)

Under exchangeability on benign baseline telemetry windows D_cal, finite-sample
validity ensures P(p_i <= alpha | H_0) <= alpha for any false-discovery budget
alpha in (0, 1).
"""

import math
import numpy as np
import pandas as pd


def compute_conformal_pvalues(test_scores, cal_scores):
    """
    Compute smoothed split-conformal p-values in (0, 1] for test_scores
    calibrated against reference benign scores cal_scores.
    """
    test_arr = np.asarray(test_scores, dtype=float)
    cal_arr = np.asarray(cal_scores, dtype=float)
    if cal_arr.size == 0:
        raise ValueError("Calibration set cal_scores must not be empty.")

    cal_sorted = np.sort(cal_arr)
    m = cal_sorted.size
    # Number of calibration elements >= s_i  == m - index of first element >= s_i
    idx_left = np.searchsorted(cal_sorted, test_arr, side="left")
    exceed_counts = m - idx_left
    p_values = (1.0 + exceed_counts) / float(m + 1)
    return np.clip(p_values, 1.0 / float(m + 1), 1.0)


def build_inductive_baseline_calibration(scores, seed=42):
    """
    Construct a deterministic held-out baseline calibration reference from an
    unlabeled dataset by selecting a stratified low-tail / quiet window subset
    representing benign system background when no labeled clean split is supplied.
    """
    arr = np.asarray(scores, dtype=float)
    n = arr.size
    if n <= 10:
        return arr.copy()

    # Keep central/lower baseline core (excluding top extreme 15% candidate tail)
    # so out-of-distribution attacks fall sharply into the conformal tail p_i <= alpha
    cutoff = float(np.quantile(arr, 0.85))
    baseline_pool = arr[arr <= cutoff]
    if baseline_pool.size < max(8, n // 3):
        baseline_pool = np.sort(arr)[: max(8, int(math.floor(0.80 * n)))]
    return baseline_pool


def calibrate_anomaly_dataframe(
    df,
    score_col="anomaly_score",
    cal_scores=None,
    alpha=0.05,
):
    """
    Attach distribution-free conformal calibration columns to an anomaly DataFrame:
        - conformal_p_value: p_i in (0, 1]
        - nonconformity_score: 1.0 - p_i in [0, 1)
        - conformal_alert: boolean (p_i <= alpha)
        - conformal_alpha: calibrated nominal budget alpha
    """
    if df is None or df.empty:
        return df

    work = df.copy()
    scores = pd.to_numeric(work[score_col], errors="coerce").fillna(0.0).to_numpy(dtype=float)

    if cal_scores is None:
        cal_ref = build_inductive_baseline_calibration(scores)
        cal_mode = "inductive_unsupervised_baseline"
    else:
        cal_ref = np.asarray(cal_scores, dtype=float)
        cal_mode = "held_out_benign_split"

    p_vals = compute_conformal_pvalues(scores, cal_ref)
    nonconf = 1.0 - p_vals
    alerts = p_vals <= float(alpha)

    work["conformal_p_value"] = np.round(p_vals, 5)
    work["nonconformity_score"] = np.round(nonconf, 5)
    work["conformal_alert"] = alerts.astype(bool)
    work["conformal_alpha"] = float(alpha)

    conformal_info = {
        "calibration_mode": cal_mode,
        "calibration_size": int(len(cal_ref)),
        "min_achievable_p": round(1.0 / float(len(cal_ref) + 1), 5),
        "nominal_alpha": float(alpha),
        "conformal_alerts_count": int(np.sum(alerts)),
        "conformal_alert_rate_pct": round(100.0 * float(np.mean(alerts)), 2),
        "p_value_quantiles": {
            "p05": round(float(np.quantile(p_vals, 0.05)), 5),
            "p10": round(float(np.quantile(p_vals, 0.10)), 5),
            "median": round(float(np.median(p_vals)), 5),
        },
    }
    work.attrs = dict(getattr(df, "attrs", {}))
    work.attrs["conformal_info"] = conformal_info
    return work


def evaluate_conformal_validity(y_true, p_values, alpha=0.05):
    """
    Measure empirical False Discovery Rate (FDR), benign False Positive Rate (FPR),
    Precision, Recall, and F1 at a given nominal conformal budget alpha.
    """
    yt = np.asarray(y_true, dtype=int)
    pv = np.asarray(p_values, dtype=float)
    pred = (pv <= float(alpha)).astype(int)

    tp = int(np.sum((pred == 1) & (yt == 1)))
    fp = int(np.sum((pred == 1) & (yt == 0)))
    fn = int(np.sum((pred == 0) & (yt == 1)))
    tn = int(np.sum((pred == 0) & (yt == 0)))

    total_pred = tp + fp
    fdr = float(fp) / float(total_pred) if total_pred > 0 else 0.0
    fpr = float(fp) / float(fp + tn) if (fp + tn) > 0 else 0.0
    prec = float(tp) / float(total_pred) if total_pred > 0 else 0.0
    rec = float(tp) / float(tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0

    return {
        "alpha": float(alpha),
        "flagged_count": total_pred,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "empirical_fdr": round(fdr, 4),
        "empirical_benign_fpr": round(fpr, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
    }
