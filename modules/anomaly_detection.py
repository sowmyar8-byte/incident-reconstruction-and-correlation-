import math
import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler

from modules.conformal_calibrator import calibrate_anomaly_dataframe
from modules.forensic_ontology import enrich_dataframe_with_ontology


MINIMUM_RECORDS = 20
MODEL_NAME = "Contextual Tri-Model Ensemble (IF + LOF + Robust MAD)"
MODEL_VERSION = "NexusTrace-X CXAI-3.0"

FEATURE_COLUMNS = [
    "hour_sin",
    "hour_cos",
    "weekday_sin",
    "weekday_cos",
    "source_frequency_log",
    "event_frequency_log",
    "event_self_information",
    "description_length_log",
    "local_burst_density_log",
    "inter_arrival_log",
    "local_window_entropy",
    "cross_source_proximity",
    "forensic_role_risk",
]

FEATURE_LABELS = {
    "hour_sin": "Time-of-day phase (sin)",
    "hour_cos": "Time-of-day phase (cos)",
    "weekday_sin": "Day-of-week phase (sin)",
    "weekday_cos": "Day-of-week phase (cos)",
    "source_frequency_log": "Source rarity",
    "event_frequency_log": "Event-type rarity",
    "event_self_information": "Event surprise (bits)",
    "description_length_log": "Description structure",
    "local_burst_density_log": "Local 30s burst density",
    "inter_arrival_log": "Inter-arrival gap",
    "local_window_entropy": "Neighborhood Shannon entropy",
    "cross_source_proximity": "Cross-source temporal coupling",
    "forensic_role_risk": "Forensic ontology salience",
}


def _shannon_entropy(labels):
    """Compute Shannon entropy (in bits) of a sequence of categorical labels."""
    n = len(labels)
    if n <= 1:
        return 0.0
    _, counts = np.unique(labels, return_counts=True)
    probs = counts / float(n)
    return float(-np.sum(probs * np.log2(probs + 1e-12)))


def _minmax(arr):
    arr = np.asarray(arr, dtype=float)
    lo = float(np.min(arr))
    hi = float(np.max(arr))
    if hi - lo < 1e-12:
        return np.zeros_like(arr)
    return (arr - lo) / (hi - lo)


def _build_counterfactual_hint(top_drivers, row_features):
    """Generate a human-readable counterfactual normalization hint from top feature drivers."""
    if not top_drivers:
        return "Record lies near the statistical baseline across contextual features."

    primary = top_drivers[0]["feature"]
    if primary == "forensic_role_risk":
        return (
            "Score would drop toward normal if this record belonged to routine telemetry "
            "rather than a high-salience forensic role (e.g., privilege, clock, or unallocated artifact)."
        )
    if primary in ("local_burst_density_log", "inter_arrival_log"):
        return (
            "Score would normalize if surrounding ±30s event density matched the dataset median "
            "or inter-arrival spacing increased."
        )
    if primary in ("event_self_information", "event_frequency_log", "source_frequency_log"):
        return (
            "Score would normalize if this event category appeared at baseline frequency "
            "rather than representing a rare occurrence in the log."
        )
    if primary == "local_window_entropy":
        return (
            "Score would normalize if the ±10-event neighborhood exhibited typical event-type "
            "diversity rather than an abrupt diversity spike or repetitive burst."
        )
    if primary == "cross_source_proximity":
        return (
            "Score would normalize if this artifact occurred independently rather than tightly "
            "coupled with a cross-source event."
        )
    return (
        f"Score would approach normal baseline if '{FEATURE_LABELS.get(primary, primary)}' "
        f"(currently {row_features.get(primary, 0.0):.2f}) aligned with the dataset median."
    )


def detect_anomalies(
    df,
    contamination=0.10,
    min_records=MINIMUM_RECORDS,
    include_ontology=True,
    alpha=0.05,
    cal_scores=None,
):
    """
    Detect unusual and contextually salient forensic event patterns using a
    Multi-Scale Contextual Tri-Model Ensemble (Isolation Forest + LOF + Robust MAD)
    with exact marginal feature attribution and counterfactual explanations.

    Higher anomaly scores indicate greater model-detected unusualness and
    contextual salience. Scores are not probabilities of malicious activity.

    Returns the original records (plus ontology & XAI columns) with:
        - anomaly_label
        - anomaly_score
        - model_decision_score
        - anomaly_rank
        - top_drivers
        - explanation_summary
        - counterfactual_hint

    Model configuration and timeline entropy profile are stored in DataFrame.attrs.
    """

    # --------------------------------------------------
    # 1. Validate input
    # --------------------------------------------------

    if not isinstance(df, pd.DataFrame):
        raise TypeError("Input must be a pandas DataFrame.")

    if df.empty:
        raise ValueError("No evidence records were provided.")

    if not isinstance(min_records, int) or min_records < 2:
        raise ValueError("min_records must be an integer of at least 2.")

    if len(df) < min_records:
        raise ValueError(
            f"At least {min_records} evidence records are required "
            "for initial anomaly detection."
        )

    if (
        not isinstance(contamination, (int, float))
        or not np.isfinite(contamination)
        or not 0 < contamination <= 0.5
    ):
        raise ValueError(
            "Contamination must be a number greater than 0 "
            "and less than or equal to 0.5."
        )

    required_columns = [
        "timestamp",
        "source",
        "event_type",
        "description",
    ]

    missing = [c for c in required_columns if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    # Preserve original row order index while sorting chronologically for context extraction
    result = enrich_dataframe_with_ontology(df).copy()
    result["_orig_pos"] = np.arange(len(result))

    # --------------------------------------------------
    # 2. Normalize input values for feature extraction
    # --------------------------------------------------

    timestamps = pd.to_datetime(
        result["timestamp"],
        errors="coerce",
        utc=True,
    )

    if timestamps.isna().any():
        raise ValueError("Invalid timestamps found in evidence records.")

    result["_ts_parsed"] = timestamps
    result = result.sort_values("_ts_parsed", kind="stable").reset_index(drop=True)
    timestamps = result["_ts_parsed"]

    sources = (
        result["source"]
        .astype("string")
        .fillna("unknown")
        .str.strip()
        .str.casefold()
        .replace("", "unknown")
    )

    event_types = (
        result["event_type"]
        .astype("string")
        .fillna("unknown")
        .str.strip()
        .str.casefold()
        .replace("", "unknown")
    )

    descriptions = result["description"].fillna("").astype(str)

    # --------------------------------------------------
    # 3. Extract cyclical time & frequency features
    # --------------------------------------------------

    hour_of_day = (
        timestamps.dt.hour
        + timestamps.dt.minute / 60.0
        + timestamps.dt.second / 3600.0
    )
    result["hour_sin"] = np.sin(2 * np.pi * hour_of_day / 24.0)
    result["hour_cos"] = np.cos(2 * np.pi * hour_of_day / 24.0)

    weekday_position = timestamps.dt.dayofweek + hour_of_day / 24.0
    result["weekday_sin"] = np.sin(2 * np.pi * weekday_position / 7.0)
    result["weekday_cos"] = np.cos(2 * np.pi * weekday_position / 7.0)

    n_total = float(len(result))
    source_counts = sources.value_counts()
    event_counts = event_types.value_counts()

    result["source_frequency_log"] = np.log1p(sources.map(source_counts).astype(float))
    result["event_frequency_log"] = np.log1p(event_types.map(event_counts).astype(float))

    # Information-theoretic self-information: -log2(P(event_type))
    event_probs = event_types.map(event_counts).astype(float) / n_total
    result["event_self_information"] = -np.log2(np.clip(event_probs, 1e-9, 1.0))

    result["description_length_log"] = np.log1p(descriptions.str.len().astype(float))

    # --------------------------------------------------
    # 4. Extract multi-scale contextual & entropy features
    # --------------------------------------------------

    ts_seconds = timestamps.astype("int64").to_numpy() / 1e9
    n = len(ts_seconds)

    # Local +/- 30s burst density via binary search
    left_idx = np.searchsorted(ts_seconds, ts_seconds - 30.0, side="left")
    right_idx = np.searchsorted(ts_seconds, ts_seconds + 30.0, side="right")
    burst_counts = np.maximum(0, (right_idx - left_idx) - 1)
    result["local_burst_density_log"] = np.log1p(burst_counts.astype(float))

    # Inter-arrival minimum gap to neighboring event
    gaps = np.zeros(n, dtype=float)
    if n > 1:
        diffs = np.diff(ts_seconds)
        gaps[0] = diffs[0]
        gaps[-1] = diffs[-1]
        if n > 2:
            gaps[1:-1] = np.minimum(diffs[:-1], diffs[1:])
    result["inter_arrival_log"] = np.log1p(np.maximum(0.0, gaps))

    # Local +/- 10-event Shannon entropy of event_types
    event_arr = event_types.to_numpy()
    window_radius = min(10, max(2, n // 10))
    entropies = np.zeros(n, dtype=float)
    for idx in range(n):
        lo = max(0, idx - window_radius)
        hi = min(n, idx + window_radius + 1)
        entropies[idx] = _shannon_entropy(event_arr[lo:hi])
    result["local_window_entropy"] = entropies

    # Nearest cross-source temporal coupling (exp(-dt/60))
    source_arr = sources.to_numpy()
    unique_sources = np.unique(source_arr)
    cross_prox = np.zeros(n, dtype=float)
    if len(unique_sources) >= 2:
        for src_val in unique_sources:
            other_times = ts_seconds[source_arr != src_val]
            if len(other_times) == 0:
                continue
            mask = source_arr == src_val
            src_times = ts_seconds[mask]
            pos = np.searchsorted(other_times, src_times)
            min_dt = np.full(len(src_times), np.inf)
            valid_right = pos < len(other_times)
            min_dt[valid_right] = np.minimum(
                min_dt[valid_right],
                np.abs(other_times[pos[valid_right]] - src_times[valid_right]),
            )
            valid_left = pos > 0
            min_dt[valid_left] = np.minimum(
                min_dt[valid_left],
                np.abs(other_times[pos[valid_left] - 1] - src_times[valid_left]),
            )
            cross_prox[mask] = np.exp(-min_dt / 60.0)
    result["cross_source_proximity"] = cross_prox

    # Forensic role salience from unified ontology (disabled in zero-ontology ablation)
    result["forensic_role_risk"] = pd.to_numeric(
        result["role_salience"], errors="coerce"
    ).fillna(0.35).astype(float)

    # --------------------------------------------------
    # 5. Prepare scaled feature matrix
    # --------------------------------------------------

    active_features = (
        list(FEATURE_COLUMNS)
        if include_ontology
        else [f for f in FEATURE_COLUMNS if f != "forensic_role_risk"]
    )

    X = result[active_features].replace([np.inf, -np.inf], np.nan)
    if X.isna().any().any():
        raise ValueError("Invalid numerical feature values were generated.")

    X_values = X.to_numpy(dtype=float)
    scaler = RobustScaler()
    X_scaled = scaler.fit_transform(X_values)

    # --------------------------------------------------
    # 6. Train Tri-Model Unsupervised Ensemble
    # --------------------------------------------------

    # 6a. Isolation Forest
    if_model = IsolationForest(
        n_estimators=200,
        contamination=float(contamination),
        random_state=42,
    )
    if_model.fit(X_scaled)
    if_decision = if_model.decision_function(X_scaled)
    if_raw = -if_decision
    if_norm = _minmax(if_raw)

    # 6b. Local Outlier Factor (density-based contextual detector)
    n_neighbors = min(20, max(5, n - 1))
    lof_model = LocalOutlierFactor(
        n_neighbors=n_neighbors,
        contamination=float(contamination),
    )
    lof_model.fit_predict(X_scaled)
    lof_raw = -lof_model.negative_outlier_factor_
    lof_norm = _minmax(lof_raw)

    # 6c. Robust MAD Deviation on high-signal contextual & forensic features
    base_weights = [
        0.5, 0.5, 0.4, 0.4,   # cyclical time
        0.9, 1.0, 1.35, 0.6,  # source/event rarity + self-info + desc len
        1.25, 0.9, 1.15,      # burst, inter-arrival, window entropy
        1.15,                 # cross-source proximity
    ]
    if include_ontology:
        base_weights.append(1.60)
    feature_weights = np.array(base_weights, dtype=float)

    medians = np.median(X_values, axis=0)
    mad = np.median(np.abs(X_values - medians), axis=0)
    stds = np.std(X_values, axis=0)
    scale = np.where(mad > 1e-6, 1.4826 * mad, np.where(stds > 1e-6, stds, 1.0))

    z_matrix = (X_values - medians) / scale
    weighted_dev = np.abs(z_matrix) * feature_weights
    mad_raw = np.sqrt(np.mean(np.square(np.clip(weighted_dev, 0.0, 12.0)), axis=1))
    mad_norm = _minmax(mad_raw)

    # 6d. Calibrated Ensemble Rank-Fusion Score (0.0 - 1.0)
    role_signal = result["forensic_role_risk"].to_numpy()
    if include_ontology:
        ensemble_score = (
            0.40 * if_norm
            + 0.25 * lof_norm
            + 0.25 * mad_norm
            + 0.10 * role_signal
        )
        # Suppress mundane high-frequency routine telemetry unless strongly anomalous in context
        routine_mask = (event_probs.to_numpy() > 0.15) & (role_signal < 0.30)
        ensemble_score = np.where(routine_mask, ensemble_score * 0.62, ensemble_score)
    else:
        # Zero-ontology statistical ablation: purely IF + LOF + Robust MAD
        ensemble_score = (
            0.45 * if_norm
            + 0.275 * lof_norm
            + 0.275 * mad_norm
        )

    threshold_idx = max(1, int(math.ceil(float(contamination) * n)))
    sorted_idx = np.argsort(-ensemble_score, kind="stable")
    flagged_indices = set(sorted_idx[:threshold_idx].tolist())

    result["model_decision_score"] = if_decision
    result["if_component_score"] = np.round(if_norm, 4)
    result["lof_component_score"] = np.round(lof_norm, 4)
    result["mad_component_score"] = np.round(mad_norm, 4)
    result["anomaly_score"] = np.round(ensemble_score, 4)
    result["anomaly_label"] = [
        "Anomaly" if idx in flagged_indices else "Normal"
        for idx in range(n)
    ]

    result["anomaly_rank"] = (
        pd.Series(ensemble_score, index=result.index)
        .rank(ascending=False, method="first")
        .astype(int)
    )

    # --------------------------------------------------
    # 7. Exact Marginal Feature Attribution & Counterfactual XAI
    # --------------------------------------------------

    top_drivers_col = []
    explanation_col = []
    counterfactual_col = []

    for idx in range(n):
        row_contrib = weighted_dev[idx]
        total_c = float(np.sum(row_contrib)) + 1e-9
        top_feats_idx = np.argsort(-row_contrib)[:3]
        drivers = []
        row_feat_dict = {
            active_features[f_i]: float(X_values[idx, f_i])
            for f_i in range(len(active_features))
        }

        for f_i in top_feats_idx:
            fname = active_features[f_i]
            pct = round(100.0 * float(row_contrib[f_i]) / total_c, 1)
            direction = "high" if z_matrix[idx, f_i] >= 0 else "low"
            drivers.append({
                "feature": fname,
                "label": FEATURE_LABELS.get(fname, fname),
                "contribution_pct": pct,
                "direction": direction,
                "value": round(float(X_values[idx, f_i]), 3),
            })

        top_drivers_col.append(drivers)

        if idx in flagged_indices:
            driver_text = "; ".join(
                f"{d['label']} ({d['direction']}, {d['contribution_pct']}%)"
                for d in drivers[:2]
            )
            role_name = str(result.iloc[idx].get("forensic_role", "SYSTEM_EVENT"))
            explanation_col.append(
                f"Flagged by Tri-Model Contextual Ensemble (score {ensemble_score[idx]:.3f}, role {role_name}). "
                f"Primary drivers: {driver_text}."
            )
            counterfactual_col.append(_build_counterfactual_hint(drivers, row_feat_dict))
        else:
            explanation_col.append("Within expected contextual baseline.")
            counterfactual_col.append("")

    result["top_drivers"] = top_drivers_col
    result["explanation_summary"] = explanation_col
    result["counterfactual_hint"] = counterfactual_col

    # Build compact timeline entropy & burst series (up to 48 bins) for dashboard visualization
    bins = min(48, max(6, n // 15))
    bin_indices = np.array_split(np.arange(n), bins)
    timeline_profile = []
    for b_idx in bin_indices:
        if len(b_idx) == 0:
            continue
        timeline_profile.append({
            "timestamp": timestamps.iloc[b_idx[0]].isoformat(),
            "event_count": int(len(b_idx)),
            "mean_entropy": round(float(np.mean(entropies[b_idx])), 3),
            "max_anomaly": round(float(np.max(ensemble_score[b_idx])), 4),
            "anomaly_hits": int(sum(1 for k in b_idx if k in flagged_indices)),
        })

    # --------------------------------------------------
    # 8. Store model information for the dashboard & paper metrics
    # --------------------------------------------------

    result.attrs["model_info"] = {
        "model_name": MODEL_NAME if include_ontology else "Zero-Ontology Contextual Tri-Model Ensemble (IF + LOF + MAD)",
        "model_version": MODEL_VERSION,
        "include_ontology": bool(include_ontology),
        "learning_type": "Unsupervised Tri-Model Contextual Ensemble + Split-Conformal XAI",
        "records_analyzed": len(result),
        "anomalies_detected": int(len(flagged_indices)),
        "contamination": float(contamination),
        "conformal_alpha": float(alpha),
        "n_estimators": 200,
        "lof_neighbors": n_neighbors,
        "random_state": 42,
        "minimum_records": min_records,
        "features": active_features.copy(),
        "timeline_profile": timeline_profile,
        "score_explanation": (
            "Calibrated fusion of Isolation Forest, Local Outlier Factor, "
            "and Robust MAD contextual deviations paired with distribution-free "
            "Split-Conformal p-value calibration. Scores represent contextual unusualness, "
            "not proof of malicious intent."
        ),
        "limitations": [
            "Frequency and entropy baselines are computed relative to the uploaded dataset.",
            "Description length does not perform deep NLP parsing of free-text logs.",
            "Anomaly results and counterfactual hints require human investigator verification.",
            "The model does not independently establish malicious intent or actor identity.",
        ],
    }

    result = calibrate_anomaly_dataframe(
        result,
        score_col="anomaly_score",
        cal_scores=cal_scores,
        alpha=float(alpha),
    )

    result = result.drop(columns=["_orig_pos", "_ts_parsed"], errors="ignore")

    return result.sort_values(
        "anomaly_score",
        ascending=False,
    ).reset_index(drop=True)
