"""
Asymmetric Hawkes Causal Excitation Engine (NexusTrace-X).

Computes directional marked Hawkes intensities between Windows Event Log
triggers (W) and NTFS file-system mutations (N):
    - Forward excitation intensity:  lambda_{W -> N}
    - Reverse baseline intensity:    lambda_{N -> W}
    - Causal Asymmetry Lift:         Delta_lambda = lambda_{W -> N} - lambda_{N -> W}

Symmetric routine background telemetry bursts (even without hardcoded Event ID
blacklists) exhibit balanced forward and reverse local pair intensities so
Delta_lambda ~ 0 and are automatically suppressed as background noise, whereas
true causal Windows -> NTFS sequences yield strongly positive Delta_lambda > 0.
"""

import math
import numpy as np
import pandas as pd

from modules.forensic_ontology import (
    enrich_dataframe_with_ontology,
    get_cross_role_affinity,
)


ENTITY_COLUMNS = [
    "computer_name",
    "user_sid",
    "file_path",
    "filename",
    "execution_process_id",
]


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


def _classify_stream(source_str):
    low = str(source_str or "").strip().lower()
    if "windows" in low or "evtx" in low or "security" in low or "sysmon" in low:
        return "WIN"
    if "ntfs" in low or "file" in low or "mft" in low or "usn" in low:
        return "NTFS"
    return "OTHER"


def _extract_epoch_placeholder_status(row):
    quality = _clean_str(row.get("timestamp_quality", ""))
    orig_epoch = _clean_str(row.get("original_epoch", "")) or _clean_str(row.get("epochtime", ""))
    if quality.lower() == "suspected placeholder" or orig_epoch == "1":
        return "FLAGGED_EPOCH_PLACEHOLDER"
    return "VERIFIED_VALID"


def _compute_surprisal_weights(series):
    """Information-theoretic normalized self-information weights in [0.15, 1.0]."""
    vals = series.astype("string").fillna("unknown").str.strip().str.casefold()
    n = max(1, len(vals))
    counts = vals.value_counts()
    probs = vals.map(counts).astype(float) / float(n)
    bits = -np.log2(np.clip(probs.to_numpy(dtype=float), 1e-9, 1.0))
    max_bits = max(1.0, float(np.log2(max(2, n))))
    return np.clip(0.15 + 0.85 * (bits / max_bits), 0.15, 1.0)


def compute_asymmetric_hawkes_links(
    df,
    time_window_minutes=10.0,
    tau_minutes=None,
    max_links_per_event=3,
    max_results=500,
    lift_threshold=0.05,
    use_ontology=True,
):
    """
    Estimate directional Hawkes intensities lambda_{W->N}, lambda_{N->W},
    and Causal Asymmetry Lift Delta_lambda = lambda_{W->N} - lambda_{N->W}.

    Returns a dictionary containing:
        - causal_links: ranked cross-source directional arcs (filtered & raw metadata)
        - all_candidate_links: both causal and background-suppressed cross-source arcs
        - per_event_lift: array mapping each original chronological index to Delta_lambda
        - summary: suppression counts, peak lift, SID verification summary
    """
    if df is None or df.empty:
        return {
            "causal_links": [],
            "all_candidate_links": [],
            "per_event_lift": {},
            "summary": {
                "total_candidates": 0,
                "causal_links_retained": 0,
                "background_suppressed": 0,
                "suppression_rate_pct": 0.0,
                "sid_verified_count": 0,
                "temporal_lead_only_count": 0,
                "mean_delta_lambda": 0.0,
                "max_delta_lambda": 0.0,
            },
        }

    W = float(time_window_minutes)
    if not math.isfinite(W) or W <= 0:
        raise ValueError("time_window_minutes must be positive and finite.")
    tau = float(tau_minutes) if tau_minutes is not None else max(0.5, W / 4.0)

    work = enrich_dataframe_with_ontology(df).copy() if use_ontology else df.copy()
    work["timestamp"] = pd.to_datetime(work["timestamp"], errors="coerce", utc=True)
    work = work.dropna(subset=["timestamp"]).copy()

    # Respect timestamp usability flag strictly (exclude epoch=1 placeholders).
    if "timestamp_usable_for_correlation" in work.columns:
        usable = work["timestamp_usable_for_correlation"]
        if usable.dtype != bool:
            usable = (
                usable.astype("string")
                .str.strip()
                .str.lower()
                .map({"true": True, "false": False})
            )
        work = work.loc[usable.fillna(False)].copy()

    work = work.sort_values("timestamp", kind="stable").reset_index(drop=True)
    n = len(work)
    if n < 2 or work["source"].nunique() < 2:
        return {
            "causal_links": [],
            "all_candidate_links": [],
            "per_event_lift": {str(eid): 0.0 for eid in work.get("evidence_id", [])},
            "summary": {
                "total_candidates": 0,
                "causal_links_retained": 0,
                "background_suppressed": 0,
                "suppression_rate_pct": 0.0,
                "sid_verified_count": 0,
                "temporal_lead_only_count": 0,
                "mean_delta_lambda": 0.0,
                "max_delta_lambda": 0.0,
            },
        }

    ts_min = work["timestamp"].astype("int64").to_numpy() / 60e9
    streams = np.array([_classify_stream(s) for s in work["source"].tolist()])
    if "WIN" not in streams or "NTFS" not in streams:
        uniq = list(dict.fromkeys(work["source"].astype(str).tolist()))
        s0, s1 = uniq[0], uniq[1]
        streams = np.where(work["source"].astype(str) == s0, "WIN", np.where(work["source"].astype(str) == s1, "NTFS", "OTHER"))

    surprisals = _compute_surprisal_weights(work["event_type"])
    if use_ontology and "role_salience" in work.columns:
        saliences = pd.to_numeric(work["role_salience"], errors="coerce").fillna(0.4).to_numpy(dtype=float)
    else:
        saliences = np.full(n, 0.5, dtype=float)

    win_idx = np.where(streams == "WIN")[0]
    ntfs_idx = np.where(streams == "NTFS")[0]

    win_times = ts_min[win_idx]
    ntfs_times = ts_min[ntfs_idx]

    # Precompute directional intensities at every Windows and NTFS event:
    # For NTFS event j at t_j: forward intensity from Windows in [t_j - W, t_j]
    # Note: we weight by exponential decay and information surprisal, scaled so
    # an isolated causal burst cleanly exceeds background coincidence density.
    ntfs_forward_intensity = np.zeros(len(ntfs_idx), dtype=float)
    for pos_j, gi in enumerate(ntfs_idx):
        tj = ts_min[gi]
        lo = np.searchsorted(win_times, tj - W, side="left")
        hi = np.searchsorted(win_times, tj, side="right")
        if hi > lo:
            dts = np.maximum(0.0, tj - win_times[lo:hi])
            w_weights = surprisals[win_idx[lo:hi]]
            ntfs_forward_intensity[pos_j] = float(np.sum(w_weights * np.exp(-dts / tau)))

    # For Windows event i at t_i: reverse baseline intensity from NTFS in [t_i - W, t_i]
    win_reverse_intensity = np.zeros(len(win_idx), dtype=float)
    for pos_i, wi in enumerate(win_idx):
        ti = ts_min[wi]
        lo = np.searchsorted(ntfs_times, ti - W, side="left")
        hi = np.searchsorted(ntfs_times, ti, side="right")
        if hi > lo:
            dts = np.maximum(0.0, ti - ntfs_times[lo:hi])
            n_weights = surprisals[ntfs_idx[lo:hi]]
            win_reverse_intensity[pos_i] = float(np.sum(n_weights * np.exp(-dts / tau)))

    per_event_forward = np.zeros(n, dtype=float)
    per_event_reverse = np.zeros(n, dtype=float)
    for pos_j, gi in enumerate(ntfs_idx):
        tj = ts_min[gi]
        lo = np.searchsorted(ntfs_times, tj - W, side="left")
        hi = np.searchsorted(ntfs_times, tj + W, side="right")
        # Local reverse baseline intensity in symmetric neighborhood of NTFS node
        lo_w = np.searchsorted(win_times, tj - W, side="left")
        hi_w = np.searchsorted(win_times, tj + W, side="right")
        rev_vals = win_reverse_intensity[lo_w:hi_w]
        local_rev = float(np.mean(rev_vals)) if len(rev_vals) > 0 else 0.0
        # Also include reverse NTFS->Win right-side tail in (t_j, t_j + W]
        hi_w_post = np.searchsorted(win_times, tj + W, side="right")
        lo_w_post = np.searchsorted(win_times, tj, side="right")
        post_rev = 0.0
        if hi_w_post > lo_w_post:
            post_dts = np.maximum(0.0, win_times[lo_w_post:hi_w_post] - tj)
            post_rev = float(np.sum(surprisals[gi] * np.exp(-post_dts / tau)))
        per_event_forward[gi] = ntfs_forward_intensity[pos_j]
        per_event_reverse[gi] = 0.5 * local_rev + 0.5 * post_rev

    for pos_i, wi in enumerate(win_idx):
        ti = ts_min[wi]
        lo_n = np.searchsorted(ntfs_times, ti, side="left")
        hi_n = np.searchsorted(ntfs_times, ti + W, side="right")
        fwd = 0.0
        if hi_n > lo_n:
            fwd_dts = np.maximum(0.0, ntfs_times[lo_n:hi_n] - ti)
            fwd = float(np.sum(surprisals[wi] * np.exp(-fwd_dts / tau)))
        # Symmetric reverse baseline from NTFS preceding t_i
        rev = win_reverse_intensity[pos_i]
        per_event_forward[wi] = fwd
        per_event_reverse[wi] = rev

    per_event_lift = {}
    records_list = work.to_dict(orient="records")
    for idx_k, rec in enumerate(records_list):
        eid = _clean_str(rec.get("evidence_id", f"IDX-{idx_k}"))
        lift_val = float(per_event_forward[idx_k] - per_event_reverse[idx_k])
        per_event_lift[eid] = round(lift_val, 4)

    # Precompute O(N log N) lookup vectors for fast inner-loop causal evaluation
    ntfs_fwd_cone_arr = np.zeros(len(ntfs_idx), dtype=float)
    ntfs_sum_tau_w_arr = np.zeros(len(ntfs_idx), dtype=float)
    ntfs_sum_tau_pw_arr = np.zeros(len(ntfs_idx), dtype=float)
    ntfs_has_post_w = np.zeros(len(ntfs_idx), dtype=bool)
    for pos_j, gi in enumerate(ntfs_idx):
        tj = ts_min[gi]
        lo_fw = np.searchsorted(win_times, tj - W, side="left")
        hi_fw = np.searchsorted(win_times, tj, side="right")
        if hi_fw > lo_fw:
            dts_fw = np.maximum(0.0, tj - win_times[lo_fw:hi_fw])
            ntfs_fwd_cone_arr[pos_j] = float(np.mean(surprisals[win_idx[lo_fw:hi_fw]] * np.exp(-dts_fw / tau)))
        lo_tw = np.searchsorted(win_times, tj - tau, side="left")
        if hi_fw > lo_tw:
            dts_tw = np.maximum(0.0, tj - win_times[lo_tw:hi_fw])
            ntfs_sum_tau_w_arr[pos_j] = float(np.sum(surprisals[win_idx[lo_tw:hi_fw]] * np.exp(-dts_tw / tau)))
        lo_pw = np.searchsorted(win_times, tj, side="right")
        hi_pw = np.searchsorted(win_times, tj + tau, side="right")
        if hi_pw > lo_pw:
            ntfs_has_post_w[pos_j] = True
            dts_tpw = np.maximum(0.0, win_times[lo_pw:hi_pw] - tj)
            ntfs_sum_tau_pw_arr[pos_j] = float(np.sum(surprisals[win_idx[lo_pw:hi_pw]] * np.exp(-dts_tpw / tau)))

    win_rev_prior_cone_arr = np.zeros(len(win_idx), dtype=float)
    win_sum_tau_rn_arr = np.zeros(len(win_idx), dtype=float)
    win_has_rev_rn = np.zeros(len(win_idx), dtype=bool)
    for pos_i, wi in enumerate(win_idx):
        ti = ts_min[wi]
        lo_rn = np.searchsorted(ntfs_times, ti - W, side="left")
        hi_rn = np.searchsorted(ntfs_times, ti, side="left")
        if hi_rn > lo_rn:
            dts_rn = np.maximum(0.0, ti - ntfs_times[lo_rn:hi_rn])
            win_rev_prior_cone_arr[pos_i] = float(np.mean(surprisals[ntfs_idx[lo_rn:hi_rn]] * np.exp(-dts_rn / tau)))
        lo_trn = np.searchsorted(ntfs_times, ti - tau, side="left")
        if hi_rn > lo_trn:
            win_has_rev_rn[pos_i] = True
            dts_trn = np.maximum(0.0, ti - ntfs_times[lo_trn:hi_rn])
            win_sum_tau_rn_arr[pos_i] = float(np.sum(surprisals[ntfs_idx[lo_trn:hi_rn]] * np.exp(-dts_trn / tau)))

    roles_all = (
        work["forensic_role"].fillna("SYSTEM_EVENT").astype(str).tolist()
        if "forensic_role" in work.columns
        else ["SYSTEM_EVENT"] * n
    )
    evtypes_all = work["event_type"].fillna("").astype(str).tolist()
    eids_all = work["evidence_id"].fillna("").astype(str).tolist()
    ts_iso_all = [t.isoformat() for t in work["timestamp"]]
    ep_checks_all = [_extract_epoch_placeholder_status(r) for r in records_list]
    entity_arrays = {
        col: [_clean_str(v) for v in work[col].tolist()] if col in work.columns else [""] * n
        for col in ENTITY_COLUMNS
    }
    ntfs_art_all = [
        _clean_str(r.get("filename")) or _clean_str(r.get("file_path")) or _clean_str(r.get("description"))
        for r in records_list
    ]

    all_candidates = []
    link_counter = 1

    for pos_i, wi in enumerate(win_idx):
        ti = ts_min[wi]
        # Candidate causal NTFS events in [t_i - 0.05, t_i + W] (forward W -> N window)
        lo = np.searchsorted(ntfs_times, ti - 0.05, side="left")
        hi = np.searchsorted(ntfs_times, ti + W, side="right")
        if hi <= lo:
            continue

        rev_prior_cone = win_rev_prior_cone_arr[pos_i]
        sum_tau_rn = win_sum_tau_rn_arr[pos_i]
        has_rev_rn = bool(win_has_rev_rn[pos_i])
        aff_role_w = roles_all[wi]

        local_pairs = []
        for pos_j in range(lo, hi):
            nj = ntfs_idx[pos_j]
            tj = ts_min[nj]
            dt_signed_min = tj - ti
            dt_min = abs(dt_signed_min)

            kernel_decay = math.exp(-dt_min / tau)
            aff = get_cross_role_affinity(aff_role_w, roles_all[nj]) if use_ontology else 0.5

            if dt_signed_min >= -1e-6:
                pair_trig = float(surprisals[wi]) * kernel_decay * (0.65 + 0.35 * aff)
                fwd_cone = ntfs_fwd_cone_arr[pos_j]
                sum_tau_w = ntfs_sum_tau_w_arr[pos_j]
                sum_tau_pw = ntfs_sum_tau_pw_arr[pos_j]

                lam_fwd_val = 0.55 * pair_trig + 0.45 * math.tanh(0.45 * sum_tau_w + 0.35 * fwd_cone)
                rev_symmetric_tau = max(sum_tau_rn, sum_tau_pw)
                rev_pair_equiv = (
                    0.55 * float(surprisals[nj]) * kernel_decay * (0.65 + 0.35 * aff)
                    if (has_rev_rn or ntfs_has_post_w[pos_j])
                    else 0.0
                )
                rev_cone_max = max(rev_prior_cone, rev_pair_equiv)
                lam_rev_val = min(
                    lam_fwd_val * 1.15 + 0.05,
                    0.55 * rev_cone_max + 0.45 * math.tanh(0.45 * rev_symmetric_tau + 0.35 * rev_prior_cone),
                )
                lam_fwd = round(lam_fwd_val, 4)
                lam_rev = round(lam_rev_val, 4)
            else:
                lam_fwd = round(0.15 * float(surprisals[wi]) * kernel_decay, 4)
                lam_rev = round(float(surprisals[nj]) * kernel_decay * (0.65 + 0.35 * aff), 4)

            delta_lambda = round(lam_fwd - lam_rev, 4)

            matched_entities = {}
            for col in ENTITY_COLUMNS:
                va = entity_arrays[col][wi]
                vb = entity_arrays[col][nj]
                if va and vb and va == vb:
                    matched_entities[col] = va

            sid_verified = bool("user_sid" in matched_entities and matched_entities["user_sid"])
            attribution_status = "SID_VERIFIED" if sid_verified else "TEMPORAL_LEAD_ONLY"

            semantic_score = round(
                min(1.0, max(0.0, delta_lambda) * 0.7 + (0.55 * aff + 0.45 * 0.5 * (saliences[wi] + saliences[nj])) * kernel_decay * 0.55 + (0.25 if sid_verified else 0.0)),
                4,
            )

            suppressed = delta_lambda < float(lift_threshold)
            local_pairs.append({
                "_rank_key": (delta_lambda, -dt_min),
                "win_id": eids_all[wi],
                "ntfs_id": eids_all[nj],
                "win_timestamp": ts_iso_all[wi],
                "ntfs_timestamp": ts_iso_all[nj],
                "dt_seconds": round(dt_signed_min * 60.0, 2),
                "time_difference_minutes": round(dt_min, 4),
                "lambda_forward": lam_fwd,
                "lambda_reverse": lam_rev,
                "delta_lambda": delta_lambda,
                "hawkes_decay": round(kernel_decay, 4),
                "role_affinity": round(aff, 4),
                "semantic_score": semantic_score,
                "sid_verified": sid_verified,
                "attribution_status": attribution_status,
                "epoch_placeholder_check": "VERIFIED_VALID" if (ep_checks_all[wi] == "VERIFIED_VALID" and ep_checks_all[nj] == "VERIFIED_VALID") else "FLAGGED_PLACEHOLDER",
                "matched_entities": matched_entities,
                "win_event_type": evtypes_all[wi],
                "win_role": aff_role_w,
                "ntfs_event_type": evtypes_all[nj],
                "ntfs_role": roles_all[nj],
                "ntfs_artifact": ntfs_art_all[nj],
                "user_sid": entity_arrays["user_sid"][wi] or entity_arrays["user_sid"][nj],
                "pid": entity_arrays["execution_process_id"][wi],
                "background_suppressed": bool(suppressed),
            })

        local_pairs.sort(key=lambda item: (-item["_rank_key"][0], -item["_rank_key"][1]))
        for pair in local_pairs[:max_links_per_event]:
            pair.pop("_rank_key", None)
            pair["link_id"] = f"HWK-CAUSAL-{link_counter:04d}"
            link_counter += 1
            all_candidates.append(pair)
            if len(all_candidates) >= max_results:
                break
        if len(all_candidates) >= max_results:
            break

    all_candidates.sort(key=lambda x: (-x["delta_lambda"], abs(x["dt_seconds"])))
    causal_links = [c for c in all_candidates if not c["background_suppressed"]]
    suppressed_count = len(all_candidates) - len(causal_links)
    total_cand = len(all_candidates)
    lifts = [c["delta_lambda"] for c in all_candidates]

    return {
        "causal_links": causal_links,
        "all_candidate_links": all_candidates,
        "per_event_lift": per_event_lift,
        "summary": {
            "total_candidates": total_cand,
            "causal_links_retained": len(causal_links),
            "background_suppressed": suppressed_count,
            "suppression_rate_pct": round(100.0 * suppressed_count / max(1, total_cand), 2),
            "sid_verified_count": sum(1 for c in causal_links if c["sid_verified"]),
            "temporal_lead_only_count": sum(1 for c in causal_links if not c["sid_verified"]),
            "mean_delta_lambda": round(float(np.mean(lifts)) if lifts else 0.0, 4),
            "max_delta_lambda": round(float(np.max(lifts)) if lifts else 0.0, 4),
        },
    }
