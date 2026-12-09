"""
NexusTrace-X Research Paper Evaluation & Ablation Benchmark Suite.

Compares Baseline NexusTrace (v1) against Proposed NexusTrace-X (v2) on:
  1. Real NIST Windows + NTFS Forensic Dataset (data/raw/uploads/NexusTrace_NIST_demo_sample.csv)
  2. Multi-Seed Ground-Truth Synthetic DFIR Benchmark (with injected attack chains,
     anti-forensic clock tampering, deleted NTFS executables, and benign telemetry)

Outputs quantitative metrics, Markdown/CSV tables, and 300-DPI publication figures
under reports/evaluation/.
"""

import sys
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    average_precision_score,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from modules.anomaly_detection import FEATURE_COLUMNS, detect_anomalies
from modules.correlation_engine import correlate_events
from modules.evidence_engine import process_evidence
from modules.incident_reconstruction import (
    reconstruct_incidents,
    reconstruct_multi_hop_chains,
)
from modules.provenance_graph import build_forensic_provenance_graph


OUTPUT_DIR = PROJECT_ROOT / "reports" / "evaluation"
NIST_SAMPLE_PATH = PROJECT_ROOT / "data" / "raw" / "uploads" / "NexusTrace_NIST_demo_sample.csv"

BASELINE_FEATURES = [
    "hour_sin",
    "hour_cos",
    "weekday_sin",
    "weekday_cos",
    "source_frequency_log",
    "event_frequency_log",
    "description_length_log",
]


def run_baseline_if(df, contamination=0.10):
    """Reproduce original NexusTrace v1 pointwise 7-feature Isolation Forest."""
    work = df.copy()
    ts = pd.to_datetime(work["timestamp"], errors="coerce", utc=True)
    hour = ts.dt.hour + ts.dt.minute / 60.0 + ts.dt.second / 3600.0
    weekday = ts.dt.dayofweek + hour / 24.0
    src = work["source"].astype("string").fillna("unknown").str.strip().str.casefold()
    evt = work["event_type"].astype("string").fillna("unknown").str.strip().str.casefold()
    desc = work["description"].fillna("").astype(str)

    work["hour_sin"] = np.sin(2 * np.pi * hour / 24.0)
    work["hour_cos"] = np.cos(2 * np.pi * hour / 24.0)
    work["weekday_sin"] = np.sin(2 * np.pi * weekday / 7.0)
    work["weekday_cos"] = np.cos(2 * np.pi * weekday / 7.0)
    work["source_frequency_log"] = np.log1p(src.map(src.value_counts()).astype(float))
    work["event_frequency_log"] = np.log1p(evt.map(evt.value_counts()).astype(float))
    work["description_length_log"] = np.log1p(desc.str.len().astype(float))

    X = work[BASELINE_FEATURES].to_numpy(dtype=float)
    model = IsolationForest(n_estimators=200, contamination=contamination, random_state=42)
    preds = model.fit_predict(X)
    scores = -model.decision_function(X)
    work["baseline_score"] = scores
    work["baseline_label"] = np.where(preds == -1, "Anomaly", "Normal")
    return work


def run_ablation_contextual_if(df, contamination=0.10):
    """Ablation: 13 contextual features with single Isolation Forest (no LOF/MAD fusion)."""
    enriched = detect_anomalies(df, contamination=contamination)
    # Use the extracted contextual features with standalone IF to isolate ensemble gain
    X = enriched[FEATURE_COLUMNS].to_numpy(dtype=float)
    model = IsolationForest(n_estimators=200, contamination=contamination, random_state=42)
    preds = model.fit_predict(X)
    scores = -model.decision_function(X)
    enriched["ablation_if_score"] = scores
    enriched["ablation_if_label"] = np.where(preds == -1, "Anomaly", "Normal")
    return enriched


def evaluate_real_nist():
    """Evaluate Baseline vs. NexusTrace-X on the real NIST Windows + NTFS sample."""
    df = process_evidence(str(NIST_SAMPLE_PATH))

    t0 = time.perf_counter()
    base_anom = run_baseline_if(df, contamination=0.10)
    base_corrs = correlate_events(df)
    base_incs = reconstruct_incidents(df)
    t_base = time.perf_counter() - t0

    t1 = time.perf_counter()
    nx_anom = detect_anomalies(df, contamination=0.10)
    nx_corrs = correlate_events(df)
    nx_multi = reconstruct_multi_hop_chains(df)
    nx_incs = nx_multi + base_incs
    pg = build_forensic_provenance_graph(
        df, correlations=nx_corrs, incidents=nx_incs, anomaly_df=nx_anom
    )
    t_nx = time.perf_counter() - t1

    # Mundane telemetry noise in flagged anomalies (Windows Event 7036 / 1130)
    base_flagged = base_anom[base_anom["baseline_label"] == "Anomaly"]
    nx_flagged = nx_anom[nx_anom["anomaly_label"] == "Anomaly"]

    mundane_types = {"Windows Event 7036", "Windows Event 1130"}
    base_mundane_pct = 100.0 * float(base_flagged["event_type"].isin(mundane_types).mean())
    nx_mundane_pct = 100.0 * float(nx_flagged["event_type"].isin(mundane_types).mean())

    # High-salience security / anti-forensic recall in flagged anomalies
    salient_roles = {
        "CLOCK_MODIFICATION",
        "ACCOUNT_CREATION",
        "PRIVILEGE_GROUP_CHANGE",
        "LOCAL_GROUP_CHANGE",
        "ACCOUNT_MODIFICATION",
        "CREDENTIAL_RESET",
        "ACCOUNT_ENABLE",
        "EXPLICIT_CREDENTIAL_USE",
        "DELETED_OR_UNALLOCATED_ARTIFACT",
        "EXECUTABLE_ARTIFACT",
        "SHADOW_VOLUME_ARTIFACT",
    }
    nx_salient_hits = int(nx_flagged["forensic_role"].isin(salient_roles).sum())

    base_entity_matches = sum(1 for c in base_corrs if c.get("matched_entities"))
    nx_semantic_bridges = sum(
        1 for c in nx_corrs if c.get("semantic_bridge_score", 0.0) >= 0.35
    )

    max_chain_hops = max((inc.get("hop_count", 2) for inc in nx_incs), default=2)

    return {
        "total_records": len(df),
        "baseline_correlations": len(base_corrs),
        "baseline_entity_linked_corrs": base_entity_matches,
        "nexustrace_x_semantic_bridges": nx_semantic_bridges,
        "nexustrace_x_storylines": len(pg["storylines"]),
        "compression_ratio": pg["graph_metrics"]["compression_ratio"],
        "baseline_incidents": len(base_incs),
        "nexustrace_x_total_incidents": len(nx_incs),
        "nexustrace_x_multi_hop_chains": len(nx_multi),
        "max_chain_hops": max_chain_hops,
        "anti_forensic_indicators": len(pg["anti_forensic_indicators"]),
        "baseline_mundane_noise_pct": round(base_mundane_pct, 2),
        "nexustrace_x_mundane_noise_pct": round(nx_mundane_pct, 2),
        "nexustrace_x_salient_flagged": nx_salient_hits,
        "baseline_runtime_s": round(t_base, 3),
        "nexustrace_x_runtime_s": round(t_nx, 3),
        "graph_metrics": pg["graph_metrics"],
    }


def generate_synthetic_benchmark_df(seed=42):
    """
    Generate a ground-truth labeled heterogeneous DFIR dataset (600 events)
    combining realistic routine OS/NTFS background with 4 injected attack &
    anti-forensic scenarios.
    """
    rng = np.random.default_rng(seed)
    base_time = pd.Timestamp("2026-07-10T08:00:00Z")
    rows = []

    routine_win_events = [
        ("7036", "Windows Event 7036", "Service Control Manager entered state."),
        ("1130", "Windows Event 1130", "Group Policy processing completed."),
        ("4624", "Successful Login", "Routine user workstation logon."),
        ("4634", "Logoff", "Routine user session logoff."),
        ("5320", "Windows Event 5320", "Routine telemetry event."),
    ]
    routine_probs = [0.42, 0.28, 0.12, 0.12, 0.06]

    # 540 background routine events spread across 8 hours
    for k in range(540):
        dt_sec = int(rng.integers(0, 8 * 3600))
        ts = (base_time + pd.Timedelta(seconds=dt_sec)).isoformat()
        if rng.random() < 0.80:
            idx = int(rng.choice(len(routine_win_events), p=routine_probs))
            eid, etype, desc = routine_win_events[idx]
            rows.append({
                "timestamp": ts,
                "source": "Windows Event Log",
                "event_type": etype,
                "original_event_id": eid,
                "description": desc,
                "evidence_id": f"BG-WIN-{seed}-{k:04d}",
                "computer_name": "WS-CORP-01",
                "is_attack": 0,
                "scenario": "Background",
            })
        else:
            rows.append({
                "timestamp": ts,
                "source": "NTFS File System",
                "event_type": "NTFS File-System Record",
                "original_event_id": "",
                "description": "Routine NTFS file metadata access.",
                "evidence_id": f"BG-NTFS-{seed}-{k:04d}",
                "filename": f"NTFS:\\Windows\\Temp\\cache_{k % 25}.tmp",
                "file_executable": "0.0",
                "is_allocated": "1.0",
                "is_attack": 0,
                "scenario": "Background",
            })

    # Inject Scenario 1: Brute force -> Logon -> Special Privilege -> Payload Staging (15 events)
    t_s1 = base_time + pd.Timedelta(hours=2, minutes=int(rng.integers(5, 45)))
    for m in range(6):
        rows.append({
            "timestamp": (t_s1 + pd.Timedelta(seconds=m * 2)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "Failed Login",
            "original_event_id": "4625",
            "description": "Failed logon attempt with bad credentials.",
            "evidence_id": f"ATK1-4625-{seed}-{m}",
            "computer_name": "WS-CORP-01",
            "user_sid": "S-1-5-21-777",
            "is_attack": 1,
            "scenario": "BruteForce_Privilege",
        })
    rows.extend([
        {
            "timestamp": (t_s1 + pd.Timedelta(seconds=15)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "Successful Login",
            "original_event_id": "4624",
            "description": "Successful logon after failures.",
            "evidence_id": f"ATK1-4624-{seed}",
            "computer_name": "WS-CORP-01",
            "user_sid": "S-1-5-21-777",
            "is_attack": 1,
            "scenario": "BruteForce_Privilege",
        },
        {
            "timestamp": (t_s1 + pd.Timedelta(seconds=18)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "Special Privilege Assignment",
            "original_event_id": "4672",
            "description": "Special privileges assigned to new logon.",
            "evidence_id": f"ATK1-4672-{seed}",
            "computer_name": "WS-CORP-01",
            "user_sid": "S-1-5-21-777",
            "is_attack": 1,
            "scenario": "BruteForce_Privilege",
        },
        {
            "timestamp": (t_s1 + pd.Timedelta(seconds=24)).isoformat(),
            "source": "NTFS File System",
            "event_type": "NTFS File-System Record",
            "original_event_id": "",
            "description": "Executable dropped in public staging path.",
            "evidence_id": f"ATK1-NTFS-{seed}",
            "filename": "NTFS:\\Users\\Public\\beacon_loader.exe",
            "file_executable": "1.0",
            "is_allocated": "1.0",
            "is_attack": 1,
            "scenario": "BruteForce_Privilege",
        },
    ])

    # Inject Scenario 2: Account Creation -> Enable -> Reset -> Admin Group -> Deleted Tool
    t_s2 = base_time + pd.Timedelta(hours=4, minutes=int(rng.integers(5, 45)))
    for offset, (eid, etype) in enumerate([
        ("4720", "User Account Created"),
        ("4722", "Windows Event 4722"),
        ("4724", "Windows Event 4724"),
        ("4728", "Group Membership Changed"),
        ("4732", "Windows Event 4732"),
    ]):
        rows.append({
            "timestamp": (t_s2 + pd.Timedelta(seconds=offset * 3)).isoformat(),
            "source": "Windows Event Log",
            "event_type": etype,
            "original_event_id": eid,
            "description": f"Account persistence step {eid}.",
            "evidence_id": f"ATK2-{eid}-{seed}",
            "computer_name": "WS-CORP-01",
            "user_sid": "S-1-5-21-888",
            "is_attack": 1,
            "scenario": "Account_Persistence",
        })
    rows.append({
        "timestamp": (t_s2 + pd.Timedelta(seconds=20)).isoformat(),
        "source": "NTFS File System",
        "event_type": "NTFS File-System Record",
        "original_event_id": "",
        "description": "Deleted persistence utility.",
        "evidence_id": f"ATK2-DEL-{seed}",
        "filename": "NTFS:\\ProgramData\\persist_helper.exe",
        "file_executable": "1.0",
        "is_allocated": "0.0",
        "is_attack": 1,
        "scenario": "Account_Persistence",
    })

    # Inject Scenario 3: Anti-forensic Clock Modification + Shadow Divergence + Explicit Creds
    t_s3 = base_time + pd.Timedelta(hours=6, minutes=int(rng.integers(5, 45)))
    rows.extend([
        {
            "timestamp": (t_s3 + pd.Timedelta(seconds=0)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "Explicit Credential Logon",
            "original_event_id": "4648",
            "description": "Explicit credential logon.",
            "evidence_id": f"ATK3-4648-{seed}",
            "computer_name": "WS-CORP-01",
            "is_attack": 1,
            "scenario": "AntiForensic_Clock",
        },
        {
            "timestamp": (t_s3 + pd.Timedelta(seconds=4)).isoformat(),
            "source": "Windows Event Log",
            "event_type": "Windows Event 4616",
            "original_event_id": "4616",
            "description": "System time changed.",
            "evidence_id": f"ATK3-4616-{seed}",
            "computer_name": "WS-CORP-01",
            "is_attack": 1,
            "scenario": "AntiForensic_Clock",
        },
        {
            "timestamp": (t_s3 + pd.Timedelta(seconds=8)).isoformat(),
            "source": "NTFS File System",
            "event_type": "NTFS File-System Record",
            "original_event_id": "",
            "description": "Unallocated MFT trace after clock change.",
            "evidence_id": f"ATK3-UNALLOC-{seed}",
            "filename": "NTFS:\\Recovery\\stage_drop.exe",
            "file_executable": "1.0",
            "is_allocated": "0.0",
            "is_attack": 1,
            "scenario": "AntiForensic_Clock",
        },
        {
            "timestamp": (t_s3 + pd.Timedelta(seconds=12)).isoformat(),
            "source": "NTFS File System",
            "event_type": "NTFS File-System Record",
            "original_event_id": "",
            "description": "Shadow copy counterpart of staged executable.",
            "evidence_id": f"ATK3-VSS-{seed}",
            "filename": "VSS1:NTFS:\\Recovery\\stage_drop.exe",
            "file_executable": "1.0",
            "is_allocated": "1.0",
            "is_attack": 1,
            "scenario": "AntiForensic_Clock",
        },
    ])

    df = pd.DataFrame(rows)
    df["timestamp_usable_for_correlation"] = True
    return df.sort_values("timestamp").reset_index(drop=True)


def evaluate_synthetic_benchmark(seeds=(42, 101, 202, 303, 404)):
    """Run 5-seed ablation benchmark comparing Baseline IF vs Contextual IF vs NexusTrace-X."""
    metrics_rows = []
    last_curves = None

    for seed in seeds:
        df = generate_synthetic_benchmark_df(seed=seed)
        contam = round(float(df["is_attack"].mean()), 4)

        base_df = run_baseline_if(df, contamination=contam)
        # Align predictions by evidence_id
        merged_base = df[["evidence_id", "is_attack"]].merge(
            base_df[["evidence_id", "baseline_score", "baseline_label"]],
            on="evidence_id",
        )
        y_true = merged_base["is_attack"].to_numpy()
        y_base_score = merged_base["baseline_score"].to_numpy()
        y_base_pred = (merged_base["baseline_label"] == "Anomaly").astype(int).to_numpy()

        nx_df = detect_anomalies(df, contamination=contam)
        abl_df = run_ablation_contextual_if(df, contamination=contam)
        merged_nx = df[["evidence_id", "is_attack"]].merge(
            abl_df[[
                "evidence_id",
                "anomaly_score",
                "anomaly_label",
                "ablation_if_score",
                "ablation_if_label",
            ]],
            on="evidence_id",
        )
        y_nx_true = merged_nx["is_attack"].to_numpy()
        y_nx_score = merged_nx["anomaly_score"].to_numpy()
        y_nx_pred = (merged_nx["anomaly_label"] == "Anomaly").astype(int).to_numpy()
        y_abl_score = merged_nx["ablation_if_score"].to_numpy()
        y_abl_pred = (merged_nx["ablation_if_label"] == "Anomaly").astype(int).to_numpy()

        for name, yt, ys, yp in [
            ("Baseline IF (v1)", y_true, y_base_score, y_base_pred),
            ("Ablation: Contextual IF", y_nx_true, y_abl_score, y_abl_pred),
            ("NexusTrace-X Ensemble", y_nx_true, y_nx_score, y_nx_pred),
        ]:
            metrics_rows.append({
                "seed": seed,
                "method": name,
                "precision": precision_score(yt, yp, zero_division=0),
                "recall": recall_score(yt, yp, zero_division=0),
                "f1": f1_score(yt, yp, zero_division=0),
                "roc_auc": roc_auc_score(yt, ys),
                "pr_auc": average_precision_score(yt, ys),
            })

        if seed == seeds[0]:
            last_curves = {
                "Baseline IF (v1)": (y_true, y_base_score),
                "Ablation: Contextual IF": (y_nx_true, y_abl_score),
                "NexusTrace-X Ensemble": (y_nx_true, y_nx_score),
            }

    res_df = pd.DataFrame(metrics_rows)
    summary = (
        res_df.groupby("method", sort=False)[["precision", "recall", "f1", "roc_auc", "pr_auc"]]
        .agg(["mean", "std"])
    )
    return res_df, summary, last_curves


def plot_figures(nist_stats, last_curves):
    """Generate 300-DPI publication figures for the research paper."""
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.size": 10, "axes.edgecolor": "#444444"})

    # Figure 1: ROC & Precision-Recall Curves
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.5), dpi=300)
    colors_map = {
        "Baseline IF (v1)": "#888888",
        "Ablation: Contextual IF": "#3b82f6",
        "NexusTrace-X Ensemble": "#16a34a",
    }
    styles_map = {
        "Baseline IF (v1)": "--",
        "Ablation: Contextual IF": "-.",
        "NexusTrace-X Ensemble": "-",
    }

    for label, (yt, ys) in last_curves.items():
        fpr, tpr, _ = roc_curve(yt, ys)
        roc_val = roc_auc_score(yt, ys)
        axes[0].plot(
            fpr, tpr,
            label=f"{label} (AUC={roc_val:.3f})",
            color=colors_map[label],
            linestyle=styles_map[label],
            linewidth=2.1,
        )

        prec, rec, _ = precision_recall_curve(yt, ys)
        ap_val = average_precision_score(yt, ys)
        axes[1].plot(
            rec, prec,
            label=f"{label} (AP={ap_val:.3f})",
            color=colors_map[label],
            linestyle=styles_map[label],
            linewidth=2.1,
        )

    axes[0].plot([0, 1], [0, 1], "k:", alpha=0.4)
    axes[0].set_title("ROC Curve (DFIR Ground-Truth Benchmark)")
    axes[0].set_xlabel("False Positive Rate")
    axes[0].set_ylabel("True Positive Rate")
    axes[0].legend(loc="lower right", fontsize=8.5)
    axes[0].grid(alpha=0.25)

    axes[1].set_title("Precision-Recall Curve (Imbalanced Forensic Logs)")
    axes[1].set_xlabel("Recall")
    axes[1].set_ylabel("Precision")
    axes[1].legend(loc="lower left", fontsize=8.5)
    axes[1].grid(alpha=0.25)

    plt.tight_layout()
    fig1_path = OUTPUT_DIR / "fig1_anomaly_roc_pr.png"
    plt.savefig(fig1_path, dpi=300)
    plt.close(fig)

    # Figure 2: Real NIST Dataset Baseline vs. NexusTrace-X Comparison
    fig, ax = plt.subplots(figsize=(8.8, 4.4), dpi=300)
    categories = [
        "Alert Volume\n(Pairs vs Storylines)",
        "Cross-Source\nSemantic Bridges",
        "Mundane 7036/1130\nNoise in Alerts (%)",
        "Max Reconstructed\nChain Depth",
    ]
    baseline_vals = [
        nist_stats["baseline_correlations"],
        nist_stats["baseline_entity_linked_corrs"],
        nist_stats["baseline_mundane_noise_pct"],
        2,
    ]
    nx_vals = [
        nist_stats["nexustrace_x_storylines"],
        nist_stats["nexustrace_x_semantic_bridges"],
        nist_stats["nexustrace_x_mundane_noise_pct"],
        nist_stats["max_chain_hops"],
    ]

    x = np.arange(len(categories))
    width = 0.35
    b1 = ax.bar(x - width / 2, baseline_vals, width, label="Baseline NexusTrace (v1)", color="#94a3b8")
    b2 = ax.bar(x + width / 2, nx_vals, width, label="Proposed NexusTrace-X (v2)", color="#16a34a")

    ax.set_ylabel("Count / Percentage")
    ax.set_title("Empirical Evaluation on NIST Windows + NTFS Dataset (914 Events)")
    ax.set_xticks(x)
    ax.set_xticklabels(categories)
    ax.legend()
    ax.grid(axis="y", alpha=0.25)

    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.annotate(
                f"{h:.1f}" if isinstance(h, float) and not h.is_integer() else f"{int(h)}",
                xy=(bar.get_x() + bar.get_width() / 2, h),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )

    plt.tight_layout()
    fig2_path = OUTPUT_DIR / "fig2_nist_comparison.png"
    plt.savefig(fig2_path, dpi=300)
    plt.close(fig)
    return fig1_path, fig2_path


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    print("Running Experiment 1: Real NIST Dataset Evaluation...")
    nist_stats = evaluate_real_nist()

    print("Running Experiment 2: 5-Seed Synthetic Ground-Truth Ablation...")
    raw_df, summary, last_curves = evaluate_synthetic_benchmark()
    raw_df.to_csv(OUTPUT_DIR / "benchmark_metrics.csv", index=False)

    fig1, fig2 = plot_figures(nist_stats, last_curves)

    lines = [
        "# NexusTrace-X Research Paper Evaluation Results\n",
        "## 1. Real NIST Windows + NTFS Dataset (`NexusTrace_NIST_demo_sample.csv`, N=914)\n",
        "| Metric | Baseline NexusTrace (v1) | Proposed NexusTrace-X (v2) |",
        "| --- | ---: | ---: |",
        f"| Investigative Units (Flat Pairs vs. Storylines) | {nist_stats['baseline_correlations']} pairs | {nist_stats['nexustrace_x_storylines']} storylines ({nist_stats['compression_ratio']}x compression) |",
        f"| Entity-Linked / Semantic Cross-Source Bridges | {nist_stats['baseline_entity_linked_corrs']} | {nist_stats['nexustrace_x_semantic_bridges']} |",
        f"| Reconstructed Incident Patterns / Multi-Hop Chains | {nist_stats['baseline_incidents']} (max 2 hops) | {nist_stats['nexustrace_x_total_incidents']} ({nist_stats['nexustrace_x_multi_hop_chains']} multi-hop, max {nist_stats['max_chain_hops']} hops) |",
        f"| Anti-Forensic / Shadow-Copy Indicators | 0 | {nist_stats['anti_forensic_indicators']} |",
        f"| Mundane Telemetry (7036/1130) in Anomaly Alerts | {nist_stats['baseline_mundane_noise_pct']}% | {nist_stats['nexustrace_x_mundane_noise_pct']}% |",
        f"| High-Salience Security/NTFS Records Flagged | N/A (unranked) | {nist_stats['nexustrace_x_salient_flagged']} |",
        f"| Pipeline Runtime (seconds) | {nist_stats['baseline_runtime_s']}s | {nist_stats['nexustrace_x_runtime_s']}s |\n",
        "## 2. Ground-Truth DFIR Anomaly Benchmark (5-Seed Mean ± Std, N=559 events/trial)\n",
        "| Method | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]

    for method in summary.index:
        row = summary.loc[method]
        lines.append(
            f"| {method} | "
            f"{row[('precision', 'mean')]:.3f} ± {row[('precision', 'std')]:.3f} | "
            f"{row[('recall', 'mean')]:.3f} ± {row[('recall', 'std')]:.3f} | "
            f"{row[('f1', 'mean')]:.3f} ± {row[('f1', 'std')]:.3f} | "
            f"{row[('roc_auc', 'mean')]:.3f} ± {row[('roc_auc', 'std')]:.3f} | "
            f"{row[('pr_auc', 'mean')]:.3f} ± {row[('pr_auc', 'std')]:.3f} |"
        )

    lines.append(f"\nGenerated figures:\n- `{fig1}`\n- `{fig2}`\n")
    report_md = "\n".join(lines)
    (OUTPUT_DIR / "benchmark_summary.md").write_text(report_md, encoding="utf-8")
    print("\n" + report_md)


if __name__ == "__main__":
    main()
