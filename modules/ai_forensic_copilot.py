"""
NexusTrace-X AI Forensic Copilot & Multi-Paradigm ML Engine.

Combines three complementary AI models for digital forensic intelligence:
  1. First-Order Markov Behavioral Transition Model (detects improbable
     cross-event sequence transitions via Laplace-smoothed surprisal).
  2. Unsupervised NLP Semantic Clustering (TF-IDF + TruncatedSVD LSA +
     KMeans clustering with centroid-distance semantic outlier detection).
  3. Weakly Self-Trained Neural MLP Risk Scorer + Case-Grounded AI Copilot
     for executive briefing and interactive investigator Q&A.
"""

from collections import Counter, defaultdict
import math
import re

import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler

from modules.forensic_ontology import enrich_dataframe_with_ontology


def _clean(val):
    if val is None:
        return ""
    try:
        if pd.isna(val):
            return ""
    except (TypeError, ValueError):
        pass
    s = str(val).strip()
    return "" if s.lower() in ("nan", "none", "null", "nat") else s


def compute_sequence_transition_surprises(df, alpha=0.5, top_k=12):
    """
    Learn a Laplace-smoothed Markov transition matrix P(role_t | role_{t-1})
    over chronological events and surface the highest-surprisal transitions.
    """
    if df is None or len(df) < 3:
        return {"transitions": [], "mean_surprisal": 0.0, "unique_transitions": 0}

    work = df if "forensic_role" in df.columns else enrich_dataframe_with_ontology(df)
    work = work.copy()
    work["_ts"] = pd.to_datetime(work["timestamp"], errors="coerce", utc=True)
    work = work.dropna(subset=["_ts"]).sort_values("_ts", kind="stable").reset_index(drop=True)
    if len(work) < 3:
        return {"transitions": [], "mean_surprisal": 0.0, "unique_transitions": 0}

    roles = work["forensic_role"].astype(str).tolist()
    vocab = sorted(set(roles))
    V = max(1, len(vocab))

    trans_counts = defaultdict(Counter)
    from_counts = Counter()
    for i in range(len(roles) - 1):
        r_prev, r_next = roles[i], roles[i + 1]
        trans_counts[r_prev][r_next] += 1
        from_counts[r_prev] += 1

    records = []
    surprisals = []
    for i in range(len(roles) - 1):
        r_prev, r_next = roles[i], roles[i + 1]
        prob = (trans_counts[r_prev][r_next] + alpha) / (from_counts[r_prev] + alpha * V)
        surprisal = -math.log2(max(1e-9, prob))
        surprisals.append(surprisal)

        row_prev = work.iloc[i]
        row_next = work.iloc[i + 1]
        salience_boost = 0.5 * (
            float(row_prev.get("role_salience", 0.35))
            + float(row_next.get("role_salience", 0.35))
        )
        cross_source = _clean(row_prev.get("source")) != _clean(row_next.get("source"))
        dt_sec = max(0.0, (row_next["_ts"] - row_prev["_ts"]).total_seconds())
        # Priority combines Markov surprisal with forensic salience and cross-source shift
        priority = surprisal * (0.65 + 0.55 * salience_boost + (0.25 if cross_source else 0.0))

        records.append({
            "from_evidence_id": _clean(row_prev.get("evidence_id")),
            "to_evidence_id": _clean(row_next.get("evidence_id")),
            "from_role": r_prev,
            "to_role": r_next,
            "from_event": _clean(row_prev.get("event_type")),
            "to_event": _clean(row_next.get("event_type")),
            "from_source": _clean(row_prev.get("source")),
            "to_source": _clean(row_next.get("source")),
            "cross_source": cross_source,
            "delta_seconds": round(dt_sec, 2),
            "transition_prob": round(prob, 4),
            "surprisal_bits": round(surprisal, 3),
            "priority_score": round(priority, 3),
            "timestamp": row_next["_ts"].isoformat(),
        })

    # Deduplicate repetitive identical role-pair surprises while keeping highest priority
    records.sort(key=lambda r: (-r["priority_score"], r["delta_seconds"]))
    seen_pairs = set()
    diverse = []
    for r in records:
        key = (r["from_role"], r["to_role"], r["cross_source"])
        if key in seen_pairs and len(diverse) < top_k:
            continue
        seen_pairs.add(key)
        diverse.append(r)
        if len(diverse) >= top_k:
            break

    unique_pairs = sum(len(c) for c in trans_counts.values())
    return {
        "transitions": diverse,
        "mean_surprisal": round(float(np.mean(surprisals)) if surprisals else 0.0, 3),
        "unique_transitions": unique_pairs,
    }


def compute_semantic_clusters(df):
    """
    Cluster heterogeneous records in TF-IDF + TruncatedSVD latent semantic space
    and measure each record's distance to its behavioral cluster centroid.
    """
    if df is None or len(df) < 10:
        return {"clusters": [], "role_distribution": [], "neural_risk_summary": {}}

    work = df if "forensic_role" in df.columns else enrich_dataframe_with_ontology(df)
    work = work.copy().reset_index(drop=True)

    corpus = []
    for _, row in work.iterrows():
        text = " ".join([
            _clean(row.get("source")),
            _clean(row.get("event_type")),
            _clean(row.get("forensic_role")),
            _clean(row.get("mitre_tactic")),
            _clean(row.get("description")),
            _clean(row.get("filename")),
            _clean(row.get("source_name")),
        ])
        corpus.append(text.strip() or "system event")

    vectorizer = TfidfVectorizer(
        max_features=256,
        stop_words="english",
        token_pattern=r"(?u)\b[a-zA-Z0-9_\-\$]{2,}\b",
    )
    tfidf = vectorizer.fit_transform(corpus)
    n_samples, n_feats = tfidf.shape

    n_comp = min(12, max(2, min(n_samples - 1, n_feats - 1)))
    if n_feats >= 3 and n_samples >= 4:
        svd = TruncatedSVD(n_components=n_comp, random_state=42)
        emb = svd.fit_transform(tfidf)
    else:
        emb = tfidf.toarray()

    n_clusters = min(6, max(2, int(round(math.sqrt(n_samples / 20.0)))))
    n_clusters = min(n_clusters, n_samples)
    km = KMeans(n_clusters=n_clusters, n_init=10, random_state=42)
    labels = km.fit_predict(emb)

    # Distance from each sample to its assigned cluster centroid
    centroids = km.cluster_centers_
    dists = np.linalg.norm(emb - centroids[labels], axis=1)

    clusters = []
    for cid in range(n_clusters):
        mask = labels == cid
        sub = work.loc[mask]
        if sub.empty:
            continue
        top_roles = sub["forensic_role"].value_counts().head(2).index.tolist()
        top_sources = sub["source"].value_counts().head(2).index.tolist()
        mean_salience = float(pd.to_numeric(sub["role_salience"], errors="coerce").fillna(0.35).mean())
        sub_dists = dists[mask]
        clusters.append({
            "cluster_id": f"AI-CLUSTER-{cid + 1}",
            "size": int(mask.sum()),
            "pct": round(100.0 * float(mask.sum()) / len(work), 1),
            "dominant_roles": top_roles,
            "dominant_sources": top_sources,
            "mean_salience": round(mean_salience, 3),
            "semantic_dispersion": round(float(np.mean(sub_dists)), 3),
            "label": " / ".join(r.replace("_", " ").title() for r in top_roles[:2]),
        })
    clusters.sort(key=lambda c: (-c["mean_salience"], -c["size"]))

    # Role distribution summary for visualization
    role_counts = work["forensic_role"].value_counts().head(8)
    role_distribution = [
        {
            "role": str(role),
            "label": str(role).replace("_", " ").title(),
            "count": int(cnt),
            "pct": round(100.0 * int(cnt) / len(work), 1),
        }
        for role, cnt in role_counts.items()
    ]

    # Weakly self-trained Neural MLP Risk Scorer over LSA embeddings + salience
    neural_summary = _run_self_trained_mlp(work, emb, dists)

    return {
        "clusters": clusters,
        "role_distribution": role_distribution,
        "neural_risk_summary": neural_summary,
    }


def _run_self_trained_mlp(work, emb, centroid_dists):
    """
    Self-supervised Neural MLP (32->16) trained on high-confidence behavioral
    anchors (high-salience security/anti-forensic vs. routine telemetry) to
    estimate continuous neural forensic risk scores across all events.
    """
    salience = pd.to_numeric(work["role_salience"], errors="coerce").fillna(0.35).to_numpy()
    X_raw = np.column_stack([emb, centroid_dists, salience])
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_raw)

    high_mask = salience >= 0.72
    low_mask = salience <= 0.36
    if high_mask.sum() >= 3 and low_mask.sum() >= 5:
        train_mask = high_mask | low_mask
        y_train = np.where(high_mask[train_mask], 1, 0)
        mlp = MLPClassifier(
            hidden_layer_sizes=(32, 16),
            max_iter=250,
            random_state=42,
        )
        mlp.fit(X_scaled[train_mask], y_train)
        probs = mlp.predict_proba(X_scaled)[:, 1]
        model_status = "Self-Trained Neural MLP (32x16)"
    else:
        # Calibrated sigmoid fallback when dataset lacks dual anchors
        z = (salience - 0.5) * 4.0 + (centroid_dists - np.mean(centroid_dists))
        probs = 1.0 / (1.0 + np.exp(-z))
        model_status = "Calibrated Semantic Sigmoid Fallback"

    high_risk_count = int((probs >= 0.70).sum())
    mean_risk = float(np.mean(probs))
    top_idx = np.argsort(-probs)[:5]
    top_neural_events = [
        {
            "evidence_id": _clean(work.iloc[i].get("evidence_id")),
            "event_type": _clean(work.iloc[i].get("event_type")),
            "forensic_role": _clean(work.iloc[i].get("forensic_role")),
            "neural_risk_prob": round(float(probs[i]), 4),
        }
        for i in top_idx
    ]
    return {
        "model_architecture": model_status,
        "high_risk_events": high_risk_count,
        "mean_neural_risk": round(mean_risk, 4),
        "top_neural_events": top_neural_events,
    }


def generate_ai_investigation_brief(
    records_count,
    storylines,
    anomalies,
    anti_forensic_indicators,
    markov_result,
    semantic_result,
):
    """Synthesize a concise, grounded AI Executive Forensic Brief from all models."""
    storylines = storylines or []
    anomalies = anomalies or []
    anti_forensic_indicators = anti_forensic_indicators or []
    transitions = (markov_result or {}).get("transitions", [])
    clusters = (semantic_result or {}).get("clusters", [])
    neural = (semantic_result or {}).get("neural_risk_summary", {})

    top_story = storylines[0] if storylines else None
    top_anom = anomalies[0] if anomalies else None
    top_trans = transitions[0] if transitions else None

    findings = []
    if top_story:
        findings.append(
            f"Priority Storyline {top_story.get('storyline_id')}: "
            f"{top_story.get('storyline_title')} "
            f"(score {top_story.get('storyline_score')}, {top_story.get('node_count')} linked events across "
            f"{', '.join(top_story.get('sources', []))})."
        )
    if anti_forensic_indicators:
        findings.append(
            f"Detected {len(anti_forensic_indicators)} anti-forensic / volume-divergence indicator(s), "
            f"led by {anti_forensic_indicators[0].get('indicator_type')}."
        )
    if top_trans:
        findings.append(
            f"Highest Markov sequence surprise ({top_trans['surprisal_bits']} bits): "
            f"{top_trans['from_role']} -> {top_trans['to_role']} "
            f"({'cross-source' if top_trans['cross_source'] else 'same-source'}, {top_trans['delta_seconds']}s gap)."
        )
    if top_anom:
        findings.append(
            f"Top XAI Anomaly: {top_anom.get('event_type')} ({top_anom.get('evidence_id')}, "
            f"ensemble score {top_anom.get('anomaly_score')})."
        )

    headline = (
        f"AI Forensic Synthesis across {records_count} records: "
        f"{len(clusters)} LSA behavioral clusters, "
        f"{neural.get('high_risk_events', 0)} high-risk neural alerts "
        f"({neural.get('model_architecture', 'MLP')}), and "
        f"{len(storylines)} provenance storylines."
    )

    return {
        "headline": headline,
        "key_findings": findings,
        "recommended_prompts": [
            "Summarize the top forensic storyline and benign alternatives",
            "What anti-forensic or shadow-copy signals were found?",
            "Explain the top AI anomaly and how to verify it",
            "Which Markov sequence transitions are most unusual?",
        ],
    }


def answer_copilot_query(case_data, query):
    """
    Answer an investigator's natural-language question strictly grounded in
    the analyzed case's computed artifacts (no hallucinated IDs or claims).
    """
    q = (query or "").strip().lower()
    if not q:
        return "Please enter an investigation question about the analyzed case."

    storylines = case_data.get("storylines", [])
    anomalies = case_data.get("anomalies", [])
    anti_forensic = case_data.get("anti_forensic_indicators", [])
    markov = case_data.get("markov_analysis", {})
    semantic = case_data.get("semantic_analysis", {})
    metrics = case_data.get("graph_metrics", {})

    if any(w in q for w in ("story", "incident", "attack", "chain", "top", "summary", "summarize")):
        if not storylines:
            return "No multi-artifact storylines were synthesized in this dataset."
        sl = storylines[0]
        checks = " | ".join(sl.get("verification_checklist", [])[:2])
        return (
            f"Top Storyline [{sl.get('storyline_id')}] '{sl.get('storyline_title')}' "
            f"(Score: {sl.get('storyline_score')}, Nodes: {sl.get('node_count')}, Span: {sl.get('span_minutes')} min). "
            f"Investigative Hypothesis: {sl.get('investigative_hypothesis')} "
            f"Benign Counter-Hypothesis: {sl.get('benign_counter_hypothesis')} "
            f"Next Checks: {checks}"
        )

    if any(w in q for w in ("anti", "clock", "4616", "shadow", "vss", "delete", "unalloc")):
        if not anti_forensic:
            return "No clock-modification (4616), unallocated NTFS, or VSS shadow-copy divergence signals were detected."
        items = "; ".join(
            f"{a['indicator_type']} ({a['evidence_id']} at {a['timestamp']})"
            for a in anti_forensic[:4]
        )
        return (
            f"Found {len(anti_forensic)} anti-forensic / volume-divergence signal(s): {items}. "
            f"Recommended action: compare NTFS $STANDARD_INFORMATION vs $FILE_NAME timestamps and verify W32Time events."
        )

    if any(w in q for w in ("anomal", "xai", "explain", "why", "flag", "score")):
        if not anomalies:
            return "No records were flagged as anomalies in the current run."
        a = anomalies[0]
        return (
            f"Top Flagged Anomaly: {a.get('event_type')} [{a.get('evidence_id')}] "
            f"(Ensemble Score: {a.get('anomaly_score')}, Role: {a.get('forensic_role')}). "
            f"Rationale: {a.get('explanation_summary')} "
            f"Counterfactual: {a.get('counterfactual_hint')}"
        )

    if any(w in q for w in ("markov", "sequence", "transition", "surpris")):
        trans = markov.get("transitions", [])
        if not trans:
            return "Insufficient sequential records to build Markov transition statistics."
        t0 = trans[0]
        return (
            f"Mean timeline Markov surprisal is {markov.get('mean_surprisal')} bits across "
            f"{markov.get('unique_transitions')} unique transitions. "
            f"Most unexpected jump: {t0['from_role']} ({t0['from_evidence_id']}) -> "
            f"{t0['to_role']} ({t0['to_evidence_id']}) with {t0['surprisal_bits']} bits of surprisal "
            f"({t0['delta_seconds']}s apart)."
        )

    if any(w in q for w in ("cluster", "nlp", "neural", "mlp", "bridge", "graph")):
        clusters = semantic.get("clusters", [])
        neural = semantic.get("neural_risk_summary", {})
        return (
            f"LSA + KMeans grouped {case_data.get('total_records')} records into {len(clusters)} behavioral clusters. "
            f"The {neural.get('model_architecture', 'Neural MLP')} flagged {neural.get('high_risk_events', 0)} "
            f"high-risk records (>=0.70 probability). Provenance Graph contains {metrics.get('total_nodes', 0)} active nodes, "
            f"{metrics.get('cross_source_bridge_edges', 0)} cross-source semantic bridges, and achieves "
            f"{metrics.get('compression_ratio', 0)}x alert compression."
        )

    # Default comprehensive answer
    return (
        f"Case '{case_data.get('dataset_name')}' ({case_data.get('total_records')} records): "
        f"{len(storylines)} provenance storylines, {len(anomalies)} XAI anomalies, "
        f"{len(anti_forensic)} anti-forensic indicators, and "
        f"{semantic.get('neural_risk_summary', {}).get('high_risk_events', 0)} high-risk neural alerts. "
        f"Ask specifically about storylines, anomalies, anti-forensic signals, Markov transitions, or clusters."
    )
