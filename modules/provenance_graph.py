"""
Heterogeneous Forensic Provenance Graph (FPG) & Automated Storyline Synthesis.

Unifies disjoint Windows Event Logs, NTFS File-System records, multi-hop
incident chains, and contextual anomalies into a directed weighted provenance
graph, extracting ranked multi-artifact storylines with dual-hypothesis
(investigative vs. benign alternative) forensic reasoning.
"""

from collections import defaultdict
import math

import numpy as np
import pandas as pd

from modules.forensic_ontology import (
    classify_forensic_record,
    detect_anti_forensic_indicators,
    enrich_dataframe_with_ontology,
)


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


def _compute_weighted_pagerank(node_ids, edges, damping=0.85, iterations=25):
    """Lightweight power-iteration PageRank without external graph dependencies."""
    n = len(node_ids)
    if n == 0:
        return {}
    idx_map = {nid: i for i, nid in enumerate(node_ids)}
    adj = np.zeros((n, n), dtype=float)
    for edge in edges:
        u = idx_map.get(edge["source"])
        v = idx_map.get(edge["target"])
        if u is not None and v is not None and u != v:
            w = float(edge.get("weight", 1.0))
            # Bidirectional influence with causal forward bias
            adj[u, v] += w
            adj[v, u] += 0.35 * w

    row_sums = adj.sum(axis=1)
    transition = np.zeros_like(adj)
    for i in range(n):
        if row_sums[i] > 0:
            transition[i] = adj[i] / row_sums[i]
        else:
            transition[i] = 1.0 / n

    scores = np.full(n, 1.0 / n)
    teleport = (1.0 - damping) / n
    for _ in range(iterations):
        scores = teleport + damping * (scores @ transition)

    max_s = float(scores.max()) if n > 0 else 1.0
    if max_s > 0:
        scores = scores / max_s
    return {nid: round(float(scores[idx_map[nid]]), 4) for nid in node_ids}


def _build_dual_hypotheses(storyline_nodes, edge_types, multi_hop_chains):
    """
    Generate both an investigative hypothesis and plausible benign counter-
    hypotheses to guard against forensic confirmation bias.
    """
    roles = {n["forensic_role"] for n in storyline_nodes}
    sources = {n["source"] for n in storyline_nodes}
    event_ids = {n["canonical_event_id"] for n in storyline_nodes}
    pids = sorted({n["pid"] for n in storyline_nodes if n.get("pid")})
    sids = sorted({n["user_sid"] for n in storyline_nodes if n.get("user_sid")})
    files = sorted({n["artifact_label"] for n in storyline_nodes if "NTFS" in n["source"] and n.get("artifact_label")})

    # Primary investigative hypothesis
    if "CLOCK_MODIFICATION" in roles:
        title = "Potential Anti-Forensic Clock Manipulation & Adjacent Activity"
        hypothesis = (
            "System clock modification (Event 4616) occurred in temporal proximity to "
            "file-system or security events. Timestamp ordering across sources may reflect "
            "intentional or unintended clock skew."
        )
        benign = (
            "Routine NTP/W32Time synchronization, VM host-guest time resync after sleep/wake "
            "(Event 42 / Kernel Event 1), or daylight-saving/timezone adjustment."
        )
    elif {"ACCOUNT_CREATION", "PRIVILEGE_GROUP_CHANGE"} & roles or {"4720", "4728", "4732", "4724", "4722", "4738"} & event_ids:
        title = "Account Lifecycle & Privilege Escalation Episode"
        hypothesis = (
            "A coordinated sequence of account creation/modification, credential reset, "
            "and security-group membership changes occurred within a tight window, "
            "optionally bridged to NTFS artifacts."
        )
        benign = (
            "Authorized IT administrator onboarding, automated provisioning script, "
            "or OS/application service-account setup during system deployment."
        )
    elif "DELETED_OR_UNALLOCATED_ARTIFACT" in roles or "SHADOW_DIVERGENCE" in edge_types:
        title = "Shadow-Volume Divergence & Artifact Cleanup / Staging"
        hypothesis = (
            "Live NTFS artifacts diverge from Volume Shadow Copy (VSS1) or include "
            "unallocated/deleted entries proximate to privileged or logon activity."
        )
        benign = (
            "Scheduled Windows Volume Shadow Copy Service (VSS) snapshot creation, "
            "Windows Update / Recovery cleanup, or temporary installer self-deletion."
        )
    elif len(sources) >= 2 and ("EXECUTABLE_ARTIFACT" in roles or "LNK_OR_USN_ACTIVITY" in roles):
        title = "Cross-Source Execution / Artifact Staging Bridge"
        hypothesis = (
            "Windows security/service events exhibit strong Hawkes temporal coupling "
            "with executable, LNK, or USN-journal NTFS records."
        )
        benign = (
            "Normal user application launch, scheduled background updater, or "
            "Windows Prefetch/Defender scan coinciding with routine logon events."
        )
    else:
        title = "Multi-Artifact Temporal & Contextual Episode"
        hypothesis = (
            "Multiple salient forensic records cluster tightly in time and graph "
            "centrality across one or more evidence sources."
        )
        benign = (
            "Coincidental background OS telemetry burst during startup, resume, or "
            "automated maintenance tasks."
        )

    checks = []
    if pids:
        checks.append(f"Inspect parent/child process lineage for PID(s): {', '.join(pids[:4])}.")
    if sids:
        checks.append(f"Verify authorization scope for User SID(s): {', '.join(sids[:3])}.")
    else:
        checks.append("No common User SID spanned all nodes; independently corroborate actor identity.")
    if files:
        checks.append(f"Examine MFT timestamps ($STANDARD_INFORMATION vs $FILE_NAME) and SHA-256 for: {', '.join(files[:3])}.")
    if multi_hop_chains:
        checks.append(f"Validate causal continuity across {len(multi_hop_chains)} multi-hop sequence(s) in raw EVTX logs.")
    if not checks:
        checks.append("Cross-check raw EVTX/MFT records surrounding the episode timestamps.")

    return {
        "storyline_title": title,
        "investigative_hypothesis": hypothesis,
        "benign_counter_hypothesis": benign,
        "verification_checklist": checks,
    }


def build_forensic_provenance_graph(
    evidence_df,
    correlations=None,
    incidents=None,
    anomaly_df=None,
    time_window_minutes=10,
    max_storylines=8,
    max_graph_nodes=85,
):
    """
    Construct the Heterogeneous Forensic Provenance Graph (FPG) and extract
    ranked multi-artifact Forensic Storylines.

    Returns a dictionary containing:
        - storylines: list of ranked multi-artifact storyline objects
        - graph_nodes: compact node list for interactive visualization
        - graph_edges: typed edge list for interactive visualization
        - anti_forensic_indicators: clock/VSS/unallocated signals
        - graph_metrics: summary topology & compression statistics
    """
    correlations = correlations or []
    incidents = incidents or []

    if evidence_df is None or evidence_df.empty:
        return {
            "storylines": [],
            "graph_nodes": [],
            "graph_edges": [],
            "anti_forensic_indicators": [],
            "graph_metrics": {
                "total_nodes": 0,
                "total_edges": 0,
                "storyline_count": 0,
                "compression_ratio": 0.0,
                "cross_source_bridge_edges": 0,
            },
        }

    df = enrich_dataframe_with_ontology(evidence_df).copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp", kind="stable").reset_index(drop=True)

    # Merge anomaly scores if available
    anomaly_map = {}
    if anomaly_df is not None and not anomaly_df.empty and "evidence_id" in anomaly_df.columns:
        for _, arow in anomaly_df.iterrows():
            eid = _clean(arow.get("evidence_id"))
            if eid:
                anomaly_map[eid] = {
                    "anomaly_score": float(arow.get("anomaly_score", 0.0)),
                    "anomaly_label": _clean(arow.get("anomaly_label", "Normal")),
                    "explanation_summary": _clean(arow.get("explanation_summary", "")),
                    "counterfactual_hint": _clean(arow.get("counterfactual_hint", "")),
                }

    anti_forensic = detect_anti_forensic_indicators(df)

    # Build node registry keyed by evidence_id
    nodes_by_id = {}
    for _, row in df.iterrows():
        eid = _clean(row.get("evidence_id"))
        if not eid:
            continue
        anom = anomaly_map.get(eid, {})
        fname = _clean(row.get("filename")) or _clean(row.get("file_path")) or _clean(row.get("name"))
        nodes_by_id[eid] = {
            "id": eid,
            "timestamp": row["timestamp"].isoformat(),
            "_ts": row["timestamp"],
            "source": _clean(row.get("source")),
            "event_type": _clean(row.get("event_type")),
            "forensic_role": _clean(row.get("forensic_role")),
            "mitre_tactic": _clean(row.get("mitre_tactic")),
            "role_salience": float(row.get("role_salience", 0.35)),
            "canonical_event_id": _clean(row.get("canonical_event_id")),
            "artifact_flags": row.get("artifact_flags") or [],
            "user_sid": _clean(row.get("user_sid")),
            "pid": _clean(row.get("execution_process_id")),
            "computer_name": _clean(row.get("computer_name")),
            "inode": _clean(row.get("inode")),
            "artifact_label": fname or _clean(row.get("event_type")),
            "anomaly_score": anom.get("anomaly_score", 0.0),
            "anomaly_label": anom.get("anomaly_label", "Normal"),
            "explanation_summary": anom.get("explanation_summary", ""),
            "counterfactual_hint": anom.get("counterfactual_hint", ""),
        }

    edges = []
    seen_edges = set()

    def add_edge(src, dst, edge_type, weight, label):
        if src == dst or src not in nodes_by_id or dst not in nodes_by_id:
            return
        key = (src, dst, edge_type)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append({
            "source": src,
            "target": dst,
            "edge_type": edge_type,
            "weight": round(float(weight), 4),
            "label": label,
        })

    # 1. Edges from Incident Reconstruction (including multi-hop chains)
    for inc in incidents:
        eids = [e for e in (inc.get("evidence_ids") or []) if e in nodes_by_id]
        for k in range(len(eids) - 1):
            add_edge(
                eids[k],
                eids[k + 1],
                "CAUSAL_SEQUENCE",
                0.92,
                inc.get("incident_type", "Incident Sequence"),
            )

    # 2. Edges from Top Hawkes Semantic Cross-Source Correlations
    sorted_corrs = sorted(
        correlations,
        key=lambda c: -float(c.get("semantic_bridge_score", 0.0)),
    )
    for corr in sorted_corrs[:160]:
        score = float(corr.get("semantic_bridge_score", 0.3))
        if score < 0.28 and not corr.get("matched_entities"):
            continue
        ev_list = corr.get("events") or []
        if len(ev_list) >= 2:
            e1 = ev_list[0].get("evidence_id")
            e2 = ev_list[1].get("evidence_id")
            if e1 in nodes_by_id and e2 in nodes_by_id:
                if nodes_by_id[e1]["_ts"] <= nodes_by_id[e2]["_ts"]:
                    src, dst = e1, e2
                else:
                    src, dst = e2, e1
                add_edge(
                    src,
                    dst,
                    "SEMANTIC_CROSS_BRIDGE",
                    max(0.35, score),
                    corr.get("bridge_type", "Cross-Source Bridge"),
                )

    # 3. Shadow Copy vs Live NTFS Divergence Edges
    ntfs_nodes = [n for n in nodes_by_id.values() if "NTFS" in n["source"]]
    norm_groups = defaultdict(list)
    for n in ntfs_nodes:
        raw_name = n["artifact_label"].lower()
        if raw_name:
            norm_name = raw_name.replace("vss1:", "").replace("vss2:", "").strip()
            norm_groups[norm_name].append(n)
    for norm_name, grp in norm_groups.items():
        vss = [g for g in grp if "VSS_SHADOW_COPY" in g["artifact_flags"]]
        live = [g for g in grp if "VSS_SHADOW_COPY" not in g["artifact_flags"]]
        for vn in vss[:3]:
            for ln in live[:3]:
                add_edge(vn["id"], ln["id"], "SHADOW_DIVERGENCE", 0.88, f"VSS vs Live ({norm_name[:28]})")

    # 4. Multi-Hop Windows Causal & Entity Coherence Edges within tight window
    window_delta = pd.Timedelta(minutes=time_window_minutes)
    salient_nodes = sorted(
        [
            n for n in nodes_by_id.values()
            if n["role_salience"] >= 0.55 or n["anomaly_label"] == "Anomaly"
        ],
        key=lambda x: x["_ts"],
    )
    for i in range(len(salient_nodes)):
        ni = salient_nodes[i]
        for j in range(i + 1, min(i + 20, len(salient_nodes))):
            nj = salient_nodes[j]
            dt = (nj["_ts"] - ni["_ts"]).total_seconds() / 60.0
            if dt > time_window_minutes:
                break
            # Shared non-trivial User SID or non-system PID
            if ni["user_sid"] and ni["user_sid"] == nj["user_sid"]:
                add_edge(ni["id"], nj["id"], "ENTITY_COHERENCE", 0.85, f"Shared SID ({ni['user_sid'][-8:]})")
            elif ni["pid"] and ni["pid"] == nj["pid"] and ni["pid"] not in ("4", "4.0", "0", "0.0"):
                if dt <= 2.0:
                    add_edge(ni["id"], nj["id"], "ENTITY_COHERENCE", 0.72, f"Shared PID ({ni['pid']})")

            # Multi-hop account/privilege transition chains (e.g., 4720->4722->4724->4728->4732->4738)
            account_chain = {"4720", "4722", "4724", "4728", "4732", "4738"}
            if (
                ni["canonical_event_id"] in account_chain
                and nj["canonical_event_id"] in account_chain
                and ni["canonical_event_id"] != nj["canonical_event_id"]
                and dt <= 3.0
            ):
                add_edge(
                    ni["id"],
                    nj["id"],
                    "CAUSAL_SEQUENCE",
                    0.90,
                    f"Account Lifecycle ({ni['canonical_event_id']}->{nj['canonical_event_id']})",
                )
            elif (
                ni["canonical_event_id"] == "4624"
                and nj["canonical_event_id"] == "4672"
                and dt <= 1.0
            ):
                add_edge(
                    ni["id"],
                    nj["id"],
                    "CAUSAL_SEQUENCE",
                    0.86,
                    "Logon -> Special Privilege (4624->4672)",
                )
            elif (
                ni["canonical_event_id"] == "4616"
                and dt <= 2.0
            ):
                add_edge(
                    ni["id"],
                    nj["id"],
                    "CAUSAL_SEQUENCE",
                    0.89,
                    "Clock Shift Window (4616)",
                )

    # Filter active nodes (participating in at least one edge)
    active_ids = set()
    for e in edges:
        active_ids.add(e["source"])
        active_ids.add(e["target"])

    pagerank = _compute_weighted_pagerank(list(active_ids), edges)

    # Connected components via BFS to synthesize Storylines
    adj_undirected = defaultdict(list)
    for e in edges:
        adj_undirected[e["source"]].append((e["target"], e))
        adj_undirected[e["target"]].append((e["source"], e))

    visited = set()
    raw_components = []
    for nid in active_ids:
        if nid in visited:
            continue
        queue = [nid]
        comp_nodes = []
        comp_edges = []
        seen_comp_edges = set()
        visited.add(nid)
        while queue:
            curr = queue.pop(0)
            comp_nodes.append(curr)
            for nbr, edge_obj in adj_undirected[curr]:
                ekey = (edge_obj["source"], edge_obj["target"], edge_obj["edge_type"])
                if ekey not in seen_comp_edges:
                    seen_comp_edges.add(ekey)
                    comp_edges.append(edge_obj)
                if nbr not in visited:
                    visited.add(nbr)
                    queue.append(nbr)
        if len(comp_nodes) >= 2:
            raw_components.append((comp_nodes, comp_edges))

    # Split overly large components (>18 nodes) into temporal sub-episodes
    # while keeping smaller components intact
    episodes = []
    for comp_nodes, comp_edges in raw_components:
        if len(comp_nodes) <= 18:
            episodes.append((comp_nodes, comp_edges))
        else:
            sorted_nids = sorted(comp_nodes, key=lambda x: nodes_by_id[x]["_ts"])
            chunk_size = 14
            for start in range(0, len(sorted_nids), chunk_size):
                sub_set = set(sorted_nids[start:start + chunk_size])
                sub_edges = [
                    e for e in comp_edges
                    if e["source"] in sub_set and e["target"] in sub_set
                ]
                if len(sub_set) >= 2 and sub_edges:
                    episodes.append((list(sub_set), sub_edges))

    # Score and rank storylines
    storylines = []
    for comp_nodes, comp_edges in episodes:
        node_objs = sorted(
            [nodes_by_id[nid] for nid in comp_nodes],
            key=lambda x: x["_ts"],
        )
        sources = sorted({n["source"] for n in node_objs})
        edge_types = {e["edge_type"] for e in comp_edges}
        salience_mean = sum(n["role_salience"] for n in node_objs) / len(node_objs)
        anomaly_hits = sum(1 for n in node_objs if n["anomaly_label"] == "Anomaly")
        cross_source_bonus = 0.22 if len(sources) >= 2 else 0.0
        causal_bonus = 0.18 if "CAUSAL_SEQUENCE" in edge_types else 0.0
        shadow_bonus = 0.15 if "SHADOW_DIVERGENCE" in edge_types else 0.0
        anomaly_bonus = min(0.20, 0.07 * anomaly_hits)

        storyline_score = round(
            min(
                1.0,
                0.42 * salience_mean
                + cross_source_bonus
                + causal_bonus
                + shadow_bonus
                + anomaly_bonus
                + min(0.12, 0.015 * len(comp_nodes)),
            ),
            4,
        )

        # Check whether identity can be verified across all nodes
        sids = {n["user_sid"] for n in node_objs if n["user_sid"]}
        identity_supported = len(sids) == 1 and all(n["user_sid"] for n in node_objs)

        multi_hop_edges = [e for e in comp_edges if e["edge_type"] == "CAUSAL_SEQUENCE"]
        hypotheses = _build_dual_hypotheses(node_objs, edge_types, multi_hop_edges)

        start_ts = node_objs[0]["_ts"]
        end_ts = node_objs[-1]["_ts"]
        span_minutes = round((end_ts - start_ts).total_seconds() / 60.0, 2)

        tactics = []
        for n in node_objs:
            if n["mitre_tactic"] not in tactics:
                tactics.append(n["mitre_tactic"])

        timeline_steps = []
        for idx_n, n in enumerate(node_objs):
            delta_sec = (
                round((n["_ts"] - node_objs[idx_n - 1]["_ts"]).total_seconds(), 1)
                if idx_n > 0
                else 0.0
            )
            linked_labels = [
                e["label"] for e in comp_edges
                if e["source"] == n["id"] or e["target"] == n["id"]
            ]
            match_reason = linked_labels[0] if linked_labels else f"+{delta_sec}s temporal window"
            timeline_steps.append({
                "step_index": idx_n + 1,
                "evidence_id": n["id"],
                "timestamp": n["timestamp"],
                "delta_seconds": delta_sec,
                "source": n["source"],
                "event_type": n["event_type"],
                "forensic_role": n["forensic_role"],
                "mitre_tactic": n["mitre_tactic"],
                "artifact_label": n["artifact_label"],
                "match_reason": match_reason,
                "pagerank": pagerank.get(n["id"], 0.0),
                "anomaly_label": n["anomaly_label"],
                "anomaly_score": round(n["anomaly_score"], 4),
            })

        storylines.append({
            "storyline_score": storyline_score,
            "storyline_title": hypotheses["storyline_title"],
            "investigative_hypothesis": hypotheses["investigative_hypothesis"],
            "benign_counter_hypothesis": hypotheses["benign_counter_hypothesis"],
            "verification_checklist": hypotheses["verification_checklist"],
            "node_count": len(node_objs),
            "edge_count": len(comp_edges),
            "sources": sources,
            "cross_source": len(sources) >= 2,
            "edge_types": sorted(edge_types),
            "tactics": tactics[:5],
            "anomaly_count": anomaly_hits,
            "start_time": start_ts.isoformat(),
            "end_time": end_ts.isoformat(),
            "span_minutes": span_minutes,
            "identity_verified": False,
            "identity_attribute_supported": identity_supported,
            "timeline_steps": timeline_steps,
            "edges": comp_edges,
        })

    storylines.sort(key=lambda s: (-s["storyline_score"], -s["node_count"]))
    storylines = storylines[:max_storylines]
    for idx, sl in enumerate(storylines, start=1):
        sl["storyline_id"] = f"NT-STORY-{idx:03d}"

    # Build compact visualization graph centered on top storylines
    vis_node_ids = []
    vis_set = set()
    for sl in storylines:
        for step in sl["timeline_steps"]:
            if step["evidence_id"] not in vis_set and len(vis_node_ids) < max_graph_nodes:
                vis_set.add(step["evidence_id"])
                vis_node_ids.append(step["evidence_id"])

    vis_nodes = []
    for nid in vis_node_ids:
        n = nodes_by_id[nid]
        vis_nodes.append({
            "id": nid,
            "label": f"{n['canonical_event_id']} · {n['artifact_label'][:26]}",
            "source": n["source"],
            "event_type": n["event_type"],
            "forensic_role": n["forensic_role"],
            "timestamp": n["timestamp"],
            "salience": round(n["role_salience"], 3),
            "pagerank": pagerank.get(nid, 0.0),
            "anomaly_label": n["anomaly_label"],
            "anomaly_score": round(n["anomaly_score"], 4),
        })

    vis_edges = [
        e for e in edges
        if e["source"] in vis_set and e["target"] in vis_set
    ]

    cross_bridge_count = sum(1 for e in edges if e["edge_type"] == "SEMANTIC_CROSS_BRIDGE")
    raw_pair_count = max(1, len(correlations))
    compression_ratio = round(
        len(correlations) / max(1, len(storylines)),
        2,
    ) if storylines else 0.0

    return {
        "storylines": storylines,
        "graph_nodes": vis_nodes,
        "graph_edges": vis_edges,
        "anti_forensic_indicators": anti_forensic,
        "graph_metrics": {
            "total_nodes": len(active_ids),
            "total_edges": len(edges),
            "storyline_count": len(storylines),
            "compression_ratio": compression_ratio,
            "cross_source_bridge_edges": cross_bridge_count,
            "shadow_divergence_edges": sum(1 for e in edges if e["edge_type"] == "SHADOW_DIVERGENCE"),
            "causal_sequence_edges": sum(1 for e in edges if e["edge_type"] == "CAUSAL_SEQUENCE"),
            "visualized_nodes": len(vis_nodes),
            "visualized_edges": len(vis_edges),
            "raw_correlation_count": raw_pair_count,
        },
    }
