import io
import json
import math
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from werkzeug.utils import secure_filename

from modules.ai_forensic_copilot import (
    answer_copilot_query,
    compute_semantic_clusters,
    compute_sequence_transition_surprises,
    generate_ai_investigation_brief,
)
from modules.anomaly_detection import detect_anomalies
from modules.braid_compressor import compress_causal_braids_mdl
from modules.causal_hawkes import compute_asymmetric_hawkes_links
from modules.conformal_calibrator import calibrate_anomaly_dataframe
from modules.correlation_engine import correlate_events
from modules.evidence_engine import process_evidence
from modules.forensic_ontology import enrich_dataframe_with_ontology
from modules.incident_reconstruction import (
    reconstruct_incidents,
    reconstruct_multi_hop_chains,
)
from modules.provenance_graph import build_forensic_provenance_graph
from modules.report_generator import generate_investigation_report


BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = BASE_DIR / "data" / "raw" / "uploads"
CASES_FOLDER = BASE_DIR / "reports" / "cases"
SAMPLE_DATASET_PATH = UPLOAD_FOLDER / "NexusTrace_NIST_demo_sample.csv"
TEACHER_DEMO_PATH = UPLOAD_FOLDER / "NexusTrace_Teacher_Demo_Case.csv"
ALLOWED_EXTENSIONS = {"csv", "json", "pdf"}

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
)
app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024

UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
CASES_FOLDER.mkdir(parents=True, exist_ok=True)


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def _list_recent_cases(limit=5):
    cases = []
    if not CASES_FOLDER.is_dir():
        return cases
    json_files = sorted(
        CASES_FOLDER.glob("*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for path in json_files[:limit]:
        if not re.fullmatch(r"[a-f0-9]{16}", path.stem):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            cases.append({
                "case_id": data.get("case_id", path.stem),
                "dataset_name": data.get("dataset_name", "Dataset"),
                "total_records": data.get("total_records", 0),
                "storyline_count": len(data.get("storylines", [])),
                "anomaly_count": len(data.get("anomalies", [])),
                "created_at": data.get("created_at", ""),
            })
        except Exception:
            continue
    return cases


def _load_case(case_id):
    if not re.fullmatch(r"[a-f0-9]{16}", case_id or ""):
        return None
    case_path = CASES_FOLDER / f"{case_id}.json"
    if not case_path.is_file():
        return None
    return json.loads(case_path.read_text(encoding="utf-8"))


def _classify_severity(score, label, salience):
    if score >= 0.72 or (label == "Anomaly" and salience >= 0.85):
        return "Critical"
    if label == "Anomaly" or score >= 0.48 or salience >= 0.75:
        return "Suspicious"
    return "Normal"


def _sanitize_json(obj):
    """Recursively convert NaN/Inf/pd.NA/numpy/Timestamp values into strict RFC-8259 JSON types."""
    if obj is None or obj is pd.NA or obj is pd.NaT:
        return None
    if isinstance(obj, bool):
        return obj
    if isinstance(obj, (int, np.integer)):
        return int(obj)
    if isinstance(obj, (float, np.floating)):
        val = float(obj)
        return val if math.isfinite(val) else None
    if isinstance(obj, (pd.Timestamp, datetime)):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): _sanitize_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_sanitize_json(v) for v in obj]
    try:
        if pd.isna(obj):
            return None
    except (TypeError, ValueError):
        pass
    return obj


def _run_full_pipeline(file_path, dataset_name, append_case_data=None):
    """Execute the full NexusTrace-X analytical, AI & provenance pipeline on CSV/JSON/PDF."""
    full_df = process_evidence(str(file_path))

    if full_df.empty:
        return None

    # Merge with previous case records when appending subsequent uploads
    if append_case_data and append_case_data.get("records_preview"):
        prev_raw = pd.DataFrame(append_case_data["records_preview"])
        keep_cols = [
            c for c in [
                "timestamp", "source", "event_type", "description", "evidence_id",
                "filename", "user_sid", "execution_process_id", "original_event_id",
            ]
            if c in prev_raw.columns
        ]
        prev_df = prev_raw[keep_cols].copy()
        if not prev_df.empty and "timestamp" in prev_df.columns:
            prev_df["timestamp"] = pd.to_datetime(
                prev_df["timestamp"], format="mixed", errors="coerce", utc=True
            )
            prev_df = prev_df.dropna(subset=["timestamp"])
            # Prevent evidence_id collisions across appended datasets
            existing_ids = set(prev_df["evidence_id"].astype(str))
            new_ids = full_df["evidence_id"].astype(str)
            dup_mask = new_ids.isin(existing_ids)
            if dup_mask.any():
                full_df.loc[dup_mask, "evidence_id"] = [
                    f"{eid}-{uuid.uuid4().hex[:6]}"
                    for eid in new_ids[dup_mask]
                ]
            full_df = pd.concat([prev_df, full_df], ignore_index=True, sort=False)
            full_df["timestamp"] = pd.to_datetime(
                full_df["timestamp"], format="mixed", errors="coerce", utc=True
            )
            full_df = full_df.dropna(subset=["timestamp"]).copy()
            for txt_col in ("source", "event_type", "description", "evidence_id"):
                if txt_col in full_df.columns:
                    full_df[txt_col] = full_df[txt_col].fillna("").astype(str)
            prev_name = append_case_data.get("dataset_name", "Previous")
            if dataset_name not in prev_name:
                dataset_name = f"{prev_name} + {dataset_name}"

    total_records_count = len(full_df)
    file_hash = str(full_df["source_file_hash"].dropna().iloc[-1]) if "source_file_hash" in full_df.columns and full_df["source_file_hash"].notna().any() else "merged"

    # Cap deep pairwise/graph analysis at 5,000 chronological records for snappy interactive UI
    if len(full_df) > 5000:
        evidence_df = full_df.sort_values("timestamp", kind="stable").head(5000).reset_index(drop=True)
    else:
        evidence_df = full_df

    correlations = correlate_events(evidence_df)
    hawkes_causal = compute_asymmetric_hawkes_links(evidence_df)

    pairwise_incidents = reconstruct_incidents(evidence_df)
    multi_hop_incidents = reconstruct_multi_hop_chains(evidence_df)
    incidents = multi_hop_incidents + pairwise_incidents

    anomalies = []
    anomaly_df = None
    model_info = {}
    conformal_info = {}
    timeline_profile = []

    ml_message = (
        "At least 20 valid evidence records are required "
        "for contextual anomaly detection."
    )

    if len(evidence_df) >= 20:
        anomaly_df = detect_anomalies(evidence_df)
        model_info = anomaly_df.attrs.get("model_info", {})
        conformal_info = anomaly_df.attrs.get("conformal_info", {})
        timeline_profile = model_info.get("timeline_profile", [])

        anomalies = anomaly_df[
            anomaly_df["anomaly_label"] == "Anomaly"
        ].to_dict(orient="records")

        ml_message = (
            f"{model_info.get('model_name', 'Contextual Ensemble')} completed "
            f"with Split-Conformal p-value calibration."
        )

    provenance = build_forensic_provenance_graph(
        evidence_df=evidence_df,
        correlations=correlations,
        incidents=incidents,
        anomaly_df=anomaly_df,
    )

    mdl_result = compress_causal_braids_mdl(
        evidence_df=evidence_df,
        causal_links=hawkes_causal["causal_links"],
        incidents=incidents,
        anomaly_df=anomaly_df,
        file_hash=file_hash,
    )

    markov_analysis = compute_sequence_transition_surprises(evidence_df)
    semantic_analysis = compute_semantic_clusters(evidence_df)
    ai_brief = generate_ai_investigation_brief(
        records_count=len(evidence_df),
        storylines=provenance["storylines"],
        anomalies=anomalies,
        anti_forensic_indicators=provenance["anti_forensic_indicators"],
        markov_result=markov_analysis,
        semantic_result=semantic_analysis,
    )

    # Build enriched chronological records list for interactive SPA filtering & threshold slider
    base_enriched = (
        anomaly_df.copy()
        if anomaly_df is not None
        else enrich_dataframe_with_ontology(evidence_df)
    )
    if "anomaly_score" not in base_enriched.columns:
        base_enriched["anomaly_score"] = base_enriched["role_salience"]
        base_enriched["anomaly_label"] = "Normal"
        base_enriched["top_drivers"] = [[] for _ in range(len(base_enriched))]
        base_enriched["explanation_summary"] = "Rule-based ontology profile."
        base_enriched["counterfactual_hint"] = ""
        base_enriched = calibrate_anomaly_dataframe(base_enriched, score_col="anomaly_score", alpha=0.05)
        conformal_info = base_enriched.attrs.get("conformal_info", conformal_info)

    lift_map = hawkes_causal.get("per_event_lift", {})
    base_enriched["delta_lambda"] = (
        base_enriched["evidence_id"].astype(str).map(lambda x: float(lift_map.get(x, 0.0)))
    )

    base_enriched["_ts_sort"] = base_enriched["timestamp"]
    base_enriched = base_enriched.sort_values("_ts_sort", kind="stable").drop(columns=["_ts_sort"])

    # Compute source & category distribution counts across all records
    source_counts = {
        str(k): int(v)
        for k, v in base_enriched["source"].astype(str).value_counts().items()
    }
    role_counts = {
        str(k): int(v)
        for k, v in base_enriched["forensic_role"].astype(str).value_counts().head(8).items()
    }

    records_enriched = []
    phase_space_points = []
    for idx_r, row in enumerate(base_enriched.head(1200).to_dict(orient="records")):
        score = float(row.get("anomaly_score", 0.0) or 0.0)
        salience = float(row.get("role_salience", 0.35) or 0.35)
        label = str(row.get("anomaly_label", "Normal"))
        severity = _classify_severity(score, label, salience)
        delta_lam = float(row.get("delta_lambda", 0.0) or 0.0)
        conf_p = float(row.get("conformal_p_value", 1.0) or 1.0)
        nonconf = float(row.get("nonconformity_score", 1.0 - conf_p) or 0.0)
        user_sid_str = str(row.get("user_sid", "") or "").strip()
        rec_obj = {
            "evidence_id": str(row.get("evidence_id", "")),
            "timestamp": str(row.get("timestamp", "")),
            "source": str(row.get("source", "")),
            "event_type": str(row.get("event_type", "")),
            "description": str(row.get("description", "") or ""),
            "forensic_role": str(row.get("forensic_role", "GENERAL_SYSTEM_EVENT")),
            "mitre_tactic": str(row.get("mitre_tactic", "Telemetry")),
            "role_salience": round(salience, 3),
            "anomaly_score": round(score, 4),
            "anomaly_label": label,
            "severity": severity,
            "delta_lambda": round(delta_lam, 4),
            "conformal_p_value": round(conf_p, 5),
            "nonconformity_score": round(nonconf, 5),
            "conformal_alert": bool(row.get("conformal_alert", False)),
            "sid_present": bool(user_sid_str),
            "filename": str(row.get("filename", "") or ""),
            "user_sid": user_sid_str,
            "execution_process_id": str(row.get("execution_process_id", "") or ""),
            "top_drivers": row.get("top_drivers") or [],
            "explanation_summary": str(row.get("explanation_summary", "") or ""),
            "counterfactual_hint": str(row.get("counterfactual_hint", "") or ""),
        }
        phase_space_points.append({
            "evidence_id": rec_obj["evidence_id"],
            "timestamp": rec_obj["timestamp"],
            "source": rec_obj["source"],
            "event_type": rec_obj["event_type"],
            "forensic_role": rec_obj["forensic_role"],
            "anomaly_score": rec_obj["anomaly_score"],
            "delta_lambda": rec_obj["delta_lambda"],
            "conformal_p_value": rec_obj["conformal_p_value"],
            "nonconformity_score": rec_obj["nonconformity_score"],
            "severity": rec_obj["severity"],
            "sid_present": rec_obj["sid_present"],
        })
        if idx_r < 500:
            records_enriched.append(rec_obj)

    case_id = uuid.uuid4().hex[:16]
    case_payload = {
        "case_id": case_id,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "dataset_name": dataset_name,
        "file_hash": file_hash,
        "total_records": total_records_count,
        "normalized_events": len(base_enriched),
        "source_counts": source_counts,
        "role_counts": role_counts,
        "correlations": correlations,
        "causal_links": hawkes_causal["causal_links"],
        "causal_summary": hawkes_causal["summary"],
        "mdl_braids": mdl_result["braids"],
        "mdl_metrics": mdl_result["mdl_metrics"],
        "conformal_info": conformal_info,
        "phase_space_points": phase_space_points,
        "incidents": incidents,
        "anomalies": anomalies,
        "ml_available": len(evidence_df) >= 20,
        "ml_message": ml_message,
        "model_info": model_info,
        "storylines": provenance["storylines"],
        "graph_nodes": provenance["graph_nodes"],
        "graph_edges": provenance["graph_edges"],
        "anti_forensic_indicators": provenance["anti_forensic_indicators"],
        "graph_metrics": provenance["graph_metrics"],
        "timeline_profile": timeline_profile,
        "markov_analysis": markov_analysis,
        "semantic_analysis": semantic_analysis,
        "ai_brief": ai_brief,
        "records_preview": records_enriched,
    }

    case_payload = _sanitize_json(case_payload)

    case_json_path = CASES_FOLDER / f"{case_id}.json"
    case_json_path.write_text(
        json.dumps(case_payload, allow_nan=False, indent=2),
        encoding="utf-8",
    )

    return case_payload


def _get_or_bootstrap_case():
    recent = _list_recent_cases(limit=1)
    if recent:
        loaded = _load_case(recent[0]["case_id"])
        if (
            loaded
            and isinstance(loaded.get("total_records"), int)
            and loaded["total_records"] > 0
            and loaded.get("records_preview")
            and "severity" in loaded["records_preview"][0]
            and "mdl_braids" in loaded
            and "phase_space_points" in loaded
        ):
            try:
                json.dumps(loaded, allow_nan=False)
                return loaded
            except ValueError:
                pass
    if SAMPLE_DATASET_PATH.is_file():
        return _run_full_pipeline(SAMPLE_DATASET_PATH, "NexusTrace_NIST_demo_sample.csv")
    return None


@app.route("/")
def home():
    case_data = _get_or_bootstrap_case()
    return render_template(
        "dashboard.html",
        initial_case=case_data,
        sample_available=SAMPLE_DATASET_PATH.is_file(),
        recent_cases=_list_recent_cases(limit=5),
    )


@app.route("/api/case/<case_id>")
def api_get_case(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        return jsonify({"error": "Case not found."}), 404
    return jsonify(case_data)


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    uploaded_file = request.files.get("evidence_file")
    if not uploaded_file or uploaded_file.filename == "":
        return jsonify({"error": "Please select a CSV, JSON, or PDF evidence file."}), 400
    if not allowed_file(uploaded_file.filename):
        ext = uploaded_file.filename.rsplit(".", 1)[-1].lower() if "." in uploaded_file.filename else "unknown"
        return jsonify({"error": f"Unsupported file type '.{ext}'. Please upload a .csv, .json, or .pdf file."}), 400

    safe_name = secure_filename(uploaded_file.filename)
    unique_name = f"{uuid.uuid4().hex}_{safe_name}"
    file_path = UPLOAD_FOLDER / unique_name

    append_case_id = (request.form.get("append_case_id") or "").strip()
    append_case_data = _load_case(append_case_id) if append_case_id else None

    try:
        uploaded_file.save(str(file_path))
        case_payload = _run_full_pipeline(file_path, safe_name, append_case_data=append_case_data)
        if case_payload is None:
            return jsonify({"error": "No valid records could be extracted from that file."}), 400
        return jsonify(case_payload)
    except Exception as error:
        return jsonify({"error": f"Analysis failed: {error}"}), 400
    finally:
        # Remove temporary upload file to prevent duplicate clutter
        if file_path.is_file() and file_path not in (SAMPLE_DATASET_PATH, TEACHER_DEMO_PATH):
            try:
                file_path.unlink()
            except OSError:
                pass


@app.route("/api/analyze-sample", methods=["POST"])
def api_analyze_sample():
    if not SAMPLE_DATASET_PATH.is_file():
        return jsonify({"error": "Built-in NIST demo sample not found."}), 404
    try:
        case_payload = _run_full_pipeline(
            SAMPLE_DATASET_PATH,
            "NexusTrace_NIST_demo_sample.csv",
        )
        return jsonify(case_payload)
    except Exception as error:
        return jsonify({"error": f"Sample analysis failed: {error}"}), 500


@app.route("/api/analyze-teacher-demo", methods=["POST"])
def api_analyze_teacher_demo():
    if not TEACHER_DEMO_PATH.is_file():
        return jsonify({"error": "Teacher demo dataset not found."}), 404
    try:
        case_payload = _run_full_pipeline(
            TEACHER_DEMO_PATH,
            "NexusTrace_Teacher_Demo_Case.csv",
        )
        return jsonify(case_payload)
    except Exception as error:
        return jsonify({"error": f"Teacher demo analysis failed: {error}"}), 500


@app.route("/analyze", methods=["POST"])
def analyze():
    uploaded_file = request.files.get("evidence_file")
    if not uploaded_file or uploaded_file.filename == "":
        return redirect(url_for("home"))
    if not allowed_file(uploaded_file.filename):
        return redirect(url_for("home"))
    safe_name = secure_filename(uploaded_file.filename)
    unique_name = f"{uuid.uuid4().hex}_{safe_name}"
    file_path = UPLOAD_FOLDER / unique_name
    uploaded_file.save(str(file_path))
    case_payload = _run_full_pipeline(file_path, safe_name)
    if case_payload is None:
        return redirect(url_for("home"))
    return redirect(url_for("case_overview", case_id=case_payload["case_id"]), code=303)


@app.route("/analyze-sample", methods=["POST"])
def analyze_sample():
    if not SAMPLE_DATASET_PATH.is_file():
        return redirect(url_for("home"))
    case_payload = _run_full_pipeline(
        SAMPLE_DATASET_PATH,
        "NexusTrace_NIST_demo_sample.csv",
    )
    return redirect(url_for("case_overview", case_id=case_payload["case_id"]), code=303)


@app.route("/case/<case_id>")
def case_overview(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        abort(404)
    return render_template(
        "dashboard.html",
        initial_case=case_data,
        initial_section="overview",
        sample_available=SAMPLE_DATASET_PATH.is_file(),
        recent_cases=_list_recent_cases(limit=5),
    )


@app.route("/case/<case_id>/graph")
def case_graph(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        abort(404)
    return render_template(
        "dashboard.html",
        initial_case=case_data,
        initial_section="analytics",
        sample_available=SAMPLE_DATASET_PATH.is_file(),
        recent_cases=_list_recent_cases(limit=5),
    )


@app.route("/case/<case_id>/ai-xai")
def case_ai_xai(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        abort(404)
    return render_template(
        "dashboard.html",
        initial_case=case_data,
        initial_section="anomalies",
        sample_available=SAMPLE_DATASET_PATH.is_file(),
        recent_cases=_list_recent_cases(limit=5),
    )


@app.route("/case/<case_id>/correlations")
def case_correlations(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        abort(404)
    return render_template(
        "dashboard.html",
        initial_case=case_data,
        initial_section="analytics",
        sample_available=SAMPLE_DATASET_PATH.is_file(),
        recent_cases=_list_recent_cases(limit=5),
    )


@app.route("/case/<case_id>/evidence")
def case_evidence(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        abort(404)
    return render_template(
        "dashboard.html",
        initial_case=case_data,
        initial_section="records",
        sample_available=SAMPLE_DATASET_PATH.is_file(),
        recent_cases=_list_recent_cases(limit=5),
    )


@app.route("/api/ai-copilot", methods=["POST"])
def api_ai_copilot():
    data = request.get_json(silent=True) or {}
    case_id = data.get("case_id", "")
    query = data.get("query", "")
    case_data = _load_case(case_id)
    if case_data is None:
        return jsonify({"error": "Case not found or invalid case ID."}), 404
    response_text = answer_copilot_query(case_data, query)
    return jsonify({"answer": response_text})


def _build_pdf_bytes(case_data, case_id):
    pdf_path = CASES_FOLDER / f"NexusTrace_Report_{case_id}.pdf"
    generate_investigation_report(
        output_path=str(pdf_path),
        records=case_data.get("records_preview", []),
        correlations=case_data.get("correlations", []),
        incidents=case_data.get("incidents", []),
        anomalies=case_data.get("anomalies", []),
        dataset_name=case_data.get("dataset_name", "Uploaded Dataset"),
        file_hash=case_data.get("file_hash", "Not supplied"),
        model_info=case_data.get("model_info", {}),
        storylines=case_data.get("storylines", []),
        anti_forensic_indicators=case_data.get("anti_forensic_indicators", []),
        total_records=case_data.get("total_records"),
    )
    return pdf_path.read_bytes()


@app.route("/export/report/<case_id>")
def export_report(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        return jsonify({"error": "Case not found or invalid case ID."}), 404

    pdf_bytes = _build_pdf_bytes(case_data, case_id)
    resp = send_file(
        io.BytesIO(pdf_bytes),
        as_attachment=True,
        download_name=f"NexusTrace_Report_{case_id}.pdf",
        mimetype="application/pdf",
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.route("/export/report/<case_id>/view")
def view_report(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        return jsonify({"error": "Case not found or invalid case ID."}), 404

    pdf_bytes = _build_pdf_bytes(case_data, case_id)
    resp = send_file(
        io.BytesIO(pdf_bytes),
        as_attachment=False,
        download_name=f"NexusTrace_Report_{case_id}.pdf",
        mimetype="application/pdf",
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.route("/export/json/<case_id>")
def export_json(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        return jsonify({"error": "Case not found or invalid case ID."}), 404

    json_bytes = (CASES_FOLDER / f"{case_id}.json").read_bytes()
    return send_file(
        io.BytesIO(json_bytes),
        as_attachment=True,
        download_name=f"NexusTrace_Provenance_{case_id}.json",
        mimetype="application/json",
    )


@app.route("/health")
def health():
    return {
        "status": "ok",
        "application": "NexusTrace-X",
        "version": "4.0-cyber-spa",
    }


@app.errorhandler(404)
def not_found(error):
    return redirect(url_for("home"))


@app.errorhandler(413)
def file_too_large(error):
    return jsonify({"error": "File exceeds 100 MB upload limit."}), 413


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        threaded=True,
    )
