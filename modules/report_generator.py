
from pathlib import Path
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether
)


# --------------------------------------------------
# NEXUSTRACE PDF INVESTIGATION REPORT GENERATOR
# --------------------------------------------------

DARK = colors.HexColor("#17231C")
GREEN = colors.HexColor("#527F60")
LIGHT_GREEN = colors.HexColor("#EAF2EC")
LIGHT_GREY = colors.HexColor("#F2F4F2")
MID_GREY = colors.HexColor("#66736A")
BORDER = colors.HexColor("#D8E0DA")


def _get_value(item, key, default="N/A"):
    """Safely retrieve a value from a dictionary or pandas row."""
    try:
        value = item.get(key, default)
        if value is None:
            return default

        if str(value).strip().lower() in ("", "nan", "none"):
            return default

        return value
    except Exception:
        return default


def _as_list(value):
    """Convert supported input data into a list of dictionaries."""
    if value is None:
        return []

    if hasattr(value, "to_dict"):
        try:
            return value.to_dict(orient="records")
        except TypeError:
            pass

    if isinstance(value, dict):
        return [value]

    try:
        return list(value)
    except TypeError:
        return []


def _safe_text(value):
    """Escape dynamic values before placing them in PDF paragraphs."""
    return escape(str(value))


def _make_table(data, widths=None):
    """Create consistently styled PDF tables."""
    table = Table(
        data,
        colWidths=widths,
        repeatRows=1,
        hAlign="LEFT"
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LEADING", (0, 0), (-1, -1), 11),
        ("BACKGROUND", (0, 1), (-1, -1), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))

    return table


def generate_investigation_report(
    output_path,
    records,
    correlations,
    incidents,
    anomalies,
    dataset_name="Uploaded Dataset",
    file_hash="Not supplied",
    model_info=None,
    storylines=None,
    anti_forensic_indicators=None,
    total_records=None
):
    """
    Generate a professional NexusTrace investigation PDF.

    Parameters:
        output_path: Destination PDF file path.
        records: Processed evidence records.
        correlations: Correlation candidate results.
        incidents: Reconstructed incident patterns.
        anomalies: Records flagged by anomaly detection.
        dataset_name: Uploaded dataset filename.
        file_hash: SHA-256 hash of the uploaded file.
        model_info: Optional anomaly model metadata.
        storylines: Optional provenance graph storylines.
        anti_forensic_indicators: Optional anti-forensic indicator list.

    Returns:
        Generated PDF file path.
    """

    records = _as_list(records)
    correlations = _as_list(correlations)
    incidents = _as_list(incidents)
    anomalies = _as_list(anomalies)
    storylines = _as_list(storylines)
    anti_forensic_indicators = _as_list(anti_forensic_indicators)
    record_count = int(total_records) if total_records is not None else len(records)

    model_info = model_info or {}

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    generated_at = datetime.now(timezone.utc).strftime(
        "%d %B %Y, %H:%M UTC"
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=25,
        leading=31,
        textColor=DARK,
        alignment=TA_LEFT,
        spaceAfter=8
    ))

    styles.add(ParagraphStyle(
        name="ReportSubtitle",
        parent=styles["Normal"],
        fontSize=11,
        leading=16,
        textColor=MID_GREY,
        spaceAfter=15
    ))

    styles.add(ParagraphStyle(
        name="SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=18,
        textColor=DARK,
        spaceBefore=15,
        spaceAfter=8
    ))

    if "Heading3" not in styles:
        styles.add(ParagraphStyle(
            name="Heading3",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=16,
            textColor=DARK,
            spaceBefore=10,
            spaceAfter=6
        ))

    styles.add(ParagraphStyle(
        name="ReportBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=14,
        textColor=DARK,
        spaceAfter=7
    ))

    styles.add(ParagraphStyle(
        name="SmallNote",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11,
        textColor=MID_GREY
    ))

    styles.add(ParagraphStyle(
        name="CardValue",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=17,
        textColor=GREEN,
        alignment=TA_CENTER
    ))

    styles.add(ParagraphStyle(
        name="CardLabel",
        parent=styles["Normal"],
        fontSize=8,
        textColor=MID_GREY,
        alignment=TA_CENTER
    ))

    story = []

    # --------------------------------------------------
    # PAGE HEADER / FOOTER
    # --------------------------------------------------

    def page_decoration(canvas, doc):
        canvas.saveState()

        page_width, page_height = A4

        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.6)
        canvas.line(
            18 * mm,
            page_height - 15 * mm,
            page_width - 18 * mm,
            page_height - 15 * mm
        )

        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(GREEN)
        canvas.drawString(
            18 * mm,
            page_height - 12 * mm,
            "NEXUSTRACE | FORENSIC INTELLIGENCE"
        )

        canvas.setStrokeColor(BORDER)
        canvas.line(
            18 * mm,
            14 * mm,
            page_width - 18 * mm,
            14 * mm
        )

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MID_GREY)
        canvas.drawString(
            18 * mm,
            9 * mm,
            "Confidential Investigation Report"
        )

        canvas.drawRightString(
            page_width - 18 * mm,
            9 * mm,
            f"Page {doc.page}"
        )

        canvas.restoreState()

    # --------------------------------------------------
    # COVER / REPORT INTRODUCTION
    # --------------------------------------------------

    story.append(Spacer(1, 18 * mm))

    story.append(Paragraph(
        "DIGITAL FORENSIC<br/>INVESTIGATION REPORT",
        styles["ReportTitle"]
    ))

    story.append(Paragraph(
        "Evidence Correlation, Incident Reconstruction "
        "and Machine-Learning Analysis",
        styles["ReportSubtitle"]
    ))

    story.append(Spacer(1, 8 * mm))

    metadata = [
        ["REPORT INFORMATION", "DETAILS"],
        ["Platform", "NexusTrace"],
        ["Dataset", _safe_text(dataset_name)],
        ["Generated", generated_at],
        ["Processing status", "Analysis completed"],
    ]

    story.append(_make_table(
        metadata,
        [55 * mm, 115 * mm]
    ))

    story.append(Spacer(1, 12 * mm))

    story.append(Paragraph(
        "1. INVESTIGATION OVERVIEW",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        "This report presents the computational findings generated "
        "by NexusTrace from the uploaded digital forensic dataset. "
        "The platform processes event records, identifies candidate "
        "cross-source relationships, reconstructs configured event "
        "sequences and flags unusual records using machine learning.",
        styles["ReportBody"]
    ))

    # --------------------------------------------------
    # SUMMARY STATISTICS
    # --------------------------------------------------

    story.append(Paragraph(
        "Analysis Summary",
        styles["Heading3"]
    ))

    summary = [
        [
            Paragraph(
                f"<b>{record_count}</b><br/><font size='8'>Evidence Records</font>",
                styles["CardValue"]
            ),
            Paragraph(
                f"<b>{len(correlations)}</b><br/><font size='8'>Correlations</font>",
                styles["CardValue"]
            ),
            Paragraph(
                f"<b>{len(incidents)}</b><br/><font size='8'>Incident Patterns</font>",
                styles["CardValue"]
            ),
            Paragraph(
                f"<b>{len(anomalies)}</b><br/><font size='8'>Anomalies</font>",
                styles["CardValue"]
            )
        ]
    ]

    summary_table = Table(
        summary,
        colWidths=[42.5 * mm] * 4,
        rowHeights=[25 * mm]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT_GREEN),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))

    story.append(summary_table)

    # --------------------------------------------------
    # DATASET INTEGRITY
    # --------------------------------------------------

    story.append(Paragraph(
        "2. DATASET AND INTEGRITY INFORMATION",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        "A SHA-256 digest can be used to check whether the uploaded "
        "file has changed since its hash was calculated. It supports "
        "integrity verification but does not independently establish "
        "the authenticity or origin of the dataset.",
        styles["ReportBody"]
    ))

    integrity_data = [
        ["Property", "Value"],
        ["Dataset filename", _safe_text(dataset_name)],
        ["Processed records", str(record_count)],
        ["SHA-256", Paragraph(_safe_text(file_hash), styles["SmallNote"])],
    ]

    story.append(_make_table(
        integrity_data,
        [48 * mm, 122 * mm]
    ))

    # --------------------------------------------------
    # CORRELATION FINDINGS
    # --------------------------------------------------

    story.append(Paragraph(
        "3. CROSS-SOURCE CORRELATION FINDINGS",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        f"NexusTrace generated {len(correlations)} candidate "
        "relationships between records from different evidence "
        "sources. The engine uses timestamp proximity and checks "
        "available shared entity values.",
        styles["ReportBody"]
    ))

    story.append(Paragraph(
        "<b>Important:</b> Temporal proximity does not establish "
        "identity, causation or direct interaction between events. "
        "Candidates must be reviewed against the original records.",
        styles["ReportBody"]
    ))

    correlation_rows = [[
        "Candidate",
        "Sources",
        "Time Difference",
        "Matching Entities",
        "Status"
    ]]

    for item in correlations[:30]:
        sources = _get_value(item, "sources", [])
        if isinstance(sources, list):
            sources = " / ".join(map(str, sources))

        entities = _get_value(item, "matched_entities", {})
        if isinstance(entities, dict):
            entities = ", ".join(entities.keys()) or "None"

        correlation_rows.append([
            _safe_text(_get_value(item, "cluster_id")),
            Paragraph(_safe_text(sources), styles["SmallNote"]),
            _safe_text(
                str(_get_value(item, "time_difference_minutes")) + " min"
            ),
            Paragraph(_safe_text(entities), styles["SmallNote"]),
            Paragraph(_safe_text(_get_value(item, "status")), styles["SmallNote"])
        ])

    if len(correlation_rows) == 1:
        correlation_rows.append([
            "No candidates", "-", "-", "-", "-"
        ])

    story.append(_make_table(
        correlation_rows,
        [27 * mm, 39 * mm, 28 * mm, 38 * mm, 38 * mm]
    ))

    if len(correlations) > 30:
        story.append(Paragraph(
            f"Showing 30 of {len(correlations)} candidates. "
            "The remaining candidates are not included in this summary table.",
            styles["SmallNote"]
        ))

    # --------------------------------------------------
    # INCIDENT RECONSTRUCTION
    # --------------------------------------------------

    story.append(Paragraph(
        "4. INCIDENT RECONSTRUCTION",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        f"The reconstruction engine identified {len(incidents)} "
        "occurrences of configured event sequences within the "
        "specified time window.",
        styles["ReportBody"]
    ))

    verified_count = sum(
        bool(_get_value(item, "identity_verified", False))
        for item in incidents
    )

    incident_rows = [[
        "Pattern",
        "Event Sequence",
        "Time Difference",
        "Identity",
        "Status"
    ]]

    for item in incidents[:30]:
        sequence = _get_value(item, "event_sequence", [])
        if isinstance(sequence, list):
            sequence = " → ".join(map(str, sequence))

        incident_rows.append([
            Paragraph(_safe_text(_get_value(item, "incident_type")), styles["SmallNote"]),
            Paragraph(_safe_text(sequence), styles["SmallNote"]),
            _safe_text(
                str(_get_value(item, "time_difference_minutes")) + " min"
            ),
            (
                "Verified"
                if _get_value(item, "identity_verified", False)
                else "Not verified"
            ),
            Paragraph(_safe_text(
                _get_value(item, "investigation_status")
            ), styles["SmallNote"])
        ])

    if len(incident_rows) == 1:
        incident_rows.append([
            "No patterns", "-", "-", "-", "-"
        ])

    story.append(_make_table(
        incident_rows,
        [39 * mm, 51 * mm, 25 * mm, 25 * mm, 30 * mm]
    ))

    story.append(Spacer(1, 5 * mm))

    story.append(Paragraph(
        f"Identity-verified patterns: {verified_count}. "
        f"Patterns without verified identity: "
        f"{len(incidents) - verified_count}.",
        styles["ReportBody"]
    ))

    # --------------------------------------------------
    # ANOMALY DETECTION
    # --------------------------------------------------

    story.append(Paragraph(
        "5. MACHINE-LEARNING ANOMALY ANALYSIS",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        f"The anomaly detection component flagged {len(anomalies)} "
        "records for further examination. These records were identified "
        "as unusual by the configured machine-learning model.",
        styles["ReportBody"]
    ))

    story.append(Paragraph(
        "An anomaly score indicates relative unusualness under the "
        "model. It is not a probability of malicious activity and "
        "should not be interpreted as proof of an attack.",
        styles["ReportBody"]
    ))

    anomaly_rows = [[
        "Evidence ID",
        "Event Type",
        "Score",
        "XAI Explanation"
    ]]

    for item in anomalies[:30]:
        rationale = _get_value(item, "explanation_summary", _get_value(item, "anomaly_label"))
        anomaly_rows.append([
            Paragraph(_safe_text(_get_value(item, "evidence_id")), styles["SmallNote"]),
            Paragraph(_safe_text(_get_value(item, "event_type")), styles["SmallNote"]),
            _safe_text(_get_value(item, "anomaly_score")),
            Paragraph(_safe_text(rationale), styles["SmallNote"])
        ])

    if len(anomaly_rows) == 1:
        anomaly_rows.append([
            "No anomaly records", "-", "-", "-"
        ])

    story.append(_make_table(
        anomaly_rows,
        [36 * mm, 38 * mm, 18 * mm, 78 * mm]
    ))

    if model_info:
        story.append(Spacer(1, 5 * mm))

        story.append(Paragraph(
            "<b>Model information</b>",
            styles["ReportBody"]
        ))

        model_rows = [["Parameter", "Value"]]

        for key in [
            "name",
            "model_name",
            "version",
            "model_version",
            "learning_type",
            "records",
            "records_analyzed",
            "contamination",
            "n_estimators",
            "lof_neighbors",
            "random_state",
            "features"
        ]:
            if key in model_info:
                model_rows.append([
                    _safe_text(key.replace("_", " ").title()),
                    Paragraph(_safe_text(model_info[key]), styles["SmallNote"])
                ])

        if len(model_rows) > 1:
            story.append(_make_table(
                model_rows,
                [55 * mm, 115 * mm]
            ))

    # --------------------------------------------------
    # PROVENANCE GRAPH STORYLINES & DUAL HYPOTHESES
    # --------------------------------------------------

    if storylines or anti_forensic_indicators:
        story.append(Paragraph(
            "5B. PROVENANCE STORYLINES & DUAL-HYPOTHESIS REASONING",
            styles["SectionHeading"]
        ))

        if anti_forensic_indicators:
            story.append(Paragraph(
                f"Detected {len(anti_forensic_indicators)} anti-forensic or volume-divergence signal(s) "
                "(clock changes, unallocated NTFS entries, or live vs. shadow-copy pairings).",
                styles["ReportBody"]
            ))

        storyline_rows = [[
            "Storyline ID",
            "Title & Sources",
            "Score",
            "Investigative vs. Benign Hypothesis"
        ]]

        for sl in storylines[:12]:
            hyp_text = (
                f"<b>Hypothesis:</b> {_safe_text(_get_value(sl, 'investigative_hypothesis'))}<br/>"
                f"<b>Benign Alt:</b> {_safe_text(_get_value(sl, 'benign_counter_hypothesis'))}"
            )
            title_text = (
                f"<b>{_safe_text(_get_value(sl, 'storyline_title'))}</b><br/>"
                f"Nodes: {_safe_text(_get_value(sl, 'node_count'))} | "
                f"Sources: {_safe_text(', '.join(_get_value(sl, 'sources', [])))}"
            )
            storyline_rows.append([
                _safe_text(_get_value(sl, "storyline_id")),
                Paragraph(title_text, styles["SmallNote"]),
                _safe_text(_get_value(sl, "storyline_score")),
                Paragraph(hyp_text, styles["SmallNote"])
            ])

        if len(storyline_rows) > 1:
            story.append(_make_table(
                storyline_rows,
                [26 * mm, 48 * mm, 16 * mm, 80 * mm]
            ))

    # --------------------------------------------------
    # METHODOLOGY AND LIMITATIONS
    # --------------------------------------------------

    story.append(Paragraph(
        "6. METHODOLOGY AND LIMITATIONS",
        styles["SectionHeading"]
    ))

    limitations = [
        "The correlation engine identifies candidate relationships "
        "using configured temporal windows and available entity context.",

        "The incident reconstruction engine searches for predefined "
        "event sequences rather than proving that an incident occurred.",

        "Identity verification requires matching, non-empty User SID "
        "values in both events.",

        "The anomaly detection model identifies statistical unusualness "
        "and does not independently classify malicious intent.",

        "Findings depend on the completeness, accuracy and context of "
        "the uploaded dataset.",

        "All generated findings require investigator review and "
        "independent validation."
    ]

    for point in limitations:
        story.append(Paragraph(
            "• " + _safe_text(point),
            styles["ReportBody"]
        ))

    # --------------------------------------------------
    # CONCLUSION
    # --------------------------------------------------

    story.append(Paragraph(
        "7. INVESTIGATION CONCLUSION",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        "NexusTrace successfully processed the supplied dataset and "
        "generated evidence records, candidate correlations, configured "
        "incident patterns and machine-learning anomaly candidates. "
        "The combined analysis provides an organized starting point "
        "for digital forensic examination.",
        styles["ReportBody"]
    ))

    story.append(Paragraph(
        "The generated results are investigative leads rather than "
        "final forensic conclusions. Further validation using original "
        "evidence, relevant metadata and investigator expertise is "
        "necessary before drawing conclusions.",
        styles["ReportBody"]
    ))

    story.append(Spacer(1, 10 * mm))

    closing = Table(
        [[
            Paragraph(
                "<b>NEXUSTRACE</b><br/>"
                "Digital Forensic Intelligence Platform<br/>"
                "<font size='8'>End of Investigation Report</font>",
                styles["ReportBody"]
            )
        ]],
        colWidths=[170 * mm]
    )

    closing.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT_GREEN),
        ("BOX", (0, 0), (-1, -1), 0.7, BORDER),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
    ]))

    story.append(closing)

    # --------------------------------------------------
    # GENERATE PDF
    # --------------------------------------------------

    document = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=22 * mm,
        bottomMargin=22 * mm,
        title="NexusTrace Investigation Report",
        author="NexusTrace",
        subject="Digital Forensic Investigation"
    )

    document.build(
        story,
        onFirstPage=page_decoration,
        onLaterPages=page_decoration
    )

    return str(output_path)
