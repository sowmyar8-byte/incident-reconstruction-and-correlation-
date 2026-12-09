import hashlib
import json
import re
import uuid
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd


REQUIRED_COLUMNS = [
    "timestamp",
    "source",
    "event_type",
    "description",
]

COLUMN_ALIASES = {
    "timestamp": ["timestamp", "datetime", "time_created", "TimeCreated", "date", "time", "created_at"],
    "source": ["source", "source_name", "channel", "provider", "log_source", "origin"],
    "event_type": ["event_type", "event", "action", "activity", "original_event_id", "event_id", "EventID"],
    "description": ["description", "message", "details", "summary", "filename", "file_path", "name"],
}

_TS_REGEX = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_WIN_ID_REGEX = re.compile(r"\b(4616|4624|4625|4634|4648|4672|4720|4722|4724|4728|4732|4733|4738|7036)\b")


def calculate_file_hash(file_path):
    """Calculate the SHA-256 hash of the uploaded evidence file."""
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def _unescape_pdf_text(raw_bytes):
    """Decode PDF literal string escape sequences into clean UTF-8/latin1 text."""
    text = raw_bytes.decode("latin1", errors="ignore")
    text = (
        text.replace(r"\(", "(")
        .replace(r"\)", ")")
        .replace(r"\\", "\\")
        .replace(r"\n", " ")
        .replace(r"\r", " ")
        .replace(r"\t", " ")
    )
    text = re.sub(r"\\([0-7]{1,3})", lambda m: chr(int(m.group(1), 8)), text)
    return re.sub(r"\s+", " ", text).strip()


def _extract_pdf_lines(file_path, max_lines=5000):
    """
    Pure-Python PDF text extractor supporting FlateDecode streams, literal
    PDF text operators (Tj / TJ), and ASCII fallback without external packages.
    """
    raw = Path(file_path).read_bytes()
    chunks = []

    # 1. Decompress FlateDecode / content streams
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.DOTALL):
        stream_data = match.group(1)
        decoded = None
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                decoded = zlib.decompress(stream_data, wbits)
                break
            except Exception:
                continue
        if decoded is None:
            decoded = stream_data

        # Extract text inside (...) Tj and [...] TJ arrays
        literals = re.findall(rb"\((?:\\.|[^\\()])*\)", decoded)
        if literals:
            line_buf = []
            for lit in literals:
                piece = _unescape_pdf_text(lit[1:-1])
                if piece:
                    line_buf.append(piece)
                if len(line_buf) >= 12 or piece.endswith((".", ":", "|")):
                    joined = " ".join(line_buf).strip()
                    if len(joined) >= 4:
                        chunks.append(joined)
                    line_buf = []
                if len(chunks) >= max_lines:
                    break
            if line_buf and len(chunks) < max_lines:
                joined = " ".join(line_buf).strip()
                if len(joined) >= 4:
                    chunks.append(joined)
        if len(chunks) >= max_lines:
            break

    # 2. Fallback: extract printable ASCII lines if no PDF text streams matched
    if not chunks:
        ascii_lines = re.findall(rb"[ -~]{12,}", raw)
        for b_line in ascii_lines:
            s = b_line.decode("ascii", errors="ignore").strip()
            if s.startswith(("%PDF", "obj", "endobj", "xref", "trailer", "/Type", "/Font", "<<")):
                continue
            chunks.append(s)
            if len(chunks) >= max_lines:
                break

    # 3. Last resort: record PDF page/object count so valid PDFs never return 0 records
    if not chunks:
        page_count = len(re.findall(rb"/Type\s*/Page\b", raw))
        chunks.append(f"PDF Document ingested ({max(1, page_count)} page structure(s) detected)")

    return chunks


def _extract_records_from_pdf(file_path):
    """Convert extracted PDF text lines into structured forensic event records."""
    lines = _extract_pdf_lines(file_path)
    base_ts = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=len(lines) * 2)
    records = []

    for idx, line in enumerate(lines):
        ts_match = _TS_REGEX.search(line)
        ts_str = ts_match.group(1) if ts_match else (base_ts + timedelta(seconds=idx * 2)).isoformat()

        lower = line.lower()
        win_match = _WIN_ID_REGEX.search(line)
        if "ntfs" in lower or "vss" in lower or ".exe" in lower or "$mft" in lower:
            source = "NTFS File System"
            event_type = "NTFS File-System Record"
        elif win_match:
            eid = win_match.group(1)
            source = "Windows Event Log"
            id_names = {
                "4616": "Windows Event 4616",
                "4624": "Successful Login",
                "4625": "Failed Login",
                "4634": "Logoff",
                "4648": "Explicit Credential Logon",
                "4672": "Special Privilege Assignment",
                "4720": "User Account Created",
                "4722": "Windows Event 4722",
                "4724": "Windows Event 4724",
                "4728": "Group Membership Changed",
                "4732": "Windows Event 4732",
                "7036": "Windows Event 7036",
            }
            event_type = id_names.get(eid, f"Windows Event {eid}")
        elif "windows" in lower or "logon" in lower or "login" in lower or "security" in lower:
            source = "Windows Event Log"
            event_type = "Security Event Record"
        else:
            source = "PDF Forensic Document"
            event_type = "PDF Extracted Record"

        row = {
            "timestamp": ts_str,
            "source": source,
            "event_type": event_type,
            "description": line[:500],
            "evidence_id": f"PDF-{idx + 1:05d}",
        }
        if win_match:
            row["original_event_id"] = win_match.group(1)
        if source == "NTFS File System":
            row["filename"] = line[:120]
        records.append(row)

    return pd.DataFrame(records)


def _apply_column_aliases(df):
    """Map common forensic CSV/JSON header variants to NexusTrace canonical columns."""
    col_map_lower = {c.strip().lower(): c for c in df.columns}
    out = df.copy()

    for canonical, aliases in COLUMN_ALIASES.items():
        if canonical in out.columns:
            continue
        for alias in aliases:
            if alias in out.columns:
                out[canonical] = out[alias]
                break
            if alias.lower() in col_map_lower:
                out[canonical] = out[col_map_lower[alias.lower()]]
                break

    if "source" not in out.columns:
        out["source"] = "Uploaded Telemetry"
    if "description" not in out.columns:
        out["description"] = out.get("event_type", "Forensic event record")
    if "event_type" not in out.columns and "original_event_id" in out.columns:
        out["event_type"] = "Event " + out["original_event_id"].astype(str)

    return out


def process_evidence(file_path):
    """
    Load, validate and normalize CSV, JSON, or PDF forensic evidence.

    Existing evidence IDs are preserved.
    New UUIDs are generated only when IDs are missing or blank.
    Duplicate existing IDs are rejected to avoid ambiguous references.
    """
    path = Path(file_path)
    file_hash = calculate_file_hash(file_path)
    suffix = path.suffix.lower()

    if suffix == ".pdf":
        df = _extract_records_from_pdf(file_path)
    elif suffix == ".json":
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            records = raw.get("records_preview") or raw.get("records") or raw.get("events") or [raw]
        elif isinstance(raw, list):
            records = raw
        else:
            raise ValueError("Unsupported JSON structure for forensic events.")
        df = pd.DataFrame(records)
    else:
        df = pd.read_csv(file_path, low_memory=False)

    df = _apply_column_aliases(df)

    missing_columns = [
        column
        for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}. Found columns: {list(df.columns)[:12]}"
        )

    # Preserve the original timestamp before normalization.
    df["original_timestamp"] = df["timestamp"]

    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        format="mixed",
        errors="coerce",
        utc=True,
    )

    # Remove records with invalid timestamps.
    df = df.dropna(subset=["timestamp"]).copy()

    # Preserve existing evidence IDs whenever available.
    if "evidence_id" in df.columns:
        df["evidence_id"] = (
            df["evidence_id"]
            .astype("string")
            .str.strip()
        )

        missing_ids = (
            df["evidence_id"].isna()
            | df["evidence_id"].eq("")
        )

        df.loc[missing_ids, "evidence_id"] = [
            str(uuid.uuid4())
            for _ in range(int(missing_ids.sum()))
        ]

        if df["evidence_id"].duplicated().any():
            raise ValueError(
                "Duplicate evidence IDs detected. "
                "Please verify the source dataset."
            )
    else:
        df["evidence_id"] = [
            str(uuid.uuid4())
            for _ in range(len(df))
        ]

    df["source_file_hash"] = file_hash

    return df
