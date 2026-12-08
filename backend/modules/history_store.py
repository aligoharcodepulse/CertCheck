"""
history_store.py - Module 8: scan history in SQLite.

Stores only: scan id, type, source (domain or file name), certificate subject
and issuer, expiry date, score, risk class, critical flag and timestamp.
It never stores certificates, fingerprints, private keys or uploaded files.

SECURITY RULE: every query uses ? placeholders. User text is never joined
into SQL, which is what prevents SQL injection.
"""
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

MAX_TEXT = 500
MAX_ID = 2 ** 63 - 1          # SQLite integers are 64-bit

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_type    TEXT    NOT NULL CHECK (scan_type IN ('upload', 'domain')),
    source       TEXT    NOT NULL,
    subject      TEXT,
    issuer       TEXT,
    not_after    TEXT,
    score        INTEGER,
    risk_class   TEXT    NOT NULL,
    has_critical INTEGER NOT NULL DEFAULT 0,
    scanned_at   TEXT    NOT NULL
);
"""

# A fixed constant, never built from user input.
COLUMNS = ("id, scan_type, source, subject, issuer, not_after, score, "
           "risk_class, has_critical, scanned_at")


def _connect(db_path):
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def _clean(value):
    """Convert to text and cap the length so one scan cannot store a huge value."""
    return None if value is None else str(value)[:MAX_TEXT]


def _row_to_dict(row):
    data = dict(row)
    data["has_critical"] = bool(data["has_critical"])
    return data


def _valid_id(scan_id):
    return isinstance(scan_id, int) and 0 < scan_id <= MAX_ID


def init_db(db_path):
    """Create the table if it does not exist yet (safe to call repeatedly)."""
    with closing(_connect(db_path)) as conn, conn:
        conn.executescript(SCHEMA)


def save_scan(db_path, report, scan_type):
    """Store one scan summary and return its new id."""
    cert = report.get("certificate") or {}
    risk = report.get("risk") or {}
    score = risk.get("score")
    values = (
        scan_type,
        _clean(report.get("source")) or "unknown",
        _clean(cert.get("subject")),
        _clean(cert.get("issuer")),
        _clean(cert.get("not_after")),
        score if isinstance(score, int) else None,      # None = "Not Assessed"
        _clean(risk.get("risk_class")) or "Unknown",
        1 if risk.get("has_critical_findings") else 0,
        datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    with closing(_connect(db_path)) as conn, conn:      # "with conn" commits
        cur = conn.execute(
            "INSERT INTO scans (scan_type, source, subject, issuer, not_after, "
            "score, risk_class, has_critical, scanned_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", values)
        return cur.lastrowid


def list_scans(db_path, limit=50, offset=0):
    """Newest first. Returns (list of scans, total number of scans)."""
    with closing(_connect(db_path)) as conn:
        total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        rows = conn.execute(
            f"SELECT {COLUMNS} FROM scans ORDER BY id DESC LIMIT ? OFFSET ?",
            (limit, offset)).fetchall()
    return [_row_to_dict(r) for r in rows], total


def get_scan(db_path, scan_id):
    if not _valid_id(scan_id):
        return None
    with closing(_connect(db_path)) as conn:
        row = conn.execute(f"SELECT {COLUMNS} FROM scans WHERE id = ?",
                           (scan_id,)).fetchone()
    return _row_to_dict(row) if row else None


def delete_scan(db_path, scan_id):
    """True if a row was deleted."""
    if not _valid_id(scan_id):
        return False
    with closing(_connect(db_path)) as conn, conn:
        cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cur.rowcount > 0


def clear_all(db_path):
    """Delete every scan. Returns how many were removed."""
    with closing(_connect(db_path)) as conn, conn:
        return conn.execute("DELETE FROM scans").rowcount