"""Tests for Module 8: history_store (uses a temporary database)."""
import sqlite3
from contextlib import closing

import pytest

from modules import history_store as hs


def make_report(source="example.com", score=70, risk_class="Medium Risk",
                critical=True):
    return {
        "source": source,
        "certificate": {"subject": "CN=example.com", "issuer": "CN=Test CA",
                        "not_after": "2027-01-01T00:00:00+00:00"},
        "risk": {"score": score, "risk_class": risk_class,
                 "has_critical_findings": critical},
    }


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "history.db"
    hs.init_db(path)
    return path


def test_init_is_idempotent(tmp_path):
    path = tmp_path / "again.db"
    hs.init_db(path)
    hs.init_db(path)                                   # second call must not fail
    assert hs.list_scans(path) == ([], 0)


def test_save_and_read_back(db):
    scan_id = hs.save_scan(db, make_report(), "domain")
    row = hs.get_scan(db, scan_id)
    assert row["source"] == "example.com" and row["scan_type"] == "domain"
    assert row["subject"] == "CN=example.com" and row["issuer"] == "CN=Test CA"
    assert row["score"] == 70 and row["risk_class"] == "Medium Risk"
    assert row["scanned_at"].endswith("+00:00")


def test_list_is_newest_first_with_total(db):
    for name in ["first.pem", "second.pem", "third.pem"]:
        hs.save_scan(db, make_report(source=name), "upload")
    scans, total = hs.list_scans(db)
    assert total == 3
    assert [s["source"] for s in scans] == ["third.pem", "second.pem", "first.pem"]


def test_pagination(db):
    for i in range(5):
        hs.save_scan(db, make_report(source=f"scan{i}"), "upload")
    page, total = hs.list_scans(db, limit=2, offset=2)
    assert total == 5 and [s["source"] for s in page] == ["scan2", "scan1"]


def test_delete_one(db):
    scan_id = hs.save_scan(db, make_report(), "upload")
    assert hs.delete_scan(db, scan_id) is True
    assert hs.get_scan(db, scan_id) is None
    assert hs.delete_scan(db, scan_id) is False        # already gone


def test_clear_all(db):
    for _ in range(3):
        hs.save_scan(db, make_report(), "upload")
    assert hs.clear_all(db) == 3
    assert hs.list_scans(db) == ([], 0)


def test_sql_injection_text_is_stored_as_plain_data(db):
    evil = "x'); DROP TABLE scans;--"
    hs.save_scan(db, make_report(source=evil), "upload")
    scans, total = hs.list_scans(db)                   # the table still exists
    assert total == 1 and scans[0]["source"] == evil


def test_long_text_is_truncated(db):
    scan_id = hs.save_scan(db, make_report(source="a" * 5000), "upload")
    assert len(hs.get_scan(db, scan_id)["source"]) == hs.MAX_TEXT


def test_not_assessed_scan_has_null_score(db):
    report = make_report(score=None, risk_class="Not Assessed", critical=False)
    row = hs.get_scan(db, hs.save_scan(db, report, "upload"))
    assert row["score"] is None and row["risk_class"] == "Not Assessed"


def test_only_listed_columns_are_stored(db):
    with closing(sqlite3.connect(db)) as conn:
        columns = {r[1] for r in conn.execute("PRAGMA table_info(scans)")}
    assert columns == {"id", "scan_type", "source", "subject", "issuer",
                       "not_after", "score", "risk_class", "has_critical",
                       "scanned_at"}


def test_huge_id_is_handled_without_crashing(db):
    assert hs.get_scan(db, 10 ** 30) is None
    assert hs.delete_scan(db, 10 ** 30) is False


def test_invalid_scan_type_is_rejected(db):
    with pytest.raises(sqlite3.IntegrityError):
        hs.save_scan(db, make_report(), "bogus")


def test_critical_flag_is_stored(db):
    a = hs.save_scan(db, make_report(critical=True), "upload")
    b = hs.save_scan(db, make_report(critical=False), "upload")
    assert hs.get_scan(db, a)["has_critical"] is True
    assert hs.get_scan(db, b)["has_critical"] is False