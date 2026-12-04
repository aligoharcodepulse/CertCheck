"""Tests for Module 2: validity checking."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from modules.certificate_parser import parse_certificate
from modules.statuses import ERROR, FAILED, PASSED, WARNING
from modules.validity_checker import check_validity

CERT_DIR = Path(__file__).resolve().parent / "certs"

# A fixed window so results never depend on today's date.
NB = datetime(2026, 1, 1, tzinfo=timezone.utc)
NA = datetime(2027, 1, 1, tzinfo=timezone.utc)


def dates(nb=NB, na=NA):
    return {"not_before": nb.isoformat(), "not_after": na.isoformat()}


def from_file(name):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run: python tests\\generate_test_certs.py")
    return check_validity(parse_certificate(path.read_bytes()))


# ---------- fixed-date tests ----------

def test_valid_in_middle_of_period():
    r = check_validity(dates(), now=datetime(2026, 6, 1, tzinfo=timezone.utc))
    assert r["status"] == PASSED and r["state"] == "VALID"


def test_expired():
    r = check_validity(dates(), now=NA + timedelta(days=5))
    assert r["status"] == FAILED and r["state"] == "EXPIRED"
    assert r["days_since_expiry"] == 5


def test_boundary_exact_not_after_is_still_valid():
    assert check_validity(dates(), now=NA)["state"] != "EXPIRED"
    assert check_validity(dates(), now=NA + timedelta(seconds=1))["state"] == "EXPIRED"


def test_not_yet_valid():
    r = check_validity(dates(), now=NB - timedelta(days=3))
    assert r["status"] == FAILED and r["state"] == "NOT_YET_VALID"
    assert r["days_until_valid"] == 3


def test_boundary_exact_not_before_is_valid():
    assert check_validity(dates(), now=NB)["status"] == PASSED


def test_exactly_30_days_left_is_warning():
    r = check_validity(dates(), now=NA - timedelta(days=30))
    assert r["status"] == WARNING and r["state"] == "EXPIRING_SOON"


def test_31_days_left_is_passed():
    assert check_validity(dates(), now=NA - timedelta(days=31))["status"] == PASSED


def test_custom_warning_threshold():
    r = check_validity(dates(), now=NA - timedelta(days=45), warning_days=60)
    assert r["status"] == WARNING


# ---------- error handling: never a false PASSED ----------

def test_naive_now_gives_error():
    r = check_validity(dates(), now=datetime(2026, 6, 1))   # no time zone
    assert r["status"] == ERROR


def test_missing_dates_give_error():
    assert check_validity({})["status"] == ERROR


def test_unreadable_date_gives_error():
    r = check_validity({"not_before": "yesterday", "not_after": "tomorrow"})
    assert r["status"] == ERROR


def test_end_before_start_gives_error():
    r = check_validity(dates(nb=NA, na=NB), now=datetime(2026, 6, 1, tzinfo=timezone.utc))
    assert r["status"] == ERROR


# ---------- real generated certificates ----------

def test_file_valid_certificate():
    assert from_file("valid_selfsigned.pem")["status"] == PASSED


def test_file_expired_certificate():
    assert from_file("expired.pem")["state"] == "EXPIRED"


def test_file_not_yet_valid_certificate():
    assert from_file("not_yet_valid.pem")["state"] == "NOT_YET_VALID"


def test_file_expiring_soon_certificate():
    assert from_file("expiring_soon.pem")["state"] == "EXPIRING_SOON"