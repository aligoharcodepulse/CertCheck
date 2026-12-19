"""Tests for the 'valid but not trusted' explanation."""
from pathlib import Path

import pytest

from modules.analyzer import analyze_certificate
from modules.explainer import build_explanation
from modules.statuses import ERROR, FAILED, PASSED

CERT_DIR = Path(__file__).resolve().parent / "certs"


def text(expl):
    return " ".join(expl["points"])


def test_self_signed_explanation():
    e = build_explanation({"message": "Certificate is within its validity period."},
                          {}, {"status": FAILED, "state": "SELF_SIGNED"}, {})
    assert "not trusted" in e["headline"]
    assert "self-signed" in text(e)


def test_trusted_explanation_mentions_revocation():
    e = build_explanation({}, {}, {"status": PASSED, "state": "TRUSTED"}, {})
    assert "Trusted" in e["headline"] and "Revocation was not checked" in text(e)


def test_trust_error_is_not_presented_as_a_verdict():
    e = build_explanation({}, {}, {"status": ERROR, "state": "UNKNOWN"}, {})
    assert "could not be determined" in e["headline"]
    assert "no trust verdict" in text(e)


def test_syntax_and_summary_points_are_always_present():
    e = build_explanation({}, {}, {"status": FAILED, "state": "UNTRUSTED_ROOT"}, {})
    assert text(e).startswith("Syntax:") and "anyone can create" in text(e)


def test_missing_inputs_do_not_crash():
    e = build_explanation(None, None, None, None)
    assert e["headline"] and len(e["points"]) >= 2


def test_analyzer_report_contains_explanation():
    path = CERT_DIR / "valid_selfsigned.pem"
    if not path.exists():
        pytest.fail("valid_selfsigned.pem is missing. Run the generators.")
    report = analyze_certificate(path.read_bytes(), domain="example.com")
    assert "self-signed" in " ".join(report["explanation"]["points"])

def test_trusted_with_revocation_checked_good():
    e = build_explanation({}, {}, {"status": PASSED, "state": "TRUSTED"}, {},
                          {"status": PASSED})
    assert "Revocation was checked" in text(e)


def test_revoked_certificate_is_stated():
    e = build_explanation({}, {}, {"status": PASSED, "state": "TRUSTED"}, {},
                          {"status": FAILED})
    assert "REVOKED" in text(e)