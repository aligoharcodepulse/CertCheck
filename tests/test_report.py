"""Tests for Module 9: PDF report generation."""
from pathlib import Path

import pytest
from reportlab.platypus import Paragraph, Table

from modules.analyzer import analyze_certificate
from modules.report_generator import MAX_FIELD, build_pdf, build_story
from modules.risk_analyzer import assess_risk

CERT_DIR = Path(__file__).resolve().parent / "certs"


def make_report(name="valid_selfsigned.pem", domain="example.com"):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run the certificate generator scripts.")
    return analyze_certificate(path.read_bytes(), domain=domain, source=name)


def texts(items):
    """All visible text in a list of ReportLab elements."""
    out = []
    for item in items:
        if isinstance(item, Paragraph):
            out.append(item.getPlainText())
        elif isinstance(item, Table):
            for row in item._cellvalues:
                out.append(texts(row))
    return "\n".join(out)


def story_text(report):
    return texts(build_story(report))


def test_pdf_is_a_valid_pdf_file():
    pdf = build_pdf(make_report())
    assert pdf.startswith(b"%PDF") and pdf.rstrip().endswith(b"%%EOF")
    assert len(pdf) > 2000


def test_summary_shows_score_and_risk_class():
    text = story_text(make_report())
    assert "70 / 100" in text and "Medium Risk" in text


def test_critical_finding_is_listed():
    text = story_text(make_report())
    assert "CRITICAL FAILURE" in text
    assert "Certificate chain is not trusted" in text


def test_revocation_is_reported_as_not_checked():
    text = story_text(make_report())
    assert "NOT CHECKED" in text and "not checked by CertCheck" in text


def test_recommendations_section_exists():
    text = story_text(make_report())
    assert "Recommendations" in text
    assert "Replace it with a certificate issued by a trusted CA" in text


def test_incomplete_assessment_is_stated():
    text = story_text(make_report(domain=None))          # no domain: check not performed
    assert "INCOMPLETE ASSESSMENT" in text


def test_markup_in_certificate_fields_is_escaped():
    report = make_report()
    hostile = '<img src="file:///etc/passwd"/><b>boom</b> & more'
    report["certificate"]["subject"] = hostile
    assert hostile in story_text(report)                 # printed as plain text
    assert build_pdf(report).startswith(b"%PDF")         # and the PDF still builds


def test_overlong_fields_are_truncated():
    report = make_report()
    report["certificate"]["subject"] = "a" * 5000
    text = story_text(report)
    assert "a" * MAX_FIELD in text and "a" * (MAX_FIELD + 1) not in text


def test_non_latin_text_does_not_crash():
    report = make_report()
    report["certificate"]["subject"] = "CN=\u65e5\u672c\u8a9e caf\u00e9\x00\x07"
    text = story_text(report)
    assert "caf\u00e9" in text and "\x00" not in text
    assert build_pdf(report).startswith(b"%PDF")


def test_not_assessed_report_builds():
    report = {"source": "x", "risk": assess_risk(None, None, None, None)}
    assert "Not assessed" in story_text(report)
    assert build_pdf(report).startswith(b"%PDF")


def test_empty_report_does_not_crash():
    assert build_pdf({}).startswith(b"%PDF")
    assert build_pdf(None).startswith(b"%PDF")


def test_live_scan_details_are_included():
    report = make_report()
    report["scan"] = {"target": "example.com", "connected_ip": "93.184.216.34",
                      "port": 443, "tls_version": "TLSv1.3",
                      "cipher": "TLS_AES_256_GCM_SHA384", "certificates_sent": 2}
    text = story_text(report)
    assert "Live website scan" in text and "TLSv1.3" in text


def test_signature_and_explanation_sections_in_pdf():
    text = story_text(make_report())
    assert "Signature check" in text
    assert "Why a well-formed certificate is still not trusted" in text