"""Tests for the PDF download endpoint."""
import io
from pathlib import Path

import pytest
from cryptography import x509

from app import create_app
from modules import live_scanner
from modules.report_cache import ReportCache

CERT_DIR = Path(__file__).resolve().parent / "certs"


def read(name):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run the certificate generator scripts.")
    return path.read_bytes()


@pytest.fixture
def client():
    return create_app({"TESTING": True}).test_client()


def upload(client, filename="cert.pem"):
    data = {"file": (io.BytesIO(read("valid_selfsigned.pem")), filename),
            "domain": "example.com"}
    return client.post("/api/analyze/upload", data=data, content_type="multipart/form-data")


def test_analysis_response_contains_report_id(client):
    body = upload(client).get_json()
    assert isinstance(body["report_id"], str) and len(body["report_id"]) >= 20


def test_pdf_download(client):
    rid = upload(client).get_json()["report_id"]
    r = client.get(f"/api/report/{rid}/pdf")
    assert r.status_code == 200 and r.mimetype == "application/pdf"
    assert r.data.startswith(b"%PDF")


def test_pdf_filename_is_fixed_even_for_hostile_upload_names(client):
    rid = upload(client, filename='../../evil".pem').get_json()["report_id"]
    r = client.get(f"/api/report/{rid}/pdf")
    assert r.headers["Content-Disposition"] == 'attachment; filename="certcheck-report.pdf"'


def test_unknown_report_is_404(client):
    r = client.get("/api/report/AAAAAAAAAAAAAAAAAAAAAA/pdf")
    assert r.status_code == 404 and "error" in r.get_json()


def test_malformed_ids_are_404(client):
    for bad in ["abc", "bad$id", "x" * 500]:
        assert client.get(f"/api/report/{bad}/pdf").status_code == 404, bad


def test_expired_report_is_404():
    now = [0.0]
    cache = ReportCache(ttl_seconds=10, clock=lambda: now[0])
    client = create_app({"TESTING": True, "REPORT_CACHE": cache}).test_client()
    rid = upload(client).get_json()["report_id"]
    assert client.get(f"/api/report/{rid}/pdf").status_code == 200
    now[0] = 11
    assert client.get(f"/api/report/{rid}/pdf").status_code == 404


def test_each_scan_gets_its_own_id(client):
    assert upload(client).get_json()["report_id"] != upload(client).get_json()["report_id"]


def test_domain_scan_report_can_be_downloaded(monkeypatch, fake_dns):
    fake_dns("93.184.216.34")
    pem = read("chain_full.pem")
    monkeypatch.setattr(live_scanner, "fetch_certificate_chain",
                        lambda ip, host: {"pem": pem, "tls_version": "TLSv1.3",
                                          "cipher": "TLS_AES_256_GCM_SHA384",
                                          "certificates_sent": 2})
    roots = x509.load_pem_x509_certificates(read("chain_root.pem"))
    client = create_app({"TESTING": True, "TRUSTED_ROOTS": roots}).test_client()
    body = client.post("/api/analyze/domain",
                       json={"domain": "chain.example.com",
                             "confirm_authorized": True}).get_json()
    r = client.get(f"/api/report/{body['report_id']}/pdf")
    assert r.status_code == 200 and r.data.startswith(b"%PDF")


def test_report_response_is_not_cached_by_browsers(client):
    rid = upload(client).get_json()["report_id"]
    assert client.get(f"/api/report/{rid}/pdf").headers["Cache-Control"] == "no-store"