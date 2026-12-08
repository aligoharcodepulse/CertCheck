"""Tests for the history endpoints and for saving after analysis."""
import io
import json
from pathlib import Path

import pytest
from cryptography import x509

from app import create_app
from modules import live_scanner

CERT_DIR = Path(__file__).resolve().parent / "certs"


def read(name):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run the certificate generator scripts.")
    return path.read_bytes()


@pytest.fixture
def client():
    return create_app({"TESTING": True}).test_client()


def upload(client, name="valid_selfsigned.pem", filename="cert.pem", domain="example.com"):
    data = {"file": (io.BytesIO(read(name)), filename)}
    if domain:
        data["domain"] = domain
    return client.post("/api/analyze/upload", data=data,
                       content_type="multipart/form-data")


def test_upload_scan_is_recorded(client):
    body = upload(client).get_json()
    assert body["history_saved"] is True and isinstance(body["scan_id"], int)
    listing = client.get("/api/history").get_json()
    assert listing["total"] == 1
    entry = listing["scans"][0]
    assert entry["source"] == "cert.pem" and entry["scan_type"] == "upload"
    assert entry["score"] == 70 and entry["risk_class"] == "Medium Risk"
    assert entry["has_critical"] is True


def test_domain_scan_is_recorded(monkeypatch, fake_dns):
    fake_dns("93.184.216.34")
    pem = read("chain_full.pem")
    monkeypatch.setattr(live_scanner, "fetch_certificate_chain",
                        lambda ip, host: {"pem": pem, "tls_version": "TLSv1.3",
                                          "cipher": "TLS_AES_256_GCM_SHA384",
                                          "certificates_sent": 2})
    roots = x509.load_pem_x509_certificates(read("chain_root.pem"))
    client = create_app({"TESTING": True, "TRUSTED_ROOTS": roots}).test_client()
    r = client.post("/api/analyze/domain",
                    json={"domain": "chain.example.com", "confirm_authorized": True})
    assert r.status_code == 200
    entry = client.get("/api/history").get_json()["scans"][0]
    assert entry["scan_type"] == "domain" and entry["source"] == "chain.example.com"
    assert entry["score"] == 100


def test_rejected_upload_is_not_recorded(client):
    r = upload(client, name="malformed.pem")
    assert r.status_code == 400
    assert client.get("/api/history").get_json()["total"] == 0


def test_blocked_scan_is_not_recorded(client, fake_dns):
    fake_dns("127.0.0.1")
    r = client.post("/api/analyze/domain",
                    json={"domain": "sneaky.example.com", "confirm_authorized": True})
    assert r.status_code == 400
    assert client.get("/api/history").get_json()["total"] == 0


def test_empty_history(client):
    body = client.get("/api/history").get_json()
    assert body["scans"] == [] and body["total"] == 0


def test_get_one_scan_and_404(client):
    scan_id = upload(client).get_json()["scan_id"]
    assert client.get(f"/api/history/{scan_id}").get_json()["source"] == "cert.pem"
    assert client.get("/api/history/999999").status_code == 404


def test_delete_one_scan_and_404(client):
    scan_id = upload(client).get_json()["scan_id"]
    assert client.delete(f"/api/history/{scan_id}").status_code == 200
    assert client.get("/api/history").get_json()["total"] == 0
    assert client.delete(f"/api/history/{scan_id}").status_code == 404


def test_clear_history(client):
    upload(client)
    upload(client)
    assert client.delete("/api/history").get_json() == {"deleted": 2}
    assert client.get("/api/history").get_json()["total"] == 0


def test_paging_parameters_are_clamped(client):
    body = client.get("/api/history?limit=99999&offset=-3").get_json()
    assert body["limit"] == 100 and body["offset"] == 0
    assert client.get("/api/history?limit=abc").get_json()["limit"] == 50


def test_non_numeric_id_is_404(client):
    assert client.get("/api/history/abc").status_code == 404
    assert client.delete("/api/history/abc").status_code == 404


def test_history_never_contains_certificate_data(client):
    upload(client)
    text = json.dumps(client.get("/api/history").get_json())
    assert "BEGIN CERTIFICATE" not in text
    assert "fingerprint" not in text


def test_analysis_still_works_if_the_database_fails(tmp_path):
    app = create_app({"TESTING": True})
    app.config["DATABASE_PATH"] = tmp_path        # a folder, so SQLite cannot open it
    r = upload(app.test_client())
    body = r.get_json()
    assert r.status_code == 200
    assert body["history_saved"] is False and body["scan_id"] is None
    assert body["risk"]["score"] == 70