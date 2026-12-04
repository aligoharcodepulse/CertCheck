"""Tests for the Flask API (Phase 9), using Flask's built-in test client."""
import io
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app import create_app
from config import MAX_UPLOAD_BYTES, UPLOAD_DIR

CERT_DIR = Path(__file__).resolve().parent / "certs"
ENDPOINT = "/api/analyze/upload"


def read(name):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run the certificate generator scripts.")
    return path.read_bytes()


def post(client, raw, filename="cert.pem", domain=None):
    data = {"file": (io.BytesIO(raw), filename)}
    if domain is not None:
        data["domain"] = domain
    return client.post(ENDPOINT, data=data, content_type="multipart/form-data")


@pytest.fixture
def client():
    return create_app({"TESTING": True}).test_client()


# ---------- basic routes ----------

def test_health_endpoint(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.get_json() == {"service": "CertCheck", "status": "ok"}


def test_unknown_route_returns_json_404(client):
    r = client.get("/api/nothing-here")
    assert r.status_code == 404 and "error" in r.get_json()


def test_wrong_method_returns_json_405(client):
    r = client.get(ENDPOINT)
    assert r.status_code == 405 and "error" in r.get_json()


# ---------- successful analysis ----------

def test_self_signed_upload_is_scored_70(client):
    r = post(client, read("valid_selfsigned.pem"), domain="example.com")
    body = r.get_json()
    assert r.status_code == 200
    assert body["trust"]["state"] == "SELF_SIGNED"
    assert body["risk"]["score"] == 70
    assert body["risk"]["risk_class"] == "Medium Risk"


def test_properly_chained_certificate_scores_100():
    root = x509.load_pem_x509_certificates(read("chain_root.pem"))
    client = create_app({"TESTING": True, "TRUSTED_ROOTS": root}).test_client()
    body = post(client, read("chain_full.pem"), domain="chain.example.com").get_json()
    assert body["trust"]["state"] == "TRUSTED"
    assert body["risk"]["score"] == 100 and body["risk"]["risk_class"] == "Low Risk"


def test_missing_domain_means_domain_not_checked(client):
    body = post(client, read("valid_selfsigned.pem")).get_json()
    assert body["domain"]["status"] == "NOT_CHECKED"
    assert body["risk"]["assessment_complete"] is False


def test_invalid_domain_is_reported_inside_the_result(client):
    r = post(client, read("valid_selfsigned.pem"), domain="http://example.com")
    assert r.status_code == 200
    assert r.get_json()["domain"]["status"] == "ERROR"


# ---------- bad input is rejected safely ----------

def test_missing_file_field_is_400(client):
    r = client.post(ENDPOINT, data={"domain": "example.com"},
                    content_type="multipart/form-data")
    assert r.status_code == 400 and "error" in r.get_json()


def test_malformed_certificate_is_400(client):
    r = post(client, read("malformed.pem"))
    assert r.status_code == 400
    assert "not a valid" in r.get_json()["error"]


def test_private_key_upload_is_rejected(client):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    r = post(client, key_pem, filename="key.pem")
    assert r.status_code == 400 and "private key" in r.get_json()["error"]


def test_file_just_over_the_limit_is_rejected_by_the_parser(client):
    r = post(client, b"A" * (MAX_UPLOAD_BYTES + 1))
    assert r.status_code == 400 and "too large" in r.get_json()["error"]


def test_very_large_request_is_refused_with_413(client):
    r = post(client, b"A" * (MAX_UPLOAD_BYTES * 4))
    assert r.status_code == 413


def test_overlong_domain_is_400(client):
    r = post(client, read("valid_selfsigned.pem"), domain="a" * 400)
    assert r.status_code == 400


# ---------- safe handling ----------

def test_malicious_filename_is_sanitized(client):
    body = post(client, read("valid_selfsigned.pem"),
                filename="../../evil.pem").get_json()
    assert body["source"] == "evil.pem"


def test_uploaded_file_is_never_saved_to_disk(client):
    before = sorted(p.name for p in Path(UPLOAD_DIR).iterdir())
    post(client, read("valid_selfsigned.pem"))
    after = sorted(p.name for p in Path(UPLOAD_DIR).iterdir())
    assert before == after


def test_security_headers_are_present(client):
    r = client.get("/api/health")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["Cache-Control"] == "no-store"


def test_cors_allows_only_the_frontend_origin(client):
    ok = client.get("/api/health", headers={"Origin": "http://localhost:5173"})
    bad = client.get("/api/health", headers={"Origin": "http://evil.example"})
    assert ok.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"
    assert "Access-Control-Allow-Origin" not in bad.headers