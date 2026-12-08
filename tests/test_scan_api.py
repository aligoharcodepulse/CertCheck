"""Tests for POST /api/analyze/domain (no internet needed)."""
from pathlib import Path

import pytest
from cryptography import x509

from app import create_app
from modules import live_scanner
from modules.ssrf_guard import ScanError

CERT_DIR = Path(__file__).resolve().parent / "certs"
URL = "/api/analyze/domain"


def read(name):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run: python tests\\generate_chain_certs.py")
    return path.read_bytes()


@pytest.fixture
def client():
    return create_app({"TESTING": True}).test_client()


def body(domain="example.com", confirm=True):
    data = {"domain": domain}
    if confirm:
        data["confirm_authorized"] = True
    return data


def test_requires_permission_confirmation(client):
    r = client.post(URL, json=body(confirm=False))
    assert r.status_code == 400
    assert "permission" in r.get_json()["error"].lower()


def test_non_json_body_is_400(client):
    r = client.post(URL, data="example.com", content_type="text/plain")
    assert r.status_code == 400


def test_missing_domain_is_400(client):
    r = client.post(URL, json={"confirm_authorized": True})
    assert r.status_code == 400 and r.get_json()["code"] == "INVALID_INPUT"


def test_blocked_target_is_refused(client, fake_dns):
    fake_dns("127.0.0.1")
    r = client.post(URL, json=body("sneaky.example.com"))
    assert r.status_code == 400 and r.get_json()["code"] == "BLOCKED_TARGET"


def test_successful_scan_returns_a_report(monkeypatch, fake_dns):
    fake_dns("93.184.216.34")
    pem = read("chain_full.pem")
    monkeypatch.setattr(live_scanner, "fetch_certificate_chain",
                        lambda ip, host: {"pem": pem, "tls_version": "TLSv1.3",
                                          "cipher": "TLS_AES_256_GCM_SHA384",
                                          "certificates_sent": 2})
    roots = x509.load_pem_x509_certificates(read("chain_root.pem"))
    client = create_app({"TESTING": True, "TRUSTED_ROOTS": roots}).test_client()
    r = client.post(URL, json=body("chain.example.com"))
    data = r.get_json()
    assert r.status_code == 200
    assert data["risk"]["score"] == 100
    assert data["scan"]["port"] == 443


def test_timeout_maps_to_504(client, monkeypatch, fake_dns):
    fake_dns("93.184.216.34")

    def slow(ip, host):
        raise ScanError("The connection timed out.", "TIMEOUT", 504)

    monkeypatch.setattr(live_scanner, "fetch_certificate_chain", slow)
    r = client.post(URL, json=body())
    assert r.status_code == 504 and r.get_json()["code"] == "TIMEOUT"