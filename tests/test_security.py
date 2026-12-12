"""Phase 13: hostile-input, fuzz and information-leak tests."""
import base64
import datetime as dt
import io
import random
import socket
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import app as app_module
from app import create_app
from config import MAX_UPLOAD_BYTES
from modules import live_scanner
from modules.analyzer import analyze_certificate
from modules.certificate_parser import CertificateParseError
from modules.domain_checker import check_domain
from modules.ssrf_guard import ScanError, validate_target
from modules.statuses import ALL_STATUSES, PASSED
from modules.trust_validator import load_chain  # noqa: F401  (kept for readers)

CERT_DIR = Path(__file__).resolve().parent / "certs"
_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # reused for speed


def read(name):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run the certificate generator scripts.")
    return path.read_bytes()


def make_cert_pem(common_name, dns_names):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(_KEY.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(d) for d in dns_names]),
                           critical=False)
            .sign(_KEY, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def client():
    return create_app({"TESTING": True, "RATE_LIMIT_ENABLED": False}).test_client()


def post_upload(client, raw, filename="cert.pem", domain=None):
    data = {"file": (io.BytesIO(raw), filename)}
    if domain is not None:
        data["domain"] = domain
    return client.post("/api/analyze/upload", data=data, content_type="multipart/form-data")


def assert_no_server_error(response, context):
    assert response.status_code in (200, 400), f"{context}: HTTP {response.status_code}"


# ---------- hostile certificates ----------

def test_hostile_certificate_text_is_returned_as_data_and_pdf_still_builds(client):
    pem = make_cert_pem("<script>alert(1)</script>", ["example.com"])
    r = post_upload(client, pem, domain="example.com")
    body = r.get_json()
    assert r.status_code == 200 and r.mimetype == "application/json"
    assert "script" in body["certificate"]["subject"]
    pdf = client.get(f"/api/report/{body['report_id']}/pdf")
    assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF")


def test_certificate_with_1500_names_is_handled(client):
    names = [f"host{i}.example.com" for i in range(1500)]
    pem = make_cert_pem("many.example.com", names)
    assert len(pem) < MAX_UPLOAD_BYTES
    r = post_upload(client, pem, domain="host1499.example.com")
    body = r.get_json()
    assert r.status_code == 200 and body["domain"]["state"] == "MATCH_EXACT"
    assert client.get(f"/api/report/{body['report_id']}/pdf").status_code == 200


def test_oversized_bundle_is_rejected(client):
    bundle = read("valid_selfsigned.pem") * 11            # limit is 10 certificates
    with pytest.raises(CertificateParseError):
        analyze_certificate(bundle)
    assert post_upload(client, bundle).status_code == 400


# ---------- fuzzing the upload endpoint (fixed seeds, reproducible) ----------

def test_fuzz_random_bytes_never_cause_a_server_error(client):
    rng = random.Random(1337)
    for i in range(60):
        raw = rng.randbytes(rng.choice([1, 10, 100, 500, 2000]))
        assert_no_server_error(post_upload(client, raw), f"random bytes #{i}")


def test_fuzz_valid_pem_framing_with_random_body(client):
    rng = random.Random(2024)
    for i in range(40):
        body = base64.b64encode(rng.randbytes(rng.choice([8, 64, 300, 900])))
        raw = b"-----BEGIN CERTIFICATE-----\n" + body + b"\n-----END CERTIFICATE-----\n"
        assert_no_server_error(post_upload(client, raw), f"pem body #{i}")


def test_fuzz_truncated_certificates_are_rejected(client):
    der = x509.load_pem_x509_certificate(read("valid_selfsigned.pem")).public_bytes(
        serialization.Encoding.DER)
    for cut in range(0, len(der), 37):
        r = post_upload(client, der[:cut])
        assert r.status_code == 400, f"cut at {cut} bytes gave HTTP {r.status_code}"


def test_fuzz_single_bit_flips_never_cause_a_server_error(client):
    der = x509.load_pem_x509_certificate(read("valid_selfsigned.pem")).public_bytes(
        serialization.Encoding.DER)
    rng = random.Random(99)
    for i in range(100):
        data = bytearray(der)
        data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        assert_no_server_error(post_upload(client, bytes(data), domain="example.com"),
                               f"bit flip #{i}")


# ---------- hostile text inputs ----------

HOSTILE_NAMES = [
    "\x00", "example.com\x00.evil.com", "a" * 10000, "ex\u0430mple.com",
    "\u202eexample.com", "%00", "*.example.com", "*", ".", "..", "-", "xn--",
    "\u4f8b\u3048.jp", "\ud800", "1e3", "::", "fe80::1%eth0", "0.0.0.0",
    "a." * 200, "example.com/../../etc/passwd", "example.com?x=1",
    "user:pw@example.com", "exa\tmple.com",
]


def test_domain_checker_survives_hostile_input_and_never_passes_it():
    parsed = {"san": {"present": True, "dns_names": ["example.com"], "ip_addresses": []}}
    for value in HOSTILE_NAMES:
        result = check_domain(parsed, value)
        assert result["status"] in ALL_STATUSES, repr(value)
        assert result["status"] != PASSED, repr(value)

def test_surrounding_whitespace_is_trimmed_but_inner_whitespace_is_rejected():
    parsed = {"san": {"present": True, "dns_names": ["example.com"], "ip_addresses": []}}
    assert check_domain(parsed, "  example.com\n")["status"] == PASSED   # trimmed, then exact match
    assert check_domain(parsed, "exa mple.com")["status"] != PASSED
    assert check_domain(parsed, "example.com\x00.evil.com")["status"] != PASSED

def test_domain_checker_survives_hostile_certificate_names():
    parsed = {"san": {"present": True, "ip_addresses": [],
                      "dns_names": ["*", "*.*.com", "", " ", "a*b.example.com",
                                    "*.example.com.", "." * 50, "x" * 1000]}}
    for value in ["foo.example.com", "example.com", "a.b.example.com"]:
        assert check_domain(parsed, value)["status"] in ALL_STATUSES


def test_validate_target_only_ever_raises_scan_error():
    values = HOSTILE_NAMES + ["", " ", "[::1]", "::1%25eth0", "1.2.3", "999.999.999.999",
                              "0x7f.0x0.0x0.0x1", "http://127.0.0.1/", "\u0663.\u0663.\u0663.\u0663"]
    for value in values:
        try:
            validate_target(value)
        except ScanError:
            pass                                   # refusing is fine; any other error is a bug


def test_domain_regex_is_not_vulnerable_to_slowdown():
    parsed = {"san": {"present": True, "dns_names": ["example.com"], "ip_addresses": []}}
    start = time.perf_counter()
    for text in ["a" * 63 + "-" * 5000, "a-" * 5000, "a" * 253, "a." * 126 + "a!"]:
        check_domain(parsed, text)
    assert time.perf_counter() - start < 2


# ---------- SSRF ----------

def test_blocked_targets_never_reach_the_network(monkeypatch):
    def must_not_run(ip, hostname):
        raise AssertionError("a connection was attempted to a blocked target")

    monkeypatch.setattr(live_scanner, "fetch_certificate_chain", must_not_run)
    targets = ["127.0.0.1", "0.0.0.0", "10.0.0.1", "172.16.5.5", "192.168.0.1",
               "169.254.169.254", "100.64.0.1", "255.255.255.255", "::1", "::",
               "fe80::1", "fd00::1", "::ffff:127.0.0.1", "::ffff:7f00:1",
               "localhost", "127.1", "2130706433", "0177.0.0.1", "intranet",
               "http://127.0.0.1/", "[::1]"]
    for target in targets:
        with pytest.raises(ScanError):
            live_scanner.scan_domain(target)


def test_hostname_is_resolved_once_and_the_connection_uses_the_ip(monkeypatch):
    lookups, connections = [], []

    def counting_dns(host, port, *args, **kwargs):
        lookups.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    def fake_fetch(ip, hostname):
        connections.append((ip, hostname))
        return {"pem": read("chain_full.pem"), "tls_version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384", "certificates_sent": 2}

    monkeypatch.setattr(socket, "getaddrinfo", counting_dns)
    monkeypatch.setattr(live_scanner, "fetch_certificate_chain", fake_fetch)
    live_scanner.scan_domain("chain.example.com")
    assert lookups == ["chain.example.com"]                      # one DNS lookup only
    assert connections == [("93.184.216.34", "chain.example.com")]  # IP to connect, name for SNI


# ---------- injection, leaks and headers ----------

def test_sql_injection_attempts_do_not_damage_history(client):
    evil = "x'); DROP TABLE scans;--"
    r = post_upload(client, read("valid_selfsigned.pem"), filename=evil + ".pem", domain=evil)
    assert r.status_code == 200
    listing = client.get("/api/history")
    assert listing.status_code == 200 and listing.get_json()["total"] == 1
    assert client.get("/api/history/1 OR 1=1").status_code == 404


def test_internal_errors_do_not_leak_details(client, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("secret internal detail C:\\hidden\\path")

    monkeypatch.setattr(app_module, "analyze_certificate", boom)
    r = post_upload(client, read("valid_selfsigned.pem"))
    assert r.status_code == 500
    assert r.get_json() == {"error": "Internal server error."}
    assert "secret" not in r.get_data(as_text=True)


def test_security_headers_are_on_every_kind_of_response(client):
    responses = [
        client.get("/api/health"),
        client.get("/api/nothing-here"),                                   # 404
        client.get("/api/analyze/upload"),                                 # 405
        client.post("/api/analyze/upload", data={}, content_type="multipart/form-data"),  # 400
        post_upload(client, b"A" * (MAX_UPLOAD_BYTES * 4)),                # 413
    ]
    assert [r.status_code for r in responses] == [200, 404, 405, 400, 413]
    for r in responses:
        assert r.headers["X-Content-Type-Options"] == "nosniff"
        assert r.headers["Cache-Control"] == "no-store"
        assert "default-src 'none'" in r.headers["Content-Security-Policy"]
        assert r.headers["Referrer-Policy"] == "no-referrer"


def test_cors_preflight_from_unknown_origin_is_refused(client):
    headers = {"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"}
    bad = client.options("/api/analyze/upload", headers=headers)
    assert "Access-Control-Allow-Origin" not in bad.headers
    headers["Origin"] = "http://localhost:5173"
    good = client.options("/api/analyze/upload", headers=headers)
    assert good.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"