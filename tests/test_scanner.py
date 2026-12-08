"""Tests for the live scanner. Uses a LOCAL TLS server, so no internet is needed."""
import datetime as dt
import socket
import ssl
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from modules import live_scanner
from modules.live_scanner import fetch_certificate_chain, scan_domain
from modules.ssrf_guard import ScanError

CERT_DIR = Path(__file__).resolve().parent / "certs"


def read(name):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run: python tests\\generate_chain_certs.py")
    return path.read_bytes()


def make_server_cert():
    """A throwaway self-signed certificate + key for the local test server."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "local.example")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("local.example")]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    return cert, key


def start_tls_server(tmp_path):
    """Start a one-connection TLS server on 127.0.0.1. Returns its port."""
    cert, key = make_server_cert()
    cert_file, key_file = tmp_path / "server.crt", tmp_path / "server.key"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))          # lives only in pytest's temp folder

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_file), str(key_file))
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(5)
    port = server.getsockname()[1]

    def run():
        try:
            conn, _ = server.accept()
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1)                      # wait until the client closes
        except Exception:
            pass
        finally:
            server.close()

    threading.Thread(target=run, daemon=True).start()
    return port


def fake_fetch_returning(pem, calls=None):
    def fake(ip, hostname):
        if calls is not None:
            calls.append(ip)
        return {"pem": pem, "tls_version": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384", "certificates_sent": 2}
    return fake


# ---------- fetching (real local TLS connection) ----------

def test_fetch_chain_from_local_tls_server(tmp_path):
    port = start_tls_server(tmp_path)
    result = fetch_certificate_chain("127.0.0.1", "local.example", port=port)
    certs = x509.load_pem_x509_certificates(result["pem"])
    assert len(certs) == 1
    assert certs[0].subject.rfc4514_string() == "CN=local.example"
    assert result["tls_version"] in ("TLSv1.2", "TLSv1.3")


def test_fetch_times_out_when_server_never_answers():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)                             # accepts the connection, says nothing
    port = server.getsockname()[1]
    try:
        with pytest.raises(ScanError) as exc:
            fetch_certificate_chain("127.0.0.1", "example.com", port=port, timeout=0.5)
    finally:
        server.close()
    assert exc.value.code == "TIMEOUT"


def test_fetch_connection_refused():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()                                # nothing listens on this port now
    with pytest.raises(ScanError) as exc:
        fetch_certificate_chain("127.0.0.1", "example.com", port=port, timeout=3)
    assert exc.value.code == "CONNECT_FAILED"


# ---------- the full scan flow (network replaced by fakes) ----------

def test_scan_domain_end_to_end(monkeypatch, fake_dns):
    fake_dns("93.184.216.34")
    calls = []
    monkeypatch.setattr(live_scanner, "fetch_certificate_chain",
                        fake_fetch_returning(read("chain_full.pem"), calls))
    roots = x509.load_pem_x509_certificates(read("chain_root.pem"))
    report = scan_domain("Chain.Example.com", trusted_roots=roots)
    assert calls == ["93.184.216.34"]
    assert report["scan"]["connected_ip"] == "93.184.216.34"
    assert report["trust"]["state"] == "TRUSTED"
    assert report["risk"]["score"] == 100


def test_scan_never_connects_to_a_blocked_target(monkeypatch, fake_dns):
    fake_dns("127.0.0.1")

    def must_not_run(ip, hostname):
        raise AssertionError("A connection was attempted to a blocked address!")

    monkeypatch.setattr(live_scanner, "fetch_certificate_chain", must_not_run)
    with pytest.raises(ScanError) as exc:
        scan_domain("sneaky.example.com")
    assert exc.value.code == "BLOCKED_TARGET"


def test_scan_tries_next_address_after_a_failure(monkeypatch, fake_dns):
    fake_dns("93.184.216.34", "93.184.216.35")
    calls = []
    good = fake_fetch_returning(read("chain_full.pem"))

    def flaky(ip, hostname):
        calls.append(ip)
        if ip == "93.184.216.34":
            raise ScanError("Could not connect.", "CONNECT_FAILED", 502)
        return good(ip, hostname)

    monkeypatch.setattr(live_scanner, "fetch_certificate_chain", flaky)
    roots = x509.load_pem_x509_certificates(read("chain_root.pem"))
    report = scan_domain("chain.example.com", trusted_roots=roots)
    assert calls == ["93.184.216.34", "93.184.216.35"]
    assert report["scan"]["connected_ip"] == "93.184.216.35"


def test_unreadable_certificate_from_server(monkeypatch, fake_dns):
    fake_dns("93.184.216.34")
    monkeypatch.setattr(live_scanner, "fetch_certificate_chain",
                        fake_fetch_returning(b"this is not a certificate"))
    with pytest.raises(ScanError) as exc:
        scan_domain("example.com")
    assert exc.value.code == "BAD_CERTIFICATE"