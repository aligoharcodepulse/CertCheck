"""Tests for the SSRF-safe downloader used by revocation checking (offline)."""
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import config
from modules import safe_fetch
from modules.safe_fetch import RevocationFetchError, fetch_url


@pytest.fixture
def server(monkeypatch):
    seen = {"mode": "ok"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reply(self):
            seen["host"] = self.headers.get("Host")
            seen["method"] = self.command
            seen["ctype"] = self.headers.get("Content-Type")
            length = int(self.headers.get("Content-Length") or 0)
            seen["body"] = self.rfile.read(length) if length else b""
            if seen["mode"] == "redirect":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:1/")
                self.end_headers()
                return
            payload = b"X" * 5000 if seen["mode"] == "big" else b"hello"
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _reply
        do_POST = _reply

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    seen["port"] = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    # Test-only: allow this port and pretend the name resolves to the local server.
    monkeypatch.setattr(config, "REVOCATION_ALLOWED_PORTS", (seen["port"],))
    monkeypatch.setattr(safe_fetch, "resolve_public_addresses",
                        lambda host, is_ip=False: ["127.0.0.1"])
    yield seen
    httpd.shutdown()
    httpd.server_close()


def code_of(url, **kw):
    with pytest.raises(RevocationFetchError) as exc:
        fetch_url(url, **kw)
    return exc.value.code


def test_https_is_refused():
    assert code_of("https://ocsp.example.com/") == "UNSUPPORTED_SCHEME"


def test_credentials_in_url_are_refused():
    assert code_of("http://user:pw@ocsp.example.com/") == "INVALID_URL"


def test_other_ports_are_refused():
    assert code_of("http://ocsp.example.com:8081/") == "PORT_NOT_ALLOWED"


def test_internal_targets_are_refused_before_any_connection():
    for url in ["http://127.0.0.1/", "http://localhost/", "http://169.254.169.254/latest",
                "http://10.0.0.5/ocsp", "http://[::1]/", "http://127.1/"]:
        with pytest.raises(RevocationFetchError):
            fetch_url(url)


def test_name_resolving_to_private_address_is_refused(fake_dns):
    fake_dns("10.0.0.5")
    assert code_of("http://ocsp.example.com/x") == "BLOCKED_TARGET"


def test_malformed_urls_are_refused():
    for url in [None, "", "http://ocsp.example.com/a b", "http://ocsp.example.com/\r\nX: y",
                "http://ocsp.example.com/\u00e9", "http://ocsp.example.com/" + "a" * 3000]:
        with pytest.raises(RevocationFetchError):
            fetch_url(url)


def test_fetch_returns_body_and_sends_the_hostname(server):
    body = fetch_url(f"http://ocsp.example.com:{server['port']}/path?x=1")
    assert body == b"hello"
    assert server["host"] == f"ocsp.example.com:{server['port']}"   # name in Host, IP in connect


def test_post_sends_body_and_content_type(server):
    fetch_url(f"http://ocsp.example.com:{server['port']}/", method="POST",
              body=b"\x01\x02", content_type="application/ocsp-request")
    assert server["method"] == "POST" and server["body"] == b"\x01\x02"
    assert server["ctype"] == "application/ocsp-request"


def test_redirects_are_not_followed(server):
    server["mode"] = "redirect"
    assert code_of(f"http://ocsp.example.com:{server['port']}/") == "HTTP_STATUS"


def test_oversized_response_is_rejected(server):
    server["mode"] = "big"
    assert code_of(f"http://ocsp.example.com:{server['port']}/", max_bytes=1000) == "TOO_LARGE"


def test_connection_refused_is_reported(monkeypatch):
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    monkeypatch.setattr(config, "REVOCATION_ALLOWED_PORTS", (port,))
    monkeypatch.setattr(safe_fetch, "resolve_public_addresses",
                        lambda host, is_ip=False: ["127.0.0.1"])
    assert code_of(f"http://ocsp.example.com:{port}/") == "CONNECT_FAILED"