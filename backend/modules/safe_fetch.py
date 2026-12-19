"""
safe_fetch.py - fetch one small HTTP resource whose URL came from a
certificate (OCSP responder or CRL address).

The URL is attacker-controlled, so it passes the same SSRF checks as the
live scanner: plain http, port 80 only, no credentials, public addresses
only, connect to the validated IP, no redirects, size and time limits.
"""
import http.client
import time
from urllib.parse import urlsplit

import config
from modules.ssrf_guard import ScanError, resolve_public_addresses, validate_target


class RevocationFetchError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _prepare(url):
    """Validate the URL. Returns (host, port, path, safe_ips)."""
    if not isinstance(url, str) or not url or len(url) > config.MAX_URL_LENGTH:
        raise RevocationFetchError("INVALID_URL", "The URL is missing or too long.")
    if not url.isascii() or any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise RevocationFetchError(
            "INVALID_URL", "The URL contains spaces, control or non-ASCII characters.")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise RevocationFetchError("INVALID_URL", "The URL could not be read.")
    if parts.scheme.lower() != "http":
        raise RevocationFetchError(
            "UNSUPPORTED_SCHEME", "Only plain http:// addresses are supported.")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise RevocationFetchError("INVALID_URL", "URLs with credentials are refused.")
    if not parts.hostname:
        raise RevocationFetchError("INVALID_URL", "The URL has no host name.")
    port = port or 80
    if port not in config.REVOCATION_ALLOWED_PORTS:
        raise RevocationFetchError("PORT_NOT_ALLOWED", "That port is not allowed.")
    try:
        host, is_ip = validate_target(parts.hostname)
        ips = resolve_public_addresses(host, is_ip)      # SSRF check, after DNS
    except ScanError as err:
        raise RevocationFetchError(err.code, err.message) from err
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, port, path, ips


def _http_once(ip, port, host, path, method, body, content_type, max_bytes):
    timeout = config.REVOCATION_TIMEOUT_SECONDS
    host_header = f"[{host}]" if ":" in host else host
    if port != 80:
        host_header += f":{port}"
    headers = {"Host": host_header, "User-Agent": "CertCheck",
               "Accept": "*/*", "Connection": "close"}
    if body is not None:
        headers["Content-Type"] = content_type or "application/octet-stream"

    conn = http.client.HTTPConnection(ip, port, timeout=timeout)   # the validated IP
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        if response.status != 200:          # includes 3xx: redirects are never followed
            raise RevocationFetchError(
                "HTTP_STATUS",
                f"The server answered HTTP {response.status} (redirects are not followed).")
        deadline = time.monotonic() + 2 * timeout
        chunks, total = [], 0
        while True:
            chunk = response.read(8192)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise RevocationFetchError("TOO_LARGE", "The response is too large.")
            if time.monotonic() > deadline:
                raise RevocationFetchError("TIMEOUT", "The download took too long.")
            chunks.append(chunk)
        return b"".join(chunks)
    except RevocationFetchError:
        raise
    except TimeoutError:                    # before OSError: it is a subclass of it
        raise RevocationFetchError("TIMEOUT", "The connection timed out.")
    except (OSError, http.client.HTTPException):
        raise RevocationFetchError("CONNECT_FAILED", "Could not connect to the server.")
    finally:
        conn.close()


def fetch_url(url, method="GET", body=None, content_type=None, max_bytes=None):
    """Return the response body (bytes) or raise RevocationFetchError."""
    max_bytes = max_bytes or config.MAX_CRL_BYTES
    host, port, path, ips = _prepare(url)
    last = None
    for ip in ips[:config.MAX_ADDRESSES_TRIED]:
        try:
            return _http_once(ip, port, host, path, method, body, content_type, max_bytes)
        except RevocationFetchError as err:
            last = err
    raise last