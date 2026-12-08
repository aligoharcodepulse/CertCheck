"""
live_scanner.py - Module 7: fetch a website's certificate chain and analyze it.

Flow: validate -> resolve -> (SSRF check) -> connect to the validated IP ->
collect the chain the server sends -> run the normal analysis modules.

The TLS connection here has verification OFF because its only job is to
collect the certificate. Trust is decided afterwards by Module 4.
"""
import ssl
import socket

from config import (CONNECT_TIMEOUT_SECONDS, MAX_ADDRESSES_TRIED,
                    MAX_SCAN_CHAIN_LENGTH, SCAN_PORT)
from modules.analyzer import analyze_certificate
from modules.certificate_parser import CertificateParseError
from modules.ssrf_guard import ScanError, resolve_public_addresses, validate_target


def _chain_as_pem(tls) -> bytes:
    """The certificates the server sent, leaf first, as one PEM bundle."""
    getter = getattr(tls, "get_unverified_chain", None)     # Python 3.13+
    items = getter() if getter else None
    if not items:                                           # fallback: leaf only
        leaf = tls.getpeercert(binary_form=True)
        items = [leaf] if leaf else []

    pems = []
    for item in list(items)[:MAX_SCAN_CHAIN_LENGTH]:
        if isinstance(item, bytes):                         # DER bytes
            der = item
        else:                                               # certificate object
            der = ssl.PEM_cert_to_DER_cert(item.public_bytes())
        pems.append(ssl.DER_cert_to_PEM_cert(der))
    return "".join(pems).encode("ascii")


def fetch_certificate_chain(ip, hostname, port=SCAN_PORT,
                            timeout=CONNECT_TIMEOUT_SECONDS) -> dict:
    """Connect to ONE already-validated IP and collect the certificate chain.
    This function does no safety checks itself; callers must validate first."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False            # we only COLLECT the certificate;
    context.verify_mode = ssl.CERT_NONE       # trust is judged by Module 4
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            # server_hostname sets SNI so the server picks the right certificate
            with context.wrap_socket(raw, server_hostname=hostname) as tls:
                pem = _chain_as_pem(tls)
                cipher = tls.cipher()
                result = {"pem": pem, "tls_version": tls.version(),
                          "cipher": cipher[0] if cipher else None,
                          "certificates_sent": pem.count(b"BEGIN CERTIFICATE")}
    except TimeoutError:
        raise ScanError("The connection timed out.", "TIMEOUT", 504)
    except ssl.SSLError:
        raise ScanError("The TLS handshake failed. The server may not support "
                        "modern TLS on port 443.", "TLS_FAILED", 502)
    except OSError:
        raise ScanError("Could not connect to the server on port 443.",
                        "CONNECT_FAILED", 502)
    if not result["pem"]:
        raise ScanError("The server did not present a certificate.",
                        "NO_CERTIFICATE", 502)
    return result


def scan_domain(target, trusted_roots=None) -> dict:
    """Full live scan. Raises ScanError for anything refused or failed."""
    host, is_ip = validate_target(target)                    # 1. input rules
    addresses = resolve_public_addresses(host, is_ip)        # 2. DNS + SSRF check

    last_error = None
    fetched = None
    ip_used = None
    for ip in addresses[:MAX_ADDRESSES_TRIED]:               # 3. connect to the IP
        try:
            fetched = fetch_certificate_chain(ip, host)
            ip_used = ip
            break
        except ScanError as err:
            last_error = err
    if fetched is None:
        raise last_error

    try:                                                     # 4. normal analysis
        report = analyze_certificate(fetched["pem"], domain=host, source=host,
                                     trusted_roots=trusted_roots)
    except CertificateParseError:
        raise ScanError("The server sent a certificate that could not be read.",
                        "BAD_CERTIFICATE", 502)

    report["scan"] = {
        "target": host,
        "connected_ip": ip_used,
        "port": SCAN_PORT,
        "tls_version": fetched["tls_version"],
        "cipher": fetched["cipher"],
        "certificates_sent": fetched["certificates_sent"],
    }
    return report