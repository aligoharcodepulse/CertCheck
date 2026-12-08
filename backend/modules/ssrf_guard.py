"""
ssrf_guard.py - decides whether CertCheck may connect to a target.

Rule: only PUBLIC internet addresses are allowed. Everything is checked
AFTER DNS resolution, because a harmless-looking name can resolve to an
internal address.
"""
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

from config import (BLOCKED_HOST_SUFFIXES, DNS_TIMEOUT_SECONDS,
                    MAX_DOMAIN_INPUT_LENGTH, SCAN_PORT)
from modules.domain_checker import normalize_hostname


class ScanError(Exception):
    """A scan that was refused or could not complete. Carries a stable
    machine-readable code and the HTTP status the API should use."""

    def __init__(self, message, code, http_status=400):
        super().__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status


def blocked_reason(ip):
    """Return a short category if this address must not be contacted, else None."""
    if ip.version == 6:
        # IPv6 can wrap an IPv4 address, e.g. ::ffff:127.0.0.1. Judge the inner one.
        if ip.ipv4_mapped is not None:
            return blocked_reason(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            return blocked_reason(ip.sixtofour)
    if ip.is_unspecified:
        return "unspecified address"
    if ip.is_loopback:
        return "loopback address"
    if ip.is_link_local:
        return "link-local address"
    if ip.is_private:
        return "private or documentation address"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_reserved:
        return "reserved address"
    if not ip.is_global:                      # e.g. 100.64.0.0/10 shared space
        return "non-public address"
    return None


def validate_target(value):
    """Check the user's input. Returns (host, is_ip). Raises ScanError."""
    if not isinstance(value, str):
        raise ScanError("The domain must be text.", "INVALID_INPUT")
    raw = value.strip()
    if not raw:
        raise ScanError("Enter a domain name to scan.", "INVALID_INPUT")
    if len(raw) > MAX_DOMAIN_INPUT_LENGTH:
        raise ScanError("The domain value is too long.", "INVALID_INPUT")

    # A real IP address (127.1 and 0x7f.1 are NOT accepted by ip_address)
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        ip = None
    if ip is not None:
        if "%" in raw:
            raise ScanError("Scoped IP addresses are not accepted.", "INVALID_INPUT")
        return str(ip), True

    try:
        host = normalize_hostname(raw)          # lowercase, punycode, label rules
    except ValueError as exc:
        raise ScanError(str(exc), "INVALID_INPUT")

    if "." not in host:
        raise ScanError("Enter a full domain name such as example.com.", "INVALID_INPUT")
    if host.rsplit(".", 1)[-1].isdigit():
        raise ScanError("Numeric shorthand addresses are not accepted. "
                        "Enter a domain name or a full IP address.", "INVALID_INPUT")
    if any(host.endswith(suffix) for suffix in BLOCKED_HOST_SUFFIXES):
        raise ScanError("Local or internal domain names cannot be scanned.",
                        "BLOCKED_TARGET")
    return host, False


def _resolve(host):
    """DNS lookup with a timeout (getaddrinfo has none of its own)."""
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(socket.getaddrinfo, host, SCAN_PORT, 0, socket.SOCK_STREAM)
    try:
        infos = future.result(timeout=DNS_TIMEOUT_SECONDS)
    except FutureTimeout:
        raise ScanError("The DNS lookup timed out.", "DNS_TIMEOUT", 504)
    except (OSError, UnicodeError):
        raise ScanError("The domain name could not be resolved.", "DNS_FAILED")
    finally:
        executor.shutdown(wait=False)           # do not wait for a stuck lookup

    addresses = []
    for info in infos:
        text = info[4][0].split("%")[0]
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            continue
        if ip not in addresses:
            addresses.append(ip)
    if not addresses:
        raise ScanError("The domain name could not be resolved.", "DNS_FAILED")
    return addresses


def resolve_public_addresses(host, is_ip=False):
    """Return the list of safe IP strings to connect to, or raise ScanError.
    If ANY resolved address is blocked, the whole scan is refused."""
    addresses = [ipaddress.ip_address(host)] if is_ip else _resolve(host)
    for ip in addresses:
        reason = blocked_reason(ip)
        if reason:
            # Say WHY in general terms, but never print the address itself.
            raise ScanError(
                "CertCheck only scans public internet hosts. This target was "
                f"refused ({reason}).", "BLOCKED_TARGET")
    return [str(ip) for ip in addresses]