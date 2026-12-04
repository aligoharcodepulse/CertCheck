"""
domain_checker.py - Module 3: domain (hostname) verification.

Decides whether the name the user asked about appears in the certificate's
Subject Alternative Name (SAN) list. It never uses substring matching and it
ignores the Common Name, following RFC 9525 (which replaced RFC 6125).
"""
import ipaddress
import re

from modules.statuses import ERROR, FAILED, NOT_CHECKED, PASSED

MAX_HOSTNAME_LENGTH = 253
# One DNS label: letters, digits, hyphen; 1-63 chars; no hyphen at either end.
LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def _result(status, state, message, explanation, requested=None,
            matched_san=None, san_entries=None):
    """Every outcome returns the same keys so the API and PDF code stay simple."""
    return {
        "check": "domain",
        "status": status,
        "state": state,
        "requested": requested,
        "matched_san": matched_san,
        "san_entries": san_entries or [],
        "message": message,
        "explanation": explanation,
    }


def normalize_hostname(value: str) -> str:
    """Lowercase, drop one trailing dot, convert Unicode to ASCII (punycode),
    and validate every label. Raises ValueError if the name is not valid."""
    host = value.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise ValueError("The domain is empty.")
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("The domain has characters that cannot be converted.")
    if len(host) > MAX_HOSTNAME_LENGTH:
        raise ValueError("The domain is too long.")
    for label in host.split("."):
        if not LABEL_RE.match(label):
            raise ValueError(
                "Each part of the domain must be 1-63 letters, digits or "
                "hyphens, with no spaces or symbols."
            )
    return host


def is_valid_wildcard_pattern(pattern: str) -> bool:
    """Only '*' as the WHOLE leftmost label, and at least two labels after it."""
    labels = pattern.split(".")
    return (
        len(labels) >= 3
        and labels[0] == "*"
        and all("*" not in label for label in labels[1:])
    )


def match_dns_name(host: str, san_entry: str):
    """Compare a normalized host with one SAN entry.
    Returns "EXACT", "WILDCARD" or None. Whole labels only, never substrings."""
    san = san_entry.strip().lower()
    if san.endswith("."):
        san = san[:-1]

    if "*" not in san:
        return "EXACT" if san == host else None

    if not is_valid_wildcard_pattern(san):
        return None                      # e.g. "*.com" or "f*.example.com"

    host_labels = host.split(".")
    san_labels = san.split(".")
    # '*' stands for exactly ONE label, so the label counts must be equal
    # and everything to the right of '*' must be identical.
    if len(host_labels) == len(san_labels) and host_labels[1:] == san_labels[1:]:
        return "WILDCARD"
    return None


def check_domain(parsed: dict, domain=None) -> dict:
    """
    parsed : dictionary from parse_certificate()
    domain : the name or IP the user wants to verify (None = not provided)
    """
    # 1. No domain supplied: the check was not performed, so NOT_CHECKED.
    if domain is None:
        return _result(NOT_CHECKED, "NOT_CHECKED", "No domain was provided.",
                       "Domain verification needs a domain to compare with the "
                       "certificate, so it was not performed. This is not a pass.")
    if not isinstance(domain, str):
        return _result(ERROR, "INVALID_INPUT", "The domain must be text.",
                       "The input was not a text value.")
    raw = domain.strip()
    if not raw:
        return _result(NOT_CHECKED, "NOT_CHECKED", "No domain was provided.",
                       "Domain verification needs a domain to compare with the "
                       "certificate, so it was not performed. This is not a pass.")

    # 2. Is it an IP address or a hostname? (IP is tested first, because
    #    "192.0.2.10" would also look like a valid hostname.)
    try:
        request_ip = ipaddress.ip_address(raw)
    except ValueError:
        request_ip = None

    host = None
    if request_ip is None:
        try:
            host = normalize_hostname(raw)
        except ValueError as exc:
            return _result(ERROR, "INVALID_INPUT",
                           "The domain entered is not a valid hostname.",
                           str(exc), requested=raw[:100])
    requested = str(request_ip) if request_ip is not None else host

    # 3. Read the SAN data. Missing data is an ERROR, never a pass.
    san = parsed.get("san") if isinstance(parsed, dict) else None
    if (not isinstance(san, dict) or "dns_names" not in san
            or "ip_addresses" not in san):
        return _result(ERROR, "UNKNOWN", "SAN data could not be read.",
                       "The certificate's name list was unavailable, so the "
                       "domain could not be verified.", requested=requested)
    dns_names, ip_names = san["dns_names"], san["ip_addresses"]
    entries = list(dns_names) + list(ip_names)

    # 4. No SAN at all: modern clients reject the certificate. The Common
    #    Name is NOT used as a fallback.
    if not entries:
        return _result(
            FAILED, "NO_SAN", "The certificate has no Subject Alternative Names.",
            "Modern browsers only trust names listed in the SAN extension and "
            "ignore the Common Name, so this certificate cannot be verified "
            "for any domain.", requested=requested)

    # 5a. IP address request: compare only with IP entries.
    if request_ip is not None:
        for entry in ip_names:
            try:
                if ipaddress.ip_address(entry) == request_ip:
                    return _result(
                        PASSED, "MATCH_IP", f"{requested} is listed in the certificate.",
                        "The IP address appears in the certificate's IP SAN "
                        "entries. This shows the name matches, not that the "
                        "certificate is trusted.",
                        requested=requested, matched_san=entry, san_entries=entries)
            except ValueError:
                continue                 # ignore an unreadable entry
        return _result(
            FAILED, "MISMATCH", f"{requested} is not listed in the certificate.",
            "IP addresses are matched only against IP entries in the SAN list, "
            "never against DNS names or wildcards.",
            requested=requested, san_entries=entries)

    # 5b. Hostname request: prefer an exact match over a wildcard match.
    wildcard_hit = None
    for entry in dns_names:
        kind = match_dns_name(host, entry)
        if kind == "EXACT":
            return _result(
                PASSED, "MATCH_EXACT", f"{requested} matches a certificate name exactly.",
                "The domain is listed in the Subject Alternative Names. This "
                "shows the name matches, not that the certificate is trusted.",
                requested=requested, matched_san=entry, san_entries=entries)
        if kind == "WILDCARD" and wildcard_hit is None:
            wildcard_hit = entry
    if wildcard_hit:
        return _result(
            PASSED, "MATCH_WILDCARD",
            f"{requested} matches the wildcard {wildcard_hit}.",
            "A wildcard covers exactly one label to the left of the dot. This "
            "shows the name matches, not that the certificate is trusted.",
            requested=requested, matched_san=wildcard_hit, san_entries=entries)

    return _result(
        FAILED, "MISMATCH", f"{requested} is not covered by this certificate.",
        "None of the certificate's names match this domain. Connecting here "
        "could mean a misconfigured server or an impersonation attempt.",
        requested=requested, san_entries=entries)