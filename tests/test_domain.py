"""Tests for Module 3: domain verification."""
from pathlib import Path

import pytest

from modules.certificate_parser import parse_certificate
from modules.domain_checker import check_domain
from modules.statuses import ERROR, FAILED, NOT_CHECKED, PASSED

CERT_DIR = Path(__file__).resolve().parent / "certs"


def make(dns=None, ips=None, present=True, cn="example.com"):
    """Build a parsed-certificate dictionary without needing a file."""
    return {
        "subject_common_name": cn,
        "san": {"present": present, "dns_names": dns or [], "ip_addresses": ips or []},
    }


def from_file(name, domain):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run: python tests\\generate_test_certs.py")
    return check_domain(parse_certificate(path.read_bytes()), domain)


# ---------- exact matching ----------

def test_exact_match():
    r = check_domain(make(dns=["example.com"]), "example.com")
    assert r["status"] == PASSED and r["state"] == "MATCH_EXACT"


def test_exact_match_is_case_insensitive():
    assert check_domain(make(dns=["Example.COM"]), "EXAMPLE.com")["status"] == PASSED


def test_trailing_dot_is_ignored():
    assert check_domain(make(dns=["example.com"]), "example.com.")["status"] == PASSED


# ---------- wildcard matching ----------

def test_wildcard_matches_one_label():
    r = check_domain(make(dns=["*.example.com"]), "www.example.com")
    assert r["status"] == PASSED and r["state"] == "MATCH_WILDCARD"
    assert r["matched_san"] == "*.example.com"


def test_wildcard_does_not_match_bare_domain():
    r = check_domain(make(dns=["*.example.com"]), "example.com")
    assert r["status"] == FAILED and r["state"] == "MISMATCH"


def test_wildcard_does_not_match_two_labels():
    r = check_domain(make(dns=["*.example.com"]), "a.b.example.com")
    assert r["status"] == FAILED


def test_wildcard_on_top_level_domain_is_ignored():
    assert check_domain(make(dns=["*.com"]), "evil.com")["status"] == FAILED


def test_partial_wildcard_is_not_supported():
    assert check_domain(make(dns=["f*.example.com"]), "foo.example.com")["status"] == FAILED


# ---------- mismatch and lookalikes ----------

def test_mismatch_reports_failed():
    r = check_domain(make(dns=["example.com"]), "other.org")
    assert r["status"] == FAILED and r["state"] == "MISMATCH"


def test_substring_and_lookalike_domains_do_not_match():
    cert = make(dns=["example.com"])
    for fake in ["notexample.com", "evil-example.com",
                 "example.com.evil.com", "example.community", "xexample.com"]:
        assert check_domain(cert, fake)["status"] == FAILED, fake


def test_common_name_is_ignored_when_no_san():
    r = check_domain(make(present=False, cn="example.com"), "example.com")
    assert r["status"] == FAILED and r["state"] == "NO_SAN"


# ---------- IP addresses ----------

def test_ip_address_matches_ip_san():
    r = check_domain(make(ips=["192.0.2.10"]), "192.0.2.10")
    assert r["status"] == PASSED and r["state"] == "MATCH_IP"
    assert check_domain(make(ips=["192.0.2.10"]), "192.0.2.11")["status"] == FAILED


def test_ip_address_does_not_match_dns_san():
    r = check_domain(make(dns=["192.0.2.10"]), "192.0.2.10")
    assert r["status"] == FAILED


def test_ipv6_formats_compare_equal():
    r = check_domain(make(ips=["2001:db8::1"]), "2001:0db8::0001")
    assert r["status"] == PASSED


# ---------- not checked and errors: never a false PASSED ----------

def test_no_domain_is_not_checked():
    for value in [None, "", "   "]:
        r = check_domain(make(dns=["example.com"]), value)
        assert r["status"] == NOT_CHECKED, repr(value)


def test_invalid_domain_input_is_error():
    cert = make(dns=["example.com"])
    bad = ["exa mple.com", "http://example.com", "example.com/path",
           "ex_ample.com", "a" * 64 + ".com", ("a" * 60 + ".") * 5 + "com",
           "-bad.example.com", "example..com", "user@example.com",
           "example.com:443"]
    for value in bad:
        assert check_domain(cert, value)["status"] == ERROR, value


def test_non_string_domain_is_error():
    assert check_domain(make(dns=["example.com"]), 123)["status"] == ERROR


def test_missing_san_key_is_error():
    assert check_domain({}, "example.com")["status"] == ERROR


def test_internationalized_domain_matches_punycode():
    r = check_domain(make(dns=["xn--bcher-kva.example"]), "bücher.example")
    assert r["status"] == PASSED


# ---------- real generated certificates ----------

def test_file_exact_match():
    assert from_file("valid_selfsigned.pem", "example.com")["state"] == "MATCH_EXACT"


def test_file_wildcard_match():
    assert from_file("valid_selfsigned.pem", "shop.example.com")["state"] == "MATCH_WILDCARD"


def test_file_mismatch():
    assert from_file("valid_selfsigned.pem", "other.org")["state"] == "MISMATCH"


def test_file_no_san_certificate():
    assert from_file("no_san.pem", "nosan.example.com")["state"] == "NO_SAN"