"""Tests for the signature checker."""
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from modules.analyzer import analyze_certificate
from modules.signature_checker import check_signatures
from modules.statuses import ERROR, FAILED, NOT_CHECKED, PASSED, WARNING
from modules.trust_validator import load_chain

CERT_DIR = Path(__file__).resolve().parent / "certs"


def read(name):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run the certificate generator scripts.")
    return path.read_bytes()


def chain(name):
    return load_chain(read(name))


def roots(name):
    return x509.load_pem_x509_certificates(read(name))


def test_valid_chain_all_links_verified():
    r = check_signatures(chain("chain_full.pem"), roots("chain_root.pem"))
    assert r["status"] == PASSED and r["state"] == "ALL_VERIFIED"
    assert [l["status"] for l in r["links"]] == [PASSED, PASSED]


def test_leaf_alone_is_not_checked():
    r = check_signatures(chain("chain_leaf.pem"), roots("chain_root.pem"))
    assert r["status"] == NOT_CHECKED
    assert r["links"][0]["state"] == "ISSUER_NOT_AVAILABLE"


def test_self_signed_signature_is_valid_but_labelled_correctly():
    r = check_signatures(chain("valid_selfsigned.pem"))
    assert r["status"] == PASSED
    assert r["links"][0]["state"] == "SELF_SIGNATURE_VALID"
    assert "not that any authority vouched" in r["links"][0]["detail"]


def test_signatures_can_be_valid_even_if_root_is_untrusted():
    r = check_signatures(chain("chain_bundle_with_root.pem"), roots("other_root.pem"))
    assert r["status"] == PASSED          # signatures are fine; trust is judged elsewhere


def test_tampered_signature_fails():
    leaf = chain("chain_full.pem")[0]
    der = bytearray(leaf.public_bytes(serialization.Encoding.DER))
    der[-1] ^= 1                           # corrupt the last byte of the signature
    tampered = x509.load_der_x509_certificate(bytes(der))
    r = check_signatures([tampered] + chain("chain_full.pem")[1:], roots("chain_root.pem"))
    assert r["status"] == FAILED and r["state"] == "INVALID_SIGNATURE"
    assert r["links"][0]["state"] == "SIGNATURE_INVALID"


def test_empty_input_is_error():
    assert check_signatures([])["status"] == ERROR


def test_default_store_gives_partial_for_private_ca():
    r = check_signatures(chain("chain_full.pem"))      # certifi does not know our test root
    assert r["status"] == WARNING and r["state"] == "PARTIAL"


def test_analyzer_includes_signature_check_without_changing_the_score():
    report = analyze_certificate(read("valid_selfsigned.pem"), domain="example.com")
    assert report["signature_check"]["status"] == PASSED
    assert report["risk"]["score"] == 70