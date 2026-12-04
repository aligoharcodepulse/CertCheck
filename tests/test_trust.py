"""Tests for Module 4: chain and trust validation."""
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from modules.certificate_parser import CertificateParseError
from modules.statuses import ERROR, FAILED, NOT_CHECKED, PASSED
from modules.trust_validator import check_trust, load_certifi_roots, load_chain

CERT_DIR = Path(__file__).resolve().parent / "certs"


def read(name):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run: python tests\\generate_chain_certs.py")
    return path.read_bytes()


def chain(name):
    return load_chain(read(name))


def roots(name):
    return x509.load_pem_x509_certificates(read(name))


# ---------- trust store ----------

def test_certifi_bundle_loads():
    assert len(load_certifi_roots()) > 100


# ---------- successful validation ----------

def test_valid_chain_is_trusted():
    r = check_trust(chain("chain_full.pem"), trusted_roots=roots("chain_root.pem"))
    assert r["status"] == PASSED and r["state"] == "TRUSTED"


def test_chain_roles_are_labelled():
    r = check_trust(chain("chain_full.pem"), trusted_roots=roots("chain_root.pem"))
    assert [c["role"] for c in r["chain"]] == [
        "End-entity certificate", "Intermediate CA", "Root CA"]


# ---------- failures: each has its own state ----------

def test_missing_intermediate_is_reported():
    r = check_trust(chain("chain_leaf.pem"), trusted_roots=roots("chain_root.pem"))
    assert r["status"] == FAILED and r["state"] == "ISSUER_NOT_FOUND"


def test_untrusted_root_is_reported():
    r = check_trust(chain("chain_bundle_with_root.pem"),
                    trusted_roots=roots("other_root.pem"))
    assert r["status"] == FAILED and r["state"] == "UNTRUSTED_ROOT"


def test_self_signed_is_not_trusted():
    r = check_trust(chain("valid_selfsigned.pem"))
    assert r["status"] == FAILED and r["state"] == "SELF_SIGNED"


def test_private_ca_is_not_trusted_by_certifi():
    r = check_trust(chain("chain_full.pem"))          # default store = certifi
    assert r["status"] == FAILED and r["state"] != "TRUSTED"


# ---------- no double counting ----------

def test_expired_leaf_is_not_also_untrusted():
    r = check_trust(chain("chain_expired_full.pem"), trusted_roots=roots("chain_root.pem"))
    assert r["status"] == PASSED
    assert r["verified_at_adjusted"] is True


# ---------- errors: never a false PASSED ----------

def test_empty_trust_store_is_error():
    r = check_trust(chain("chain_full.pem"), trusted_roots=[])
    assert r["status"] == ERROR


def test_leaf_without_san_is_error():
    r = check_trust(chain("chain_nosan_leaf.pem"), trusted_roots=roots("chain_root.pem"))
    assert r["status"] == ERROR


def test_no_certificates_is_error():
    assert check_trust([])["status"] == ERROR


def test_revocation_is_always_not_checked():
    results = [
        check_trust(chain("chain_full.pem"), trusted_roots=roots("chain_root.pem")),
        check_trust(chain("valid_selfsigned.pem")),
        check_trust(chain("chain_leaf.pem"), trusted_roots=roots("chain_root.pem")),
        check_trust([]),
    ]
    for r in results:
        assert r["revocation"]["status"] == NOT_CHECKED


# ---------- loading ----------

def test_load_chain_reads_bundle_in_order():
    certs = chain("chain_full.pem")
    assert len(certs) == 2
    assert "chain.example.com" in certs[0].subject.rfc4514_string()    # leaf first


def test_load_chain_der_gives_single_certificate():
    der = roots("chain_root.pem")[0].public_bytes(serialization.Encoding.DER)
    assert len(load_chain(der)) == 1


def test_load_chain_garbage_raises():
    with pytest.raises(CertificateParseError):
        load_chain(b"\x00\x01 not a certificate")


def test_load_chain_rejects_bundle_containing_private_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    with pytest.raises(CertificateParseError, match="private key"):
        load_chain(read("chain_full.pem") + key_pem)