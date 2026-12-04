"""Tests for Module 5: cryptographic analysis."""
from pathlib import Path

import pytest

from modules.certificate_parser import parse_certificate
from modules.crypto_analyzer import check_crypto
from modules.statuses import ERROR, FAILED, PASSED, WARNING

CERT_DIR = Path(__file__).resolve().parent / "certs"


def make(algorithm="RSA", bits=2048, curve=None, hash_="sha256",
         sig_alg="sha256WithRSAEncryption"):
    """Build a parsed-certificate dictionary without needing a file."""
    return {
        "public_key": {"algorithm": algorithm, "size_bits": bits, "curve": curve},
        "signature": {"algorithm": sig_alg, "hash": hash_},
    }


def from_file(name):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run: python tests\\generate_test_certs.py")
    return check_crypto(parse_certificate(path.read_bytes()))


# ---------- RSA ----------

def test_rsa_1024_is_weak():
    r = check_crypto(make(bits=1024))
    assert r["status"] == FAILED and r["weak_key"] is True


def test_rsa_boundary_2047_is_weak_and_2048_is_acceptable():
    assert check_crypto(make(bits=2047))["weak_key"] is True
    assert check_crypto(make(bits=2048))["weak_key"] is False


def test_rsa_2048_is_acceptable():
    r = check_crypto(make(bits=2048))
    assert r["status"] == PASSED and r["key"]["state"] == "ACCEPTABLE"


def test_rsa_3072_is_strong():
    assert check_crypto(make(bits=3072))["key"]["state"] == "STRONG"


# ---------- EC, Ed25519, DSA ----------

def test_ec_p256_passes():
    r = check_crypto(make("EC", 256, "secp256r1"))
    assert r["status"] == PASSED


def test_ec_224_is_warning():
    r = check_crypto(make("EC", 224, "secp224r1"))
    assert r["status"] == WARNING and r["weak_key"] is False


def test_ec_192_is_weak():
    r = check_crypto(make("EC", 192, "secp192r1"))
    assert r["status"] == FAILED and r["weak_key"] is True


def test_ed25519_passes():
    r = check_crypto(make("Ed25519", 256, hash_=None, sig_alg="ed25519"))
    assert r["status"] == PASSED


def test_dsa_1024_is_weak():
    assert check_crypto(make("DSA", 1024))["weak_key"] is True


def test_dsa_2048_is_warning():
    assert check_crypto(make("DSA", 2048))["status"] == WARNING


# ---------- signature hash ----------

def test_sha256_passes():
    assert check_crypto(make(hash_="sha256"))["signature"]["status"] == PASSED


def test_sha1_signature_is_weak():
    r = check_crypto(make(hash_="sha1", sig_alg="sha1WithRSAEncryption"))
    assert r["status"] == FAILED and r["weak_signature"] is True


def test_md5_signature_is_weak():
    assert check_crypto(make(hash_="md5"))["weak_signature"] is True


def test_sha224_is_warning_not_failure():
    r = check_crypto(make(hash_="sha224"))
    assert r["signature"]["status"] == WARNING and r["weak_signature"] is False


def test_sha3_hash_name_with_hyphen_passes():
    assert check_crypto(make(hash_="sha3-256"))["signature"]["status"] == PASSED


def test_ed25519_without_hash_is_ok():
    r = check_crypto(make(hash_=None, sig_alg="ed25519"))
    assert r["signature"]["status"] == PASSED


# ---------- errors: never a false PASSED ----------

def test_missing_hash_on_non_ed_algorithm_is_error():
    r = check_crypto(make(hash_=None, sig_alg="sha256WithRSAEncryption"))
    assert r["status"] == ERROR and r["weak_signature"] is False


def test_missing_data_is_error_and_sets_no_flags():
    r = check_crypto({})
    assert r["status"] == ERROR
    assert r["weak_key"] is False and r["weak_signature"] is False


def test_unknown_key_algorithm_is_error():
    assert check_crypto(make("Unknown", None))["status"] == ERROR


# ---------- combining the two parts ----------

def test_both_weak_sets_both_flags():
    r = check_crypto(make(bits=1024, hash_="sha1"))
    assert r["weak_key"] is True and r["weak_signature"] is True


def test_weak_key_alone_does_not_flag_signature():
    r = check_crypto(make(bits=1024, hash_="sha256"))
    assert r["weak_key"] is True and r["weak_signature"] is False


# ---------- real generated certificates ----------

def test_file_valid_certificate():
    assert from_file("valid_selfsigned.pem")["status"] == PASSED


def test_file_weak_rsa_certificate():
    r = from_file("weak_rsa1024.pem")
    assert r["weak_key"] is True and r["weak_signature"] is False


def test_file_sha1_certificate():
    r = from_file("sha1_signed.pem")
    assert r["weak_signature"] is True and r["weak_key"] is False


def test_file_ec_certificate():
    assert from_file("ec_p256.pem")["status"] == PASSED