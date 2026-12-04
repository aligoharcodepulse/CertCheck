"""Tests for Module 1: certificate parsing."""
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from config import MAX_UPLOAD_BYTES
from modules.certificate_parser import CertificateParseError, parse_certificate

CERT_DIR = Path(__file__).resolve().parent / "certs"


def read(name):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run: python tests\\generate_test_certs.py")
    return path.read_bytes()


def test_parse_pem_fields():
    result = parse_certificate(read("valid_selfsigned.pem"))
    assert result["subject_common_name"] == "example.com"
    assert result["public_key"]["algorithm"] == "RSA"
    assert result["public_key"]["size_bits"] == 2048
    assert result["signature"]["hash"] == "sha256"
    assert result["is_self_issued"] is True


def test_san_entries_extracted():
    result = parse_certificate(read("valid_selfsigned.pem"))
    assert result["san"]["dns_names"] == ["example.com", "*.example.com"]


def test_der_and_pem_give_same_fingerprint():
    pem = parse_certificate(read("valid_selfsigned.pem"))
    der = parse_certificate(read("valid_selfsigned.der"))
    assert pem["fingerprint_sha256"] == der["fingerprint_sha256"]


def test_weak_rsa_key_size_reported():
    assert parse_certificate(read("weak_rsa1024.pem"))["public_key"]["size_bits"] == 1024


def test_ec_certificate_reports_curve():
    key = parse_certificate(read("ec_p256.pem"))["public_key"]
    assert key["algorithm"] == "EC"
    assert key["curve"] == "secp256r1"


def test_malformed_certificate_raises():
    with pytest.raises(CertificateParseError):
        parse_certificate(read("malformed.pem"))


def test_empty_input_raises():
    with pytest.raises(CertificateParseError):
        parse_certificate(b"")


def test_random_bytes_raise():
    with pytest.raises(CertificateParseError):
        parse_certificate(b"\x00\x01\x02 definitely not a certificate")


def test_oversized_input_raises():
    with pytest.raises(CertificateParseError):
        parse_certificate(b"A" * (MAX_UPLOAD_BYTES + 1))


def test_private_key_upload_is_rejected():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    with pytest.raises(CertificateParseError, match="private key"):
        parse_certificate(key_pem)