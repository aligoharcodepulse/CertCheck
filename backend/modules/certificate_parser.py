"""
certificate_parser.py - Module 1: certificate upload and parsing.

Turns the raw bytes of a PEM or DER certificate into a plain dictionary.
This module only READS fields. It does not decide whether the certificate
is trusted, valid, or secure; later modules do that.
"""
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from config import MAX_UPLOAD_BYTES


class CertificateParseError(Exception):
    """Raised when the input cannot be safely parsed as an X.509 certificate."""


def load_certificate(data: bytes) -> x509.Certificate:
    """Validate the raw input and load it as an X.509 certificate object."""
    if not data:
        raise CertificateParseError("The file is empty.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise CertificateParseError(
            f"The file is too large (limit is {MAX_UPLOAD_BYTES} bytes)."
        )
    # Safety rule: CertCheck never needs a private key, so refuse any file
    # that contains one.
    if b"PRIVATE KEY" in data:
        raise CertificateParseError(
            "This file contains a private key. Never upload private keys. "
            "Upload only the public certificate."
        )

    try:
        # Decide the format by CONTENT, not by the file name.
        if b"-----BEGIN CERTIFICATE-----" in data:
            return x509.load_pem_x509_certificate(data)
        return x509.load_der_x509_certificate(data)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise CertificateParseError(
            "The file is not a valid PEM or DER X.509 certificate."
        ) from exc


def get_public_key_info(cert: x509.Certificate) -> dict:
    """Return the public key algorithm and size."""
    try:
        key = cert.public_key()
    except (ValueError, UnsupportedAlgorithm):
        return {"algorithm": "Unknown", "size_bits": None, "curve": None}

    if isinstance(key, rsa.RSAPublicKey):
        return {"algorithm": "RSA", "size_bits": key.key_size, "curve": None}
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {"algorithm": "EC", "size_bits": key.curve.key_size,
                "curve": key.curve.name}
    if isinstance(key, ed25519.Ed25519PublicKey):
        return {"algorithm": "Ed25519", "size_bits": 256, "curve": None}
    if isinstance(key, ed448.Ed448PublicKey):
        return {"algorithm": "Ed448", "size_bits": 448, "curve": None}
    if isinstance(key, dsa.DSAPublicKey):
        return {"algorithm": "DSA", "size_bits": key.key_size, "curve": None}
    return {"algorithm": "Unknown", "size_bits": None, "curve": None}


def get_signature_info(cert: x509.Certificate) -> dict:
    """Return the algorithm the issuer used to sign this certificate."""
    oid = cert.signature_algorithm_oid
    try:
        hash_alg = cert.signature_hash_algorithm
        hash_name = hash_alg.name if hash_alg is not None else None
    except UnsupportedAlgorithm:
        hash_name = None  # unknown hash: do not guess
    return {
        "algorithm": getattr(oid, "_name", oid.dotted_string),
        "oid": oid.dotted_string,
        "hash": hash_name,       # e.g. "sha256", "sha1"; None for Ed25519
    }


def get_san_info(cert: x509.Certificate) -> dict:
    """Return the Subject Alternative Names (the domains the cert is for)."""
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return {"present": False, "dns_names": [], "ip_addresses": []}
    return {
        "present": True,
        "dns_names": ext.value.get_values_for_type(x509.DNSName),
        "ip_addresses": [str(ip) for ip in
                         ext.value.get_values_for_type(x509.IPAddress)],
    }


def get_common_name(name: x509.Name):
    """Return the Common Name (CN) from a subject or issuer, or None."""
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else None


def format_fingerprint(raw: bytes) -> str:
    """AB:CD:EF... style, the way browsers show fingerprints."""
    return ":".join(f"{b:02X}" for b in raw)


def parse_certificate(data: bytes) -> dict:
    """Main entry point: raw bytes in, dictionary of certificate fields out."""
    cert = load_certificate(data)
    try:
        return {
            "version": cert.version.name,
            "subject": cert.subject.rfc4514_string(),
            "subject_common_name": get_common_name(cert.subject),
            "issuer": cert.issuer.rfc4514_string(),
            "issuer_common_name": get_common_name(cert.issuer),
            # Hint only: subject == issuer SUGGESTS self-signed. The real
            # decision is made in Phase 6 by verifying the signature/chain.
            "is_self_issued": cert.subject == cert.issuer,
            "serial_number": format(cert.serial_number, "X"),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "public_key": get_public_key_info(cert),
            "signature": get_signature_info(cert),
            "san": get_san_info(cert),
            "fingerprint_sha256": format_fingerprint(cert.fingerprint(hashes.SHA256())),
        }
    except (ValueError, UnsupportedAlgorithm) as exc:
        # A certificate can decode but still contain a broken extension.
        raise CertificateParseError(
            "The certificate could not be fully read; it may be corrupted."
        ) from exc