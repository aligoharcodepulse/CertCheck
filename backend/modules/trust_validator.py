"""
trust_validator.py - Module 4: certificate chain and trust validation.

Question answered: "Does a valid path of signatures lead from this
certificate to a root we trust?"

NOT answered here: dates (Module 2), hostname (Module 3), key strength
(Module 5) and revocation (not implemented, always NOT_CHECKED).
"""
import functools
from datetime import datetime, timezone

import certifi
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

from modules.certificate_parser import (CertificateParseError, format_fingerprint,
                                        load_certificate)
from modules.statuses import ERROR, FAILED, NOT_CHECKED, PASSED

MAX_CHAIN_LENGTH = 10        # a real chain has 2-4 certificates


# ---------------------------------------------------------------- loading

def load_chain(data: bytes) -> list:
    """Raw file bytes -> [leaf, intermediate, ...]. The FIRST certificate in
    the file is the leaf. A DER file holds exactly one certificate."""
    first = load_certificate(data)            # reuses size / private-key / format guards
    if b"-----BEGIN CERTIFICATE-----" not in data:
        return [first]
    try:
        certs = x509.load_pem_x509_certificates(data)
    except ValueError as exc:
        raise CertificateParseError("The file contains a damaged certificate.") from exc
    if len(certs) > MAX_CHAIN_LENGTH:
        raise CertificateParseError(
            f"The file contains too many certificates (limit {MAX_CHAIN_LENGTH}).")
    return certs


@functools.lru_cache(maxsize=1)
def load_certifi_roots() -> tuple:
    """Load the Mozilla root CA list shipped with certifi (read once, cached)."""
    with open(certifi.where(), "rb") as f:
        return tuple(x509.load_pem_x509_certificates(f.read()))


# ---------------------------------------------------------------- helpers

def is_self_signed(cert: x509.Certificate) -> bool:
    """True only if the certificate's signature verifies with its OWN key.
    Subject == issuer alone is just a hint, so we also check the signature."""
    if cert.subject != cert.issuer:
        return False
    try:
        cert.verify_directly_issued_by(cert)
        return True
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
        return False


def pick_probe_name(leaf: x509.Certificate):
    """The verifier needs a name to check. We take one from the leaf's OWN SAN
    list so that name matching cannot cause a failure here. Hostname checking
    belongs to Module 3. Returns None if the certificate has no usable SAN."""
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for dns in san.get_values_for_type(x509.DNSName):
            name = dns.lower().rstrip(".")
            if name.startswith("*."):                      # wildcard: invent one label
                name = "certcheck-probe" + name[1:]
            return x509.DNSName(name)
        for ip in san.get_values_for_type(x509.IPAddress):
            return x509.IPAddress(ip)
    except (x509.ExtensionNotFound, ValueError):
        pass
    return None


def choose_verification_time(leaf: x509.Certificate, now: datetime):
    """If the leaf is inside its validity period, verify 'now'. Otherwise verify
    at the middle of the leaf's period, so an expired (or not-yet-valid) leaf
    is not ALSO reported as untrusted. Returns (time, was_adjusted)."""
    start, end = leaf.not_valid_before_utc, leaf.not_valid_after_utc
    if start <= now <= end:
        return now, False
    return start + (end - start) / 2, True


def walk_chain(leaf, pool):
    """Follow 'issuer' names upward using only the certificates we have.
    Diagnostic only: it explains a failure, it never grants trust.
    Returns (last_certificate_reached, reached_a_self_issued_root)."""
    current = leaf
    for _ in range(MAX_CHAIN_LENGTH):
        if current.subject == current.issuer:
            return current, True
        parent = next((c for c in pool if c.subject == current.issuer and c != current),
                      None)
        if parent is None:
            return current, False
        current = parent
    return current, False


def describe_chain(certs) -> list:
    """Label each certificate in a verified chain with its role."""
    described = []
    for i, cert in enumerate(certs):
        if i == 0:
            role = "End-entity certificate"
        elif i == len(certs) - 1:
            role = "Root CA"
        else:
            role = "Intermediate CA"
        described.append({
            "role": role,
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "fingerprint_sha256": format_fingerprint(cert.fingerprint(hashes.SHA256())),
        })
    return described


def _result(status, state, message, explanation, **extra):
    """Every outcome returns the same keys. Revocation is ALWAYS NOT_CHECKED."""
    result = {
        "check": "trust",
        "status": status,
        "state": state,
        "message": message,
        "explanation": explanation,
        "chain": [],
        "certificates_provided": 0,
        "trust_store": None,
        "trust_store_size": 0,
        "verified_at": None,
        "verified_at_adjusted": False,
        "technical_detail": None,
        "revocation": {
            "status": NOT_CHECKED,
            "message": "Revocation (CRL/OCSP) is not checked by CertCheck, so a "
                       "trusted certificate may still have been revoked.",
        },
    }
    result.update(extra)
    return result


# ---------------------------------------------------------------- main check

def check_trust(chain_certs: list, trusted_roots=None, now: datetime = None) -> dict:
    """
    chain_certs   : [leaf, intermediate, ...] from load_chain()
    trusted_roots : list of root certificates; None means the certifi bundle
    now           : current time (tests may pass a fixed value)
    """
    if not chain_certs:
        return _result(ERROR, "UNKNOWN", "No certificate was provided.",
                       "Trust validation needs at least one certificate.")
    leaf, intermediates = chain_certs[0], list(chain_certs[1:])
    provided = len(chain_certs)
    now = now or datetime.now(timezone.utc)

    # 1. Load the trust store. No trust store = no verdict (never a pass).
    store_name = "certifi (Mozilla root CAs)" if trusted_roots is None else "custom"
    try:
        roots = load_certifi_roots() if trusted_roots is None else tuple(trusted_roots)
        if not roots:
            raise ValueError("The trust store is empty.")
        store = Store(list(roots))
    except (ValueError, OSError) as exc:
        return _result(ERROR, "NO_TRUST_STORE", "The trust store could not be loaded.",
                       "Without trusted root certificates no certificate can be "
                       "verified, so this check gives no assurance.",
                       certificates_provided=provided, technical_detail=str(exc)[:300])
    info = dict(certificates_provided=provided, trust_store=store_name,
                trust_store_size=len(roots))

    # 2. Self-signed: it vouches for itself, so nobody independent vouched for it.
    if is_self_signed(leaf):
        return _result(
            FAILED, "SELF_SIGNED", "The certificate is self-signed.",
            "This certificate was signed with its own private key, not by a "
            "certificate authority. Anyone can create one for any name, so it "
            "is not trusted unless you installed it manually on purpose.", **info)

    # 3. We need a name for the verifier (see pick_probe_name).
    probe = pick_probe_name(leaf)
    if probe is None:
        return _result(
            ERROR, "NO_NAME_TO_VERIFY", "The chain could not be verified.",
            "The certificate has no usable Subject Alternative Name, which the "
            "web certificate verification policy requires. The chain was not "
            "evaluated, so no trust verdict can be given.", **info)

    # 4. Real path validation: signatures, CA flags, key usage, and so on.
    when, adjusted = choose_verification_time(leaf, now)
    info.update(verified_at=when.isoformat(), verified_at_adjusted=adjusted)
    adjust_note = (" The chain was checked at a date inside the leaf's validity "
                   "period so a date problem is not also counted as a trust "
                   "problem; see the validity check for dates.") if adjusted else ""
    try:
        verifier = PolicyBuilder().store(store).time(when).build_server_verifier(probe)
        verified = verifier.verify(leaf, intermediates)
    except VerificationError as exc:
        detail = str(exc)[:300]
        # 5. Failed: work out WHY, so the explanation is useful.
        end_cert, reached_root = walk_chain(leaf, intermediates + list(roots))
        if not reached_root:
            return _result(
                FAILED, "ISSUER_NOT_FOUND", "The chain is incomplete or the issuer is unknown.",
                "The issuer of one certificate is neither in the supplied chain nor "
                "in the trust store. Either the server did not send its intermediate "
                "certificate (an incomplete chain), or a private or unknown CA "
                "issued it. Browsers may fetch missing intermediates; CertCheck "
                "does not." + adjust_note, technical_detail=detail, **info)
        trusted_prints = {r.fingerprint(hashes.SHA256()) for r in roots}
        if end_cert.fingerprint(hashes.SHA256()) not in trusted_prints:
            return _result(
                FAILED, "UNTRUSTED_ROOT", "The chain ends at a root that is not trusted.",
                "The chain is complete, but its root CA is not in the trust store "
                "(for example a company-internal or test CA)." + adjust_note,
                technical_detail=detail, **info)
        return _result(
            FAILED, "VERIFICATION_FAILED", "The chain reaches a trusted root but is invalid.",
            "A trusted root was reached, but a verification rule failed, such as "
            "a bad signature, an expired intermediate or a policy violation. "
            "See the technical detail." + adjust_note, technical_detail=detail, **info)
    except (ValueError, UnsupportedAlgorithm) as exc:
        return _result(ERROR, "UNKNOWN", "The chain could not be verified.",
                       "The verification could not complete, so no trust verdict "
                       "is given.", technical_detail=str(exc)[:300], **info)

    # 6. Success.
    return _result(
        PASSED, "TRUSTED", "The certificate chains to a trusted root CA.",
        "A valid chain of signatures leads to a root in the trust store. This "
        "shows the issuer is trusted. It does not prove the website is safe, and "
        "revocation was not checked." + adjust_note,
        chain=describe_chain(verified), **info)