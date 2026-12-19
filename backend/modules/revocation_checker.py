"""
revocation_checker.py - Module 10: has the issuer withdrawn this certificate?

Order: OCSP first, then CRL. An answer counts ONLY if its signature verifies
with the issuer's key (or an authorised delegated responder), it is about
this certificate, and it is fresh. Anything else is "inconclusive", and if
nothing conclusive arrives the result is ERROR, never PASSED.
"""
import logging
import time
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID

import config
from modules.safe_fetch import RevocationFetchError, fetch_url
from modules.statuses import ERROR, FAILED, NOT_CHECKED, PASSED
from modules.trust_validator import is_self_signed, load_certifi_roots

log = logging.getLogger(__name__)
CLOCK_SKEW = timedelta(minutes=5)
MAX_AGE_WITHOUT_NEXT_UPDATE = timedelta(days=7)
CRYPTO_ERRORS = (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm)

EXPLANATION = ("A certificate can be withdrawn by its issuer before it expires. "
               "OCSP asks the issuer about one certificate; a CRL is a signed list "
               "of withdrawn certificates. An answer only counts if its signature "
               "verifies and it is fresh. 'Not revoked' is the issuer's answer at "
               "this moment and does not prove a site is safe.")


class _Inconclusive(Exception):
    """An answer was received or attempted but cannot be relied on."""


# ---------------------------------------------------------------- helpers

def _result(status, state, message, method=None, attempts=None,
            revoked_at=None, reason=None):
    return {"check": "revocation", "status": status, "state": state,
            "method": method, "message": message, "explanation": EXPLANATION,
            "revoked_at": revoked_at, "reason": reason, "attempts": attempts or []}


def _not_checked(state, reason, attempts=None):
    return _result(NOT_CHECKED, state,
                   f"Revocation was not checked by CertCheck: {reason}", attempts=attempts)


def _attempt(method, url, outcome, detail):
    return {"method": method, "url": str(url)[:200], "outcome": outcome,
            "detail": str(detail)[:300]}


def _find_issuer(leaf, pool):
    for cand in pool:
        if cand.subject == leaf.issuer and cand != leaf:
            try:
                leaf.verify_directly_issued_by(cand)
                return cand
            except CRYPTO_ERRORS:
                continue
    return None


def get_endpoints(leaf):
    """Return (ocsp_urls, crl_urls) listed inside the certificate."""
    ocsp_urls, crl_urls = [], []
    try:
        aia = leaf.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
        for desc in aia:
            if (desc.access_method == AuthorityInformationAccessOID.OCSP
                    and isinstance(desc.access_location, x509.UniformResourceIdentifier)):
                ocsp_urls.append(desc.access_location.value)
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError):
        pass
    try:
        points = leaf.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        for point in points:
            for name in point.full_name or []:
                if isinstance(name, x509.UniformResourceIdentifier):
                    crl_urls.append(name.value)
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError):
        pass
    return list(dict.fromkeys(ocsp_urls)), list(dict.fromkeys(crl_urls))


def _verify_signature(public_key, signature, data, hash_alg):
    if isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(signature, data, padding.PKCS1v15(), hash_alg)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, data, ec.ECDSA(hash_alg))
    elif isinstance(public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        public_key.verify(signature, data)
    else:
        raise UnsupportedAlgorithm("unsupported responder key type")


# ---------------------------------------------------------------- OCSP

def _ocsp_signature_ok(resp, issuer, now):
    """Signed by the issuer itself, or by a delegated responder certificate that
    the issuer signed, that is in date, and that has the OCSP-signing purpose."""
    signers = [issuer]
    for cand in resp.certificates:
        if cand == issuer:
            continue
        try:
            cand.verify_directly_issued_by(issuer)
            eku = cand.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            in_date = cand.not_valid_before_utc <= now <= cand.not_valid_after_utc
            if in_date and ExtendedKeyUsageOID.OCSP_SIGNING in eku:
                signers.append(cand)
        except CRYPTO_ERRORS + (x509.ExtensionNotFound,):
            continue
    for signer in signers:
        try:
            _verify_signature(signer.public_key(), resp.signature,
                              resp.tbs_response_bytes, resp.signature_hash_algorithm)
            return True
        except CRYPTO_ERRORS:
            continue
    return False


def _check_ocsp(leaf, issuer, url, fetch, now):
    try:
        request = ocsp.OCSPRequestBuilder().add_certificate(
            leaf, issuer, hashes.SHA1()).build()      # SHA-1 only names the certificate here
        body = request.public_bytes(serialization.Encoding.DER)
    except CRYPTO_ERRORS:
        raise _Inconclusive("The OCSP request could not be built.")

    data = fetch(url, method="POST", body=body, content_type="application/ocsp-request",
                 max_bytes=config.MAX_OCSP_BYTES)
    try:
        resp = ocsp.load_der_ocsp_response(data)
    except ValueError:
        raise _Inconclusive("The reply is not a valid OCSP response.")
    if resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        raise _Inconclusive(f"The responder answered '{resp.response_status.name}'.")
    if not _ocsp_signature_ok(resp, issuer, now):
        raise _Inconclusive("The response signature could not be verified with the "
                            "issuer's key or an authorised responder.")

    # The answer must be about THIS certificate and THIS issuer.
    try:
        digest = hashes.Hash(resp.hash_algorithm)
        digest.update(leaf.issuer.public_bytes())
        name_hash_ok = digest.finalize() == resp.issuer_name_hash
    except CRYPTO_ERRORS:
        name_hash_ok = False
    if resp.serial_number != leaf.serial_number or not name_hash_ok:
        raise _Inconclusive("The response is about a different certificate.")

    # Freshness.
    if resp.this_update_utc > now + CLOCK_SKEW:
        raise _Inconclusive("The response is dated in the future.")
    if resp.next_update_utc is not None:
        if resp.next_update_utc < now - CLOCK_SKEW:
            raise _Inconclusive("The response is out of date.")
    elif now - resp.this_update_utc > MAX_AGE_WITHOUT_NEXT_UPDATE:
        raise _Inconclusive("The response is old and has no expiry time.")

    if resp.certificate_status == ocsp.OCSPCertStatus.GOOD:
        return "GOOD", None, None
    if resp.certificate_status == ocsp.OCSPCertStatus.REVOKED:
        when = resp.revocation_time_utc
        reason = resp.revocation_reason.name if resp.revocation_reason else None
        return "REVOKED", (when.isoformat() if when else None), reason
    raise _Inconclusive("The responder does not know this certificate (status UNKNOWN).")


# ---------------------------------------------------------------- CRL

def _check_crl(leaf, issuer, url, fetch, now):
    data = fetch(url, method="GET", body=None, content_type=None,
                 max_bytes=config.MAX_CRL_BYTES)
    try:
        if data.lstrip().startswith(b"-----BEGIN"):
            crl = x509.load_pem_x509_crl(data)
        else:
            crl = x509.load_der_x509_crl(data)
    except ValueError:
        raise _Inconclusive("The download is not a valid CRL.")
    if crl.issuer != issuer.subject:
        raise _Inconclusive("The CRL was issued by a different authority.")
    try:
        signature_ok = crl.is_signature_valid(issuer.public_key())
    except CRYPTO_ERRORS:
        signature_ok = False
    if not signature_ok:
        raise _Inconclusive("The CRL signature does not verify with the issuer's key.")
    try:
        crl.extensions.get_extension_for_class(x509.DeltaCRLIndicator)
        raise _Inconclusive("This is a delta CRL, which CertCheck does not support.")
    except x509.ExtensionNotFound:
        pass
    if crl.next_update_utc is None or crl.next_update_utc < now - CLOCK_SKEW:
        raise _Inconclusive("The CRL is out of date.")
    if crl.last_update_utc > now + CLOCK_SKEW:
        raise _Inconclusive("The CRL is dated in the future.")

    entry = crl.get_revoked_certificate_by_serial_number(leaf.serial_number)
    if entry is None:
        return "GOOD", None, None
    return "REVOKED", entry.revocation_date_utc.isoformat(), None


# ---------------------------------------------------------------- main

def check_revocation(chain_certs, trusted_roots=None, fetch=None, now=None) -> dict:
    """
    chain_certs   : [leaf, issuer, ...] (the leaf is the certificate checked)
    trusted_roots : where to look for the issuer if it was not supplied
                    (None = certifi bundle)
    fetch         : function used to download (tests pass a fake; the default
                    is the SSRF-safe fetch_url)
    """
    fetch = fetch or fetch_url
    now = now or datetime.now(timezone.utc)

    if not config.REVOCATION_ENABLED:
        return _not_checked("DISABLED", "revocation checking is switched off.")
    certs = list(chain_certs or [])
    if not certs:
        return _result(ERROR, "UNKNOWN", "No certificate was provided.")
    leaf = certs[0]

    if is_self_signed(leaf):
        return _not_checked("NOT_APPLICABLE",
                            "a self-signed certificate has no separate issuer to ask.")
    try:
        roots = load_certifi_roots() if trusted_roots is None else tuple(trusted_roots)
    except (OSError, ValueError):
        roots = ()
    issuer = _find_issuer(leaf, certs[1:] + list(roots))
    if issuer is None:
        return _not_checked("NO_ISSUER", "the issuer's certificate was not supplied and "
                            "is not in the trust store, and OCSP/CRL need it.")

    ocsp_urls, crl_urls = get_endpoints(leaf)
    if not ocsp_urls and not crl_urls:
        return _not_checked("NO_ENDPOINTS", "the certificate lists no OCSP or CRL address.")
    ocsp_http = [u for u in ocsp_urls if u.lower().startswith("http://")]
    crl_http = [u for u in crl_urls if u.lower().startswith("http://")]
    if not ocsp_http and not crl_http:
        return _not_checked("NO_SUPPORTED_ENDPOINTS",
                            "the listed addresses use https or ldap, which are not supported.")

    limit = config.REVOCATION_MAX_URLS
    plan = ([("OCSP", u) for u in ocsp_http[:limit]]
            + [("CRL", u) for u in crl_http[:limit]])
    deadline = time.monotonic() + config.REVOCATION_TOTAL_SECONDS
    attempts = []

    for method, url in plan:
        if time.monotonic() > deadline:
            attempts.append(_attempt(method, url, "SKIPPED", "The time budget was used up."))
            continue
        try:
            check = _check_ocsp if method == "OCSP" else _check_crl
            verdict, revoked_at, reason = check(leaf, issuer, url, fetch, now)
        except _Inconclusive as exc:
            attempts.append(_attempt(method, url, "INCONCLUSIVE", exc))
            continue
        except RevocationFetchError as exc:
            attempts.append(_attempt(method, url, "FETCH_FAILED", exc.message))
            continue
        except Exception:                       # revocation must never hide the main analysis
            log.exception("Unexpected error during revocation check")
            attempts.append(_attempt(method, url, "INCONCLUSIVE", "An unexpected error occurred."))
            continue

        attempts.append(_attempt(method, url, verdict, "Verified answer received."))
        if verdict == "REVOKED":
            detail = f" on {revoked_at}" if revoked_at else ""
            why = f" (reason: {reason})" if reason else ""
            return _result(FAILED, "REVOKED",
                           f"The certificate has been REVOKED by its issuer{detail}{why}.",
                           method, attempts, revoked_at, reason)
        source = "The OCSP responder reports" if method == "OCSP" else "The CRL does not list"
        tail = " the certificate as good." if method == "OCSP" else " this certificate."
        return _result(PASSED, "GOOD", f"Not revoked: {source}{tail}", method, attempts)

    return _result(ERROR, "NO_ANSWER",
                   "Revocation could not be determined: no responder gave a valid, fresh, "
                   "correctly signed answer. This is NOT a pass.", attempts=attempts)