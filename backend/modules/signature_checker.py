"""
signature_checker.py - verifies the signature on each certificate in a chain.

Question answered: "Was each certificate really signed by the key of the
issuer it names, and not altered?"
NOT answered here: whether that issuer is TRUSTED (trust_validator does that).
The result is informational and is not scored, because a broken signature
already makes the trust check fail.
"""
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from modules.statuses import ERROR, FAILED, NOT_CHECKED, PASSED, WARNING
from modules.trust_validator import MAX_CHAIN_LENGTH, load_certifi_roots

EXPLANATION = ("A signature check shows that a certificate was signed by the key "
               "of the issuer it names and was not altered. It does not show that "
               "the issuer is trusted; that is judged by the trust check.")


def _link(cert, status, state, detail):
    return {"subject": cert.subject.rfc4514_string()[:300],
            "issuer": cert.issuer.rfc4514_string()[:300],
            "status": status, "state": state, "detail": detail}


def _verifies(cert, candidate) -> bool:
    try:
        cert.verify_directly_issued_by(candidate)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def _result(status, state, message, links):
    return {"check": "signature", "status": status, "state": state,
            "message": message, "explanation": EXPLANATION, "links": links}


def check_signatures(chain_certs, trusted_roots=None) -> dict:
    """chain_certs: [leaf, intermediate, ...]; trusted_roots: None = certifi."""
    certs = list(chain_certs or [])[:MAX_CHAIN_LENGTH]
    if not certs:
        return _result(ERROR, "UNKNOWN", "No certificate was provided.", [])

    try:
        roots = load_certifi_roots() if trusted_roots is None else tuple(trusted_roots)
    except (OSError, ValueError):
        roots = ()
    pool = certs + list(roots)

    links = []
    for cert in certs:
        self_issued = cert.subject == cert.issuer
        candidates = ([cert] if self_issued else
                      [c for c in pool if c.subject == cert.issuer and c != cert])
        if not candidates:
            links.append(_link(cert, NOT_CHECKED, "ISSUER_NOT_AVAILABLE",
                               "The issuer's certificate was not supplied and is not "
                               "in the trust store, so the signature could not be verified."))
            continue
        try:
            ok = any(_verifies(cert, c) for c in candidates)
        except UnsupportedAlgorithm:
            links.append(_link(cert, ERROR, "UNSUPPORTED",
                               "The signature algorithm could not be processed."))
            continue
        if ok and self_issued:
            links.append(_link(cert, PASSED, "SELF_SIGNATURE_VALID",
                               "The signature verifies with the certificate's own key. "
                               "This proves the holder has the key, not that any "
                               "authority vouched for it."))
        elif ok:
            links.append(_link(cert, PASSED, "SIGNATURE_VALID",
                               "The signature verifies with the issuer certificate's key."))
        else:
            links.append(_link(cert, FAILED, "SIGNATURE_INVALID",
                               "An issuer with the matching name was found, but the "
                               "signature does not verify with its key. The certificate "
                               "may be forged or altered."))

    statuses = [x["status"] for x in links]
    if FAILED in statuses:
        return _result(FAILED, "INVALID_SIGNATURE",
                       "At least one signature did not verify.", links)
    if ERROR in statuses:
        return _result(ERROR, "UNKNOWN", "A signature could not be processed.", links)
    if all(s == PASSED for s in statuses):
        return _result(PASSED, "ALL_VERIFIED",
                       f"All {len(links)} signature(s) in the chain verified.", links)
    if PASSED not in statuses:
        return _result(NOT_CHECKED, "NOT_CHECKED",
                       "No signature could be verified because no issuer certificate "
                       "was available.", links)
    return _result(WARNING, "PARTIAL",
                   "Some signatures verified; others could not be checked "
                   "because the issuer certificate was not available.", links)