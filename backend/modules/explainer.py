"""
explainer.py - explains, in plain language, why a certificate can be
well-formed and in date but still not trusted. It only restates results that
other modules already produced; it performs no checks of its own.
"""
from modules.statuses import ERROR, FAILED, NOT_CHECKED, PASSED

TRUST_REASONS = {
    "SELF_SIGNED": "It is self-signed: it vouches for itself, so no independent "
                   "authority confirmed it.",
    "ISSUER_NOT_FOUND": "The chain is incomplete or the issuer is unknown: either "
                        "the server did not send its intermediate certificate, or "
                        "a private or unknown CA issued it.",
    "UNTRUSTED_ROOT": "The chain is complete but ends at a root CA that is not in "
                      "the trust store.",
    "VERIFICATION_FAILED": "A trusted root was reached, but a verification rule "
                           "failed (for example a bad signature or an expired "
                           "intermediate).",
}


def _d(value):
    return value if isinstance(value, dict) else {}


def build_explanation(validity, domain, trust, signature_check, revocation=None) -> dict:
    validity, domain = _d(validity), _d(domain)
    trust, sig = _d(trust), _d(signature_check)
    status = trust.get("status")

    if status == PASSED:
        headline = "Trusted chain: what that does and does not mean"
    elif status == FAILED:
        headline = "Why a well-formed certificate is still not trusted"
    else:
        headline = "Trust could not be determined"

    points = ["Syntax: the file was parsed successfully, so it is a correctly "
              "structured certificate. This only proves it is well-formed; a "
              "forged certificate parses just as well."]

    if validity.get("message"):
        points.append(f"Dates: {validity['message']} Being in date says nothing "
                      "about who issued the certificate.")
    if sig.get("message"):
        points.append(f"Signatures: {sig['message']}")

    if status == PASSED:
        rev_status = _d(revocation).get("status")
        if rev_status == PASSED:
            tail = ("Revocation was checked and the certificate was not "
                    "reported as revoked.")
        elif rev_status == FAILED:
            tail = "However, the issuer has REVOKED this certificate."
        else:
            tail = ("Revocation was not checked, so the CA may have "
                    "revoked this certificate.")
        points.append("Trust: a chain of signatures leads to a root in the "
                      "trust store. " + tail)
    elif status == FAILED:
        points.append("Trust: " + TRUST_REASONS.get(
            trust.get("state"), "No valid chain to a trusted root was found."))
    elif status in (ERROR, NOT_CHECKED):
        points.append("Trust: the check did not complete, so no trust verdict is given.")
    else:
        points.append("Trust: no trust result was available.")

    if domain.get("status") == FAILED:
        points.append("Name: the domain you asked about is not listed in the "
                      "certificate, so even a trusted certificate would not apply to it.")

    points.append("In short: anyone can create a well-formed, in-date certificate "
                  "for any name. Trust comes only from a signature chain to a root "
                  "you already trust, and even that does not prove a site is safe.")
    return {"headline": headline, "points": points}