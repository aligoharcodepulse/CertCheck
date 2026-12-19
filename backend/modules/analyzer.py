"""
analyzer.py - orchestrator: runs the analysis modules on one certificate.

No Flask code in here, so the same function can serve the upload API and
the live scanner.
"""
from modules.certificate_parser import parse_certificate
from modules.crypto_analyzer import check_crypto
from modules.domain_checker import check_domain
from modules.explainer import build_explanation
from modules.revocation_checker import check_revocation
from modules.risk_analyzer import assess_risk
from modules.signature_checker import check_signatures
from modules.trust_validator import check_trust, load_chain
from modules.validity_checker import check_validity


def analyze_certificate(raw: bytes, domain=None, source="uploaded certificate",
                        trusted_roots=None, revocation_fetch=None) -> dict:
    """
    raw              : certificate file bytes (PEM, DER, or a PEM bundle)
    domain           : domain to verify, or None (domain check is then NOT_CHECKED)
    source           : label shown in the report (file name or domain)
    trusted_roots    : None = certifi bundle; tests pass their own root
    revocation_fetch : None = the SSRF-safe downloader; tests pass a fake
    Raises CertificateParseError if the input is not a usable certificate.
    """
    parsed = parse_certificate(raw)      # the FIRST certificate in the file
    chain = load_chain(raw)              # all certificates; first one is the leaf

    validity = check_validity(parsed)
    domain_result = check_domain(parsed, domain)
    trust = check_trust(chain, trusted_roots=trusted_roots)
    crypto = check_crypto(parsed)
    signature_check = check_signatures(chain, trusted_roots=trusted_roots)
    revocation = check_revocation(chain, trusted_roots=trusted_roots, fetch=revocation_fetch)

    # Replace the trust module's placeholder with the real revocation result, so
    # the dashboard, the PDF and the risk engine all read the same truth.
    trust["revocation"] = {"status": revocation["status"], "state": revocation["state"],
                           "message": revocation["message"]}

    # The signature result is informational (a bad signature already fails trust).
    risk = assess_risk(validity, domain_result, trust, crypto)
    explanation = build_explanation(validity, domain_result, trust, signature_check,
                                    revocation)
    return {
        "source": source,
        "certificate": parsed,
        "validity": validity,
        "domain": domain_result,
        "trust": trust,
        "signature_check": signature_check,
        "revocation": revocation,
        "crypto": crypto,
        "risk": risk,
        "explanation": explanation,
    }