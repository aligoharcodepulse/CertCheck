"""
risk_analyzer.py - Module 6: transparent rule-based risk assessment.

Takes the results of the validity, domain, trust and crypto checks and
produces a score, a risk class and a list of explained findings.
It never re-checks anything; it only combines results already produced.

Rules: start at SCORE_START, subtract one deduction per confirmed problem,
never below 0. ERROR / NOT_CHECKED results deduct nothing but are reported
as limitations, and are never treated as a pass.
"""
from config import DEDUCTIONS, LOW_RISK_MIN, MEDIUM_RISK_MIN, SCORE_START
from modules.statuses import ERROR, FAILED, NOT_CHECKED, PASSED, WARNING

CRITICAL, HIGH, WARN, ERR, INFO = "CRITICAL", "HIGH", "WARNING", "ERROR", "INFO"
_RANK = {CRITICAL: 0, HIGH: 1, WARN: 2, ERR: 3, INFO: 4}   # display order

TRUST_ADVICE = {
    "SELF_SIGNED": "Replace it with a certificate issued by a trusted CA "
                   "(for example a free one from Let's Encrypt).",
    "ISSUER_NOT_FOUND": "Make the server send its full chain, including the "
                        "intermediate certificate, or use a publicly trusted CA.",
    "UNTRUSTED_ROOT": "Use a certificate that chains to a publicly trusted "
                      "root, or install the private root only on devices that "
                      "should trust it.",
    "VERIFICATION_FAILED": "Read the technical detail, then reissue the "
                           "certificate or repair the faulty CA certificate.",
}


# ---------------------------------------------------------------- helpers

def _finding(fid, severity, check, title, explanation, recommendation, deduction=0):
    return {"id": fid, "severity": severity, "check": check, "title": title,
            "explanation": explanation, "recommendation": recommendation,
            "deduction": deduction}


def _as_dict(value):
    return value if isinstance(value, dict) else None


def _ran(result) -> bool:
    """Did this check actually produce a pass / fail / warning verdict?"""
    return bool(result) and result.get("status") in (PASSED, FAILED, WARNING)


def _text(result) -> str:
    """Reuse the module's own message and explanation."""
    return f"{result.get('message', '')} {result.get('explanation', '')}".strip()


def _not_run(check, result):
    """A check with no usable result: ERROR if it failed to run, else NOT_CHECKED.
    Neither deducts points, and neither is ever reported as a pass."""
    if result and result.get("status") == ERROR:
        return _finding(
            f"{check.upper()}_ERROR", ERR, check,
            f"{check.capitalize()} check could not be completed",
            _text(result) or "The check tried to run but could not finish.",
            "Resolve the problem described and run the scan again.")
    return _finding(
        f"{check.upper()}_NOT_CHECKED", INFO, check,
        f"{check.capitalize()} check was not performed",
        "This check was not performed, so it gives no assurance either way. "
        "It is not counted as a pass.",
        "Provide the missing input (for example the domain name) and run it again.")


def _summary(result):
    r = _as_dict(result)
    if r is None:
        return {"status": NOT_CHECKED, "state": "NOT_CHECKED",
                "message": "No result was provided."}
    return {"status": r.get("status", NOT_CHECKED), "state": r.get("state"),
            "message": r.get("message")}


# ---------------------------------------------------------------- main

def assess_risk(validity, domain, trust, crypto, deductions=None,
                low_min=LOW_RISK_MIN, medium_min=MEDIUM_RISK_MIN) -> dict:
    """
    validity, domain, trust, crypto : result dictionaries from modules 2-5
                                      (None = that check was not run)
    deductions : optional overrides of the default weights (used by tests)
    """
    weights = {**DEDUCTIONS, **(deductions or {})}
    v, d, t, c = (_as_dict(x) for x in (validity, domain, trust, crypto))
    findings = []
    ran = 0                                  # how many of the 4 checks gave a verdict

    # ---- 1. validity: one state only, so these are mutually exclusive
    if not _ran(v):
        findings.append(_not_run("validity", v))
    else:
        ran += 1
        state = v.get("state")
        if state == "EXPIRED":
            findings.append(_finding(
                "EXPIRED", CRITICAL, "validity", "Certificate has expired", _text(v),
                "Renew the certificate and install the new one. Consider "
                "automatic renewal (for example ACME).", weights["EXPIRED"]))
        elif state == "NOT_YET_VALID":
            findings.append(_finding(
                "NOT_YET_VALID", CRITICAL, "validity", "Certificate is not valid yet",
                _text(v), "Check this computer's clock, or reissue the "
                "certificate with the correct start date.", weights["NOT_YET_VALID"]))
        elif state == "EXPIRING_SOON":
            findings.append(_finding(
                "EXPIRING_SOON", WARN, "validity", "Certificate expires soon", _text(v),
                "Renew before the expiry date and set up expiry monitoring.",
                weights["EXPIRING_SOON"]))
        elif v["status"] != PASSED:
            findings.append(_finding(
                "VALIDITY_UNRECOGNIZED", ERR, "validity",
                "Validity result was not understood", _text(v),
                "Run the scan again."))

    # ---- 2. domain: mismatch and missing SAN both mean the name is not covered
    if not _ran(d):
        findings.append(_not_run("domain", d))
    else:
        ran += 1
        if d["status"] == FAILED:
            findings.append(_finding(
                "DOMAIN_MISMATCH", CRITICAL, "domain",
                "Domain does not match the certificate", _text(d),
                "Use a certificate whose Subject Alternative Names include "
                "this domain, or connect to the correct hostname.",
                weights["DOMAIN_MISMATCH"]))

    # ---- 3. trust: ANY trust failure costs the same single deduction
    if not _ran(t):
        findings.append(_not_run("trust", t))
    else:
        ran += 1
        if t["status"] == FAILED:
            findings.append(_finding(
                "UNTRUSTED_CHAIN", CRITICAL, "trust",
                "Certificate chain is not trusted", _text(t),
                TRUST_ADVICE.get(t.get("state"),
                                 "Use a certificate from a trusted CA."),
                weights["UNTRUSTED_CHAIN"]))

    # ---- 4. crypto: two independent flags, plus per-part errors / warnings
    key_part = c.get("key") if c else None
    sig_part = c.get("signature") if c else None
    if not (isinstance(key_part, dict) and isinstance(sig_part, dict)):
        findings.append(_not_run("crypto", c))
    else:
        if any(p.get("status") in (PASSED, FAILED, WARNING) for p in (key_part, sig_part)):
            ran += 1
        if c.get("weak_key") is True:
            findings.append(_finding(
                "WEAK_KEY", HIGH, "crypto", "Weak public key", _text(key_part),
                "Generate a new key pair (RSA 2048 bits or more, or EC P-256 "
                "or more) and reissue the certificate.", weights["WEAK_KEY"]))
        if c.get("weak_signature") is True:
            findings.append(_finding(
                "WEAK_SIGNATURE", HIGH, "crypto", "Weak signature algorithm",
                _text(sig_part), "Reissue the certificate signed with SHA-256 "
                "or stronger.", weights["WEAK_SIGNATURE"]))
        for part, prefix, label in ((key_part, "KEY", "Public key"),
                                    (sig_part, "SIGNATURE", "Signature algorithm")):
            if part.get("status") == ERROR:
                findings.append(_finding(
                    f"{prefix}_ERROR", ERR, "crypto",
                    f"{label} could not be analyzed", _text(part),
                    "Re-run the scan; the data may be incomplete."))
            elif part.get("status") == WARNING:
                findings.append(_finding(
                    f"{prefix}_OUTDATED", WARN, "crypto",
                    f"{label} is outdated", _text(part),
                    "Plan to move to a currently recommended algorithm."))

    # ---- 5. revocation: revoked is critical; an unusable answer is an error;
    #         "not checked" is a visible limitation. Only a verified "not revoked"
    #         produces no finding.
    revocation = _as_dict((t or {}).get("revocation")) or {}
    rev_status = revocation.get("status")
    if rev_status == FAILED:
        findings.append(_finding(
            "REVOKED", CRITICAL, "revocation", "Certificate has been revoked",
            revocation.get("message") or "The issuer has revoked this certificate.",
            "Stop using this certificate. Generate a new key pair and obtain a "
            "replacement from the CA.", weights["REVOKED"]))
    elif rev_status == ERROR:
        findings.append(_finding(
            "REVOCATION_ERROR", ERR, "revocation",
            "Revocation status could not be determined",
            revocation.get("message") or "No valid revocation answer was received.",
            "Run the scan again later, or check the status with the CA directly."))
    elif rev_status != PASSED:
        findings.append(_finding(
            "REVOCATION_NOT_CHECKED", INFO, "revocation",
            "Revocation was not checked",
            revocation.get("message") or "Revocation status was not determined, "
            "so even a trusted certificate may have been revoked by its CA.",
            "Check revocation status with the CA (OCSP or CRL)."))

    findings.sort(key=lambda f: _RANK[f["severity"]])

    # ---- score and class
    total = sum(f["deduction"] for f in findings)
    critical_ids = [f["id"] for f in findings if f["severity"] == CRITICAL]
    override = False
    if ran == 0:
        score, risk_class = None, "Not Assessed"      # nothing ran: no score at all
    else:
        score = max(0, SCORE_START - total)
        if score >= low_min:
            risk_class = "Low Risk"
        elif score >= medium_min:
            risk_class = "Medium Risk"
        else:
            risk_class = "High Risk"
        # Critical override: a critical failure can never be labelled Low Risk.
        if critical_ids and risk_class == "Low Risk":
            risk_class, override = "Medium Risk", True

    gaps = [f for f in findings
            if f["severity"] in (ERR, INFO) and f["id"] != "REVOCATION_NOT_CHECKED"]
    return {
        "score": score,
        "max_score": SCORE_START,
        "total_deduction": total,
        "risk_class": risk_class,
        "has_critical_findings": bool(critical_ids),
        "critical_findings": critical_ids,
        "critical_override_applied": override,
        "assessment_complete": not gaps,
        "limitations": [f["title"] for f in findings if f["severity"] in (ERR, INFO)],
        "findings": findings,
        "checks": {"validity": _summary(v), "domain": _summary(d),
                   "trust": _summary(t), "crypto": _summary(c),
                   "revocation": {"status": revocation.get("status", NOT_CHECKED)}},
        "scoring_note": "Project-defined scoring rules, not an industry "
                        "standard. A high score does not mean a website is safe.",
    }