"""Tests for Module 6: risk assessment."""
from pathlib import Path

import pytest

from modules.certificate_parser import parse_certificate
from modules.crypto_analyzer import check_crypto
from modules.domain_checker import check_domain
from modules.risk_analyzer import assess_risk
from modules.statuses import ERROR, FAILED, NOT_CHECKED, PASSED, WARNING
from modules.trust_validator import check_trust, load_chain
from modules.validity_checker import check_validity

CERT_DIR = Path(__file__).resolve().parent / "certs"


# ---------- helpers: build module results without needing files ----------

def validity(state="VALID"):
    status = {"VALID": PASSED, "EXPIRING_SOON": WARNING}.get(state, FAILED)
    return {"status": status, "state": state, "message": state}


def domain(state="MATCH_EXACT"):
    status = PASSED if state.startswith("MATCH") else FAILED
    return {"status": status, "state": state, "message": state}


def trust(state="TRUSTED"):
    status = PASSED if state == "TRUSTED" else FAILED
    return {"status": status, "state": state, "message": state,
            "revocation": {"status": NOT_CHECKED}}


def crypto(bits=2048, hash_="sha256", algorithm="RSA", curve=None):
    return check_crypto({
        "public_key": {"algorithm": algorithm, "size_bits": bits, "curve": curve},
        "signature": {"algorithm": "test", "hash": hash_},
    })


def assess(v=None, d=None, t=None, c=None, **kw):
    return assess_risk(v or validity(), d or domain(), t or trust(),
                       c or crypto(), **kw)


def ids(report):
    return [f["id"] for f in report["findings"]]


def file_report(name, domain_name):
    path = CERT_DIR / name
    if not path.exists():
        pytest.fail(f"{name} is missing. Run: python tests\\generate_test_certs.py")
    raw = path.read_bytes()
    parsed = parse_certificate(raw)
    return assess_risk(check_validity(parsed), check_domain(parsed, domain_name),
                       check_trust(load_chain(raw)), check_crypto(parsed))


# ---------- individual deductions ----------

def test_clean_certificate_scores_100_low_risk():
    r = assess()
    assert r["score"] == 100 and r["risk_class"] == "Low Risk"
    assert ids(r) == ["REVOCATION_NOT_CHECKED"]
    assert r["has_critical_findings"] is False and r["assessment_complete"] is True


def test_expired_deducts_40_and_not_expiring_soon():
    r = assess(v=validity("EXPIRED"))
    assert r["score"] == 60 and "EXPIRED" in ids(r)
    assert "EXPIRING_SOON" not in ids(r)


def test_not_yet_valid_deducts_40():
    assert assess(v=validity("NOT_YET_VALID"))["score"] == 60


def test_expiring_soon_deducts_10():
    r = assess(v=validity("EXPIRING_SOON"))
    assert r["score"] == 90 and r["risk_class"] == "Low Risk"


def test_domain_mismatch_deducts_35():
    r = assess(d=domain("MISMATCH"))
    assert r["score"] == 65 and r["risk_class"] == "Medium Risk"


def test_no_san_counts_as_domain_failure():
    assert assess(d=domain("NO_SAN"))["score"] == 65


def test_untrusted_chain_deducts_30():
    assert assess(t=trust("ISSUER_NOT_FOUND"))["score"] == 70


def test_every_trust_failure_costs_30_once():
    for state in ["SELF_SIGNED", "ISSUER_NOT_FOUND", "UNTRUSTED_ROOT",
                  "VERIFICATION_FAILED"]:
        r = assess(t=trust(state))
        assert r["score"] == 70, state
        assert ids(r).count("UNTRUSTED_CHAIN") == 1, state


def test_weak_key_deducts_20_and_is_high_severity():
    r = assess(c=crypto(bits=1024))
    assert r["score"] == 80
    assert [f["severity"] for f in r["findings"] if f["id"] == "WEAK_KEY"] == ["HIGH"]


def test_sha1_signature_deducts_20():
    assert assess(c=crypto(hash_="sha1"))["score"] == 80


def test_weak_key_and_sha1_deduct_40_together():
    r = assess(c=crypto(bits=1024, hash_="sha1"))
    assert r["score"] == 60 and r["risk_class"] == "Medium Risk"


def test_worst_case_is_floored_at_zero():
    r = assess(v=validity("EXPIRED"), d=domain("MISMATCH"), t=trust("SELF_SIGNED"),
               c=crypto(bits=1024, hash_="sha1"))
    assert r["total_deduction"] == 145
    assert r["score"] == 0 and r["risk_class"] == "High Risk"


# ---------- classification and critical override ----------

def test_class_boundaries():
    cases = [(20, 80, "Low Risk"), (21, 79, "Medium Risk"),
             (50, 50, "Medium Risk"), (51, 49, "High Risk")]
    for deduction, score, label in cases:
        r = assess(v=validity("EXPIRING_SOON"), deductions={"EXPIRING_SOON": deduction})
        assert (r["score"], r["risk_class"]) == (score, label), deduction


def test_critical_override_blocks_low_risk():
    r = assess(v=validity("EXPIRED"), deductions={"EXPIRED": 5})
    assert r["score"] == 95                      # arithmetic says Low Risk...
    assert r["risk_class"] == "Medium Risk"      # ...but a critical finding forbids it
    assert r["critical_override_applied"] is True and r["has_critical_findings"] is True


def test_with_default_weights_one_critical_is_never_low_risk():
    for r in [assess(v=validity("EXPIRED")), assess(d=domain("MISMATCH")),
              assess(t=trust("SELF_SIGNED"))]:
        assert r["has_critical_findings"] is True
        assert r["risk_class"] != "Low Risk"


def test_warning_is_not_critical():
    r = assess(v=validity("EXPIRING_SOON"))
    assert r["has_critical_findings"] is False and r["critical_findings"] == []


# ---------- not checked and errors: never a false pass ----------

def test_not_checked_domain_deducts_nothing_but_is_incomplete():
    r = assess(d={"status": NOT_CHECKED, "state": "NOT_CHECKED", "message": "none"})
    finding = next(f for f in r["findings"] if f["id"] == "DOMAIN_NOT_CHECKED")
    assert r["score"] == 100 and finding["deduction"] == 0
    assert finding["severity"] == "INFO"
    assert r["assessment_complete"] is False


def test_error_in_trust_deducts_nothing_but_is_incomplete():
    r = assess(t={"status": ERROR, "state": "UNKNOWN", "message": "boom",
                  "revocation": {"status": NOT_CHECKED}})
    assert "TRUST_ERROR" in ids(r)
    assert r["score"] == 100 and r["assessment_complete"] is False


def test_nothing_checked_means_not_assessed_not_100():
    r = assess_risk(None, None, None, None)
    assert r["score"] is None and r["risk_class"] == "Not Assessed"
    for needed in ["VALIDITY_NOT_CHECKED", "DOMAIN_NOT_CHECKED",
                   "TRUST_NOT_CHECKED", "CRYPTO_NOT_CHECKED"]:
        assert needed in ids(r)


def test_revocation_is_always_listed_as_a_limitation():
    r = assess()
    f = next(f for f in r["findings"] if f["id"] == "REVOCATION_NOT_CHECKED")
    assert f["severity"] == "INFO" and f["deduction"] == 0
    assert "Revocation was not checked" in r["limitations"]


def test_crypto_warning_has_no_deduction():
    r = assess(c=crypto(algorithm="EC", bits=224, curve="secp224r1"))
    f = next(f for f in r["findings"] if f["id"] == "KEY_OUTDATED")
    assert f["severity"] == "WARNING" and f["deduction"] == 0
    assert r["score"] == 100


def test_crypto_part_error_is_reported_not_passed():
    r = assess(c=crypto(hash_=None))             # RSA with unknown signature hash
    assert "SIGNATURE_ERROR" in ids(r)
    assert r["assessment_complete"] is False


# ---------- report quality and arithmetic ----------

def test_critical_findings_are_listed():
    assert "EXPIRED" in assess(v=validity("EXPIRED"))["critical_findings"]


def test_every_finding_has_explanation_and_recommendation():
    r = assess(v=validity("EXPIRED"), d=domain("MISMATCH"), t=trust("SELF_SIGNED"),
               c=crypto(bits=1024, hash_="sha1"))
    for f in r["findings"]:
        assert f["explanation"].strip() and f["recommendation"].strip(), f["id"]


def test_score_equals_100_minus_sum_of_deductions():
    r = assess(v=validity("EXPIRED"), c=crypto(bits=1024))
    assert r["score"] == 100 - sum(f["deduction"] for f in r["findings"]) == 40


def test_self_signed_is_deducted_once_only():
    r = assess(t=trust("SELF_SIGNED"))
    trust_deductions = [f["deduction"] for f in r["findings"] if f["check"] == "trust"]
    assert sum(trust_deductions) == 30 and r["score"] == 70


def test_invalid_input_types_do_not_crash():
    r = assess_risk("x", 5, [], {})
    assert r["score"] is None and r["risk_class"] == "Not Assessed"


# ---------- real generated certificates ----------

def test_file_self_signed_certificate():
    r = file_report("valid_selfsigned.pem", "example.com")
    assert r["score"] == 70 and r["risk_class"] == "Medium Risk"
    assert "UNTRUSTED_CHAIN" in r["critical_findings"]


def test_file_expired_self_signed_certificate():
    r = file_report("expired.pem", "expired.example.com")
    assert r["score"] == 30 and r["risk_class"] == "High Risk"
    assert set(r["critical_findings"]) == {"EXPIRED", "UNTRUSTED_CHAIN"}