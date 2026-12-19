"""Tests for Phase 16: OCSP / CRL revocation checking. No internet needed:
a fake downloader returns responses signed by a CA built in memory."""
import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import (AuthorityInformationAccessOID,
                                   ExtendedKeyUsageOID, NameOID)

import config
from modules.analyzer import analyze_certificate
from modules.revocation_checker import check_revocation
from modules.risk_analyzer import assess_risk
from modules.crypto_analyzer import check_crypto
from modules.safe_fetch import RevocationFetchError
from modules.statuses import ERROR, FAILED, NOT_CHECKED, PASSED

PEM, DER = serialization.Encoding.PEM, serialization.Encoding.DER
OCSP_URL = "http://ocsp.test.example/ocsp"
CRL_URL = "http://crl.test.example/ca.crl"

ROOT_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
LEAF_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def now():
    return dt.datetime.now(dt.timezone.utc)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def key_usage(ca):
    return x509.KeyUsage(digital_signature=not ca, content_commitment=False,
                         key_encipherment=False, data_encipherment=False,
                         key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                         encipher_only=False, decipher_only=False)


def make_root():
    return (x509.CertificateBuilder()
            .subject_name(name("Test Root")).issuer_name(name("Test Root"))
            .public_key(ROOT_KEY.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now() - dt.timedelta(days=400))
            .not_valid_after(now() + dt.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(key_usage(True), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ROOT_KEY.public_key()),
                           critical=False)
            .sign(ROOT_KEY, hashes.SHA256()))


def make_leaf(root, ocsp_urls=(OCSP_URL,), crl_urls=(CRL_URL,)):
    b = (x509.CertificateBuilder()
         .subject_name(name("revoke.example.com")).issuer_name(root.subject)
         .public_key(LEAF_KEY.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now() - dt.timedelta(days=1))
         .not_valid_after(now() + dt.timedelta(days=90))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(key_usage(False), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("revoke.example.com")]),
                        critical=False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(LEAF_KEY.public_key()),
                        critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
             ROOT_KEY.public_key()), critical=False))
    if ocsp_urls:
        b = b.add_extension(x509.AuthorityInformationAccess([
            x509.AccessDescription(AuthorityInformationAccessOID.OCSP,
                                   x509.UniformResourceIdentifier(u)) for u in ocsp_urls]),
            critical=False)
    if crl_urls:
        b = b.add_extension(x509.CRLDistributionPoints([
            x509.DistributionPoint(full_name=[x509.UniformResourceIdentifier(u)],
                                   relative_name=None, reasons=None, crl_issuer=None)
            for u in crl_urls]), critical=False)
    return b.sign(ROOT_KEY, hashes.SHA256())


def make_responder(root, with_eku=True):
    b = (x509.CertificateBuilder()
         .subject_name(name("Test OCSP Responder")).issuer_name(root.subject)
         .public_key(OTHER_KEY.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now() - dt.timedelta(days=1))
         .not_valid_after(now() + dt.timedelta(days=30)))
    if with_eku:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]),
                            critical=False)
    return b.sign(ROOT_KEY, hashes.SHA256())


def ocsp_bytes(leaf, root, status=ocsp.OCSPCertStatus.GOOD, signer_key=ROOT_KEY,
               responder_cert=None, extra_certs=(), about=None,
               this_update=None, next_update=None):
    revoked = status == ocsp.OCSPCertStatus.REVOKED
    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=about or leaf, issuer=root, algorithm=hashes.SHA1(), cert_status=status,
        this_update=this_update or now() - dt.timedelta(hours=1),
        next_update=next_update or now() + dt.timedelta(days=1),
        revocation_time=(now() - dt.timedelta(days=2)) if revoked else None,
        revocation_reason=x509.ReasonFlags.key_compromise if revoked else None)
    builder = builder.responder_id(ocsp.OCSPResponderEncoding.HASH, responder_cert or root)
    if extra_certs:
        builder = builder.certificates(list(extra_certs))
    return builder.sign(signer_key, hashes.SHA256()).public_bytes(DER)


def crl_bytes(root, leaf=None, revoked=False, signer_key=ROOT_KEY, next_update=None):
    last = (next_update - dt.timedelta(days=2)) if next_update else now() - dt.timedelta(hours=1)
    b = (x509.CertificateRevocationListBuilder().issuer_name(root.subject)
         .last_update(last).next_update(next_update or now() + dt.timedelta(days=1)))
    if revoked:
        b = b.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(leaf.serial_number)
            .revocation_date(now() - dt.timedelta(days=1)).build())
    return b.sign(signer_key, hashes.SHA256()).public_bytes(DER)


class FakeFetch:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def __call__(self, url, method="GET", body=None, content_type=None, max_bytes=None):
        self.calls.append((url, method, body))
        answer = self.responses.get(url)
        if answer is None:
            raise RevocationFetchError("CONNECT_FAILED", "Could not connect.")
        if isinstance(answer, Exception):
            raise answer
        return answer


def run(leaf, root, responses, **kw):
    fetch = FakeFetch(responses)
    return check_revocation([leaf], trusted_roots=[root], fetch=fetch, **kw), fetch


@pytest.fixture
def pki():
    root = make_root()
    return root, make_leaf(root)


# ---------------------------------------------------------------- OCSP

def test_ocsp_good_is_passed_and_crl_is_not_fetched(pki):
    root, leaf = pki
    r, fetch = run(leaf, root, {OCSP_URL: ocsp_bytes(leaf, root)})
    assert r["status"] == PASSED and r["state"] == "GOOD" and r["method"] == "OCSP"
    assert [c[0] for c in fetch.calls] == [OCSP_URL]


def test_ocsp_request_is_a_post_naming_our_certificate(pki):
    root, leaf = pki
    _, fetch = run(leaf, root, {OCSP_URL: ocsp_bytes(leaf, root)})
    url, method, body = fetch.calls[0]
    assert method == "POST"
    assert ocsp.load_der_ocsp_request(body).serial_number == leaf.serial_number


def test_ocsp_revoked_is_failed(pki):
    root, leaf = pki
    r, _ = run(leaf, root, {OCSP_URL: ocsp_bytes(leaf, root, ocsp.OCSPCertStatus.REVOKED)})
    assert r["status"] == FAILED and r["state"] == "REVOKED"
    assert r["reason"] == "key_compromise" and r["revoked_at"]


def test_ocsp_with_wrong_signature_is_not_trusted(pki):
    root, leaf = pki
    fake_responder = make_responder(root)        # public key belongs to OTHER_KEY
    # Signed by OTHER_KEY, but the responder certificate is NOT included in the
    # response, so the checker only tries the issuer's key and must reject it.
    data = ocsp_bytes(leaf, root, signer_key=OTHER_KEY, responder_cert=fake_responder)
    r, _ = run(leaf, root, {OCSP_URL: data})
    assert r["status"] == ERROR and r["state"] == "NO_ANSWER"
    assert r["attempts"][0]["outcome"] == "INCONCLUSIVE"


def test_ocsp_about_another_certificate_is_rejected(pki):
    root, leaf = pki
    other = make_leaf(root)
    r, _ = run(leaf, root, {OCSP_URL: ocsp_bytes(leaf, root, about=other)})
    assert r["status"] == ERROR


def test_stale_ocsp_response_is_rejected(pki):
    root, leaf = pki
    stale = ocsp_bytes(leaf, root, this_update=now() - dt.timedelta(days=3),
                       next_update=now() - dt.timedelta(days=1))
    assert run(leaf, root, {OCSP_URL: stale})[0]["status"] == ERROR


def test_ocsp_unauthorized_falls_back_to_crl(pki):
    root, leaf = pki
    refused = ocsp.OCSPResponseBuilder.build_unsuccessful(
        ocsp.OCSPResponseStatus.UNAUTHORIZED).public_bytes(DER)
    r, fetch = run(leaf, root, {OCSP_URL: refused, CRL_URL: crl_bytes(root)})
    assert r["status"] == PASSED and r["method"] == "CRL"
    assert [a["method"] for a in r["attempts"]] == ["OCSP", "CRL"]


def test_ocsp_unknown_status_is_inconclusive(pki):
    root, leaf = pki
    unknown = ocsp_bytes(leaf, root, ocsp.OCSPCertStatus.UNKNOWN)
    assert run(leaf, root, {OCSP_URL: unknown})[0]["status"] == ERROR


def test_delegated_responder_is_accepted(pki):
    root, leaf = pki
    responder = make_responder(root)
    data = ocsp_bytes(leaf, root, signer_key=OTHER_KEY, responder_cert=responder,
                      extra_certs=[responder])
    assert run(leaf, root, {OCSP_URL: data})[0]["status"] == PASSED


def test_delegated_responder_without_ocsp_signing_purpose_is_rejected(pki):
    root, leaf = pki
    responder = make_responder(root, with_eku=False)
    data = ocsp_bytes(leaf, root, signer_key=OTHER_KEY, responder_cert=responder,
                      extra_certs=[responder])
    assert run(leaf, root, {OCSP_URL: data})[0]["status"] == ERROR


# ---------------------------------------------------------------- CRL

def test_crl_good_when_certificate_has_no_ocsp_address():
    root = make_root()
    leaf = make_leaf(root, ocsp_urls=())
    r, _ = run(leaf, root, {CRL_URL: crl_bytes(root)})
    assert r["status"] == PASSED and r["method"] == "CRL"


def test_crl_listing_the_serial_means_revoked():
    root = make_root()
    leaf = make_leaf(root, ocsp_urls=())
    r, _ = run(leaf, root, {CRL_URL: crl_bytes(root, leaf, revoked=True)})
    assert r["status"] == FAILED and r["state"] == "REVOKED" and r["method"] == "CRL"


def test_crl_with_wrong_signature_is_rejected():
    root = make_root()
    leaf = make_leaf(root, ocsp_urls=())
    forged = crl_bytes(root, leaf, revoked=False, signer_key=OTHER_KEY)
    assert run(leaf, root, {CRL_URL: forged})[0]["status"] == ERROR


def test_stale_crl_is_rejected():
    root = make_root()
    leaf = make_leaf(root, ocsp_urls=())
    stale = crl_bytes(root, next_update=now() - dt.timedelta(days=1))
    assert run(leaf, root, {CRL_URL: stale})[0]["status"] == ERROR


# ---------------------------------------------------------------- not checked

def test_no_endpoints_is_not_checked_and_makes_no_requests():
    root = make_root()
    leaf = make_leaf(root, ocsp_urls=(), crl_urls=())
    r, fetch = run(leaf, root, {})
    assert r["status"] == NOT_CHECKED and r["state"] == "NO_ENDPOINTS"
    assert fetch.calls == []


def test_self_signed_is_not_applicable():
    root = make_root()
    fetch = FakeFetch({})
    r = check_revocation([root], trusted_roots=[], fetch=fetch)
    assert r["status"] == NOT_CHECKED and r["state"] == "NOT_APPLICABLE"
    assert fetch.calls == []


def test_missing_issuer_is_not_checked(pki):
    root, leaf = pki
    fetch = FakeFetch({})
    r = check_revocation([leaf], trusted_roots=[], fetch=fetch)
    assert r["status"] == NOT_CHECKED and r["state"] == "NO_ISSUER"
    assert fetch.calls == []


def test_https_and_ldap_addresses_are_skipped():
    root = make_root()
    leaf = make_leaf(root, ocsp_urls=("https://ocsp.test.example/",),
                     crl_urls=("ldap://ldap.test.example/cn=x",))
    r, fetch = run(leaf, root, {})
    assert r["status"] == NOT_CHECKED and r["state"] == "NO_SUPPORTED_ENDPOINTS"
    assert fetch.calls == []


def test_issuer_can_come_from_the_supplied_chain(pki):
    root, leaf = pki
    fetch = FakeFetch({OCSP_URL: ocsp_bytes(leaf, root)})
    r = check_revocation([leaf, root], trusted_roots=[], fetch=fetch)
    assert r["status"] == PASSED


def test_disabled_by_configuration(pki, monkeypatch):
    root, leaf = pki
    monkeypatch.setattr(config, "REVOCATION_ENABLED", False)
    r, fetch = run(leaf, root, {})
    assert r["status"] == NOT_CHECKED and r["state"] == "DISABLED" and fetch.calls == []


# ---------------------------------------------------------------- never a false pass

def test_total_failure_is_an_error_never_a_pass(pki):
    root, leaf = pki
    r, _ = run(leaf, root, {})                      # every download fails
    assert r["status"] == ERROR and r["status"] != PASSED
    assert [a["outcome"] for a in r["attempts"]] == ["FETCH_FAILED", "FETCH_FAILED"]


def test_number_of_addresses_tried_is_limited():
    root = make_root()
    many = tuple(f"http://ocsp{i}.test.example/" for i in range(6))
    leaf = make_leaf(root, ocsp_urls=many)
    _, fetch = run(leaf, root, {})
    assert len(fetch.calls) == config.REVOCATION_MAX_URLS + 1      # N OCSP + 1 CRL


def test_unexpected_exception_is_contained(pki):
    root, leaf = pki
    r, _ = run(leaf, root, {OCSP_URL: RuntimeError("boom"), CRL_URL: RuntimeError("boom")})
    assert r["status"] == ERROR


# ---------------------------------------------------------------- risk engine

def good_crypto():
    return check_crypto({"public_key": {"algorithm": "RSA", "size_bits": 2048, "curve": None},
                         "signature": {"algorithm": "x", "hash": "sha256"}})


def assess_with(revocation):
    ok = {"status": PASSED, "state": "X", "message": "ok"}
    trust = {"status": PASSED, "state": "TRUSTED", "message": "ok", "revocation": revocation}
    return assess_risk(ok, ok, trust, good_crypto())


def test_revoked_is_critical_and_deducts_40():
    r = assess_with({"status": FAILED, "message": "revoked"})
    assert r["score"] == 60 and "REVOKED" in r["critical_findings"]
    assert r["risk_class"] == "Medium Risk"


def test_revocation_error_makes_the_assessment_incomplete():
    r = assess_with({"status": ERROR, "message": "no answer"})
    ids = [f["id"] for f in r["findings"]]
    assert "REVOCATION_ERROR" in ids and r["score"] == 100
    assert r["assessment_complete"] is False


def test_verified_not_revoked_adds_no_finding():
    r = assess_with({"status": PASSED, "message": "good"})
    assert r["findings"] == [] and r["assessment_complete"] is True


# ---------------------------------------------------------------- whole pipeline

def test_analyzer_reports_a_revoked_certificate():
    root = make_root()
    leaf = make_leaf(root)
    raw = leaf.public_bytes(PEM) + root.public_bytes(PEM)
    fetch = FakeFetch({OCSP_URL: ocsp_bytes(leaf, root, ocsp.OCSPCertStatus.REVOKED)})
    report = analyze_certificate(raw, domain="revoke.example.com",
                                 trusted_roots=[root], revocation_fetch=fetch)
    assert report["revocation"]["state"] == "REVOKED"
    assert report["trust"]["revocation"]["status"] == FAILED
    assert "REVOKED" in report["risk"]["critical_findings"]
    assert report["risk"]["score"] <= 60


def test_analyzer_makes_no_requests_for_certificates_without_addresses():
    root = make_root()
    leaf = make_leaf(root, ocsp_urls=(), crl_urls=())
    fetch = FakeFetch({})
    report = analyze_certificate(leaf.public_bytes(PEM) + root.public_bytes(PEM),
                                 trusted_roots=[root], revocation_fetch=fetch)
    assert report["revocation"]["status"] == NOT_CHECKED and fetch.calls == []