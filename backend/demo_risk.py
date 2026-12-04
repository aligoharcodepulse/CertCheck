"""demo_risk.py - run modules 2-5 on a certificate and print the risk assessment."""
import argparse
import json

from cryptography import x509

from modules.certificate_parser import CertificateParseError, parse_certificate
from modules.crypto_analyzer import check_crypto
from modules.domain_checker import check_domain
from modules.risk_analyzer import assess_risk
from modules.trust_validator import check_trust, load_chain
from modules.validity_checker import check_validity

ap = argparse.ArgumentParser(description="CertCheck risk assessment demo")
ap.add_argument("certificate", help="PEM or DER certificate file")
ap.add_argument("--domain", help="domain to verify (optional)")
ap.add_argument("--root", help="trusted root PEM (default: certifi bundle)")
ap.add_argument("--json", action="store_true", help="print the full result as JSON")
args = ap.parse_args()

try:
    with open(args.certificate, "rb") as f:
        raw = f.read()
    parsed = parse_certificate(raw)
    chain = load_chain(raw)
    roots = None
    if args.root:
        with open(args.root, "rb") as f:
            roots = x509.load_pem_x509_certificates(f.read())
except CertificateParseError as err:
    raise SystemExit(f"PARSE ERROR: {err}")

report = assess_risk(
    check_validity(parsed),
    check_domain(parsed, args.domain),
    check_trust(chain, trusted_roots=roots),
    check_crypto(parsed),
)

if args.json:
    print(json.dumps(report, indent=2))
else:
    print(f"Score: {report['score']} / {report['max_score']}")
    print(f"Risk class: {report['risk_class']}")
    print(f"Assessment complete: {report['assessment_complete']}")
    print(f"Critical findings: {', '.join(report['critical_findings']) or 'none'}")
    print("\nFindings:")
    for f in report["findings"]:
        print(f"  [{f['severity']}] {f['title']}  (-{f['deduction']})")