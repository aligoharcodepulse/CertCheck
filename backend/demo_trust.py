"""demo_trust.py - verify a certificate (or bundle) against certifi or a custom root."""
import json
import sys

from cryptography import x509

from modules.certificate_parser import CertificateParseError
from modules.trust_validator import check_trust, load_chain

if len(sys.argv) not in (2, 3):
    print("Usage: python backend\\demo_trust.py <certificate file> [trusted root file]")
    sys.exit(1)

try:
    with open(sys.argv[1], "rb") as f:
        chain = load_chain(f.read())
    roots = None                      # None = use the certifi bundle
    if len(sys.argv) == 3:
        with open(sys.argv[2], "rb") as f:
            roots = x509.load_pem_x509_certificates(f.read())
    print(json.dumps(check_trust(chain, trusted_roots=roots), indent=2))
except CertificateParseError as err:
    print("PARSE ERROR:", err)