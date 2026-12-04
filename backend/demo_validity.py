"""demo_validity.py - parse a certificate and print its validity result."""
import json
import sys

from modules.certificate_parser import CertificateParseError, parse_certificate
from modules.validity_checker import check_validity

if len(sys.argv) != 2:
    print("Usage: python backend\\demo_validity.py <certificate file>")
    sys.exit(1)

with open(sys.argv[1], "rb") as f:
    raw = f.read()

try:
    print(json.dumps(check_validity(parse_certificate(raw)), indent=2))
except CertificateParseError as err:
    print("PARSE ERROR:", err)