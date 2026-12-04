"""demo_domain.py - check one certificate file against one domain."""
import json
import sys

from modules.certificate_parser import CertificateParseError, parse_certificate
from modules.domain_checker import check_domain

if len(sys.argv) not in (2, 3):
    print("Usage: python backend\\demo_domain.py <certificate file> [domain]")
    sys.exit(1)

with open(sys.argv[1], "rb") as f:
    raw = f.read()
domain = sys.argv[2] if len(sys.argv) == 3 else None

try:
    print(json.dumps(check_domain(parse_certificate(raw), domain), indent=2))
except CertificateParseError as err:
    print("PARSE ERROR:", err)