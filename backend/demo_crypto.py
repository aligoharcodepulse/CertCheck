"""demo_crypto.py - parse a certificate and print its cryptographic analysis."""
import json
import sys

from modules.certificate_parser import CertificateParseError, parse_certificate
from modules.crypto_analyzer import check_crypto

if len(sys.argv) != 2:
    print("Usage: python backend\\demo_crypto.py <certificate file>")
    sys.exit(1)

with open(sys.argv[1], "rb") as f:
    raw = f.read()

try:
    print(json.dumps(check_crypto(parse_certificate(raw)), indent=2))
except CertificateParseError as err:
    print("PARSE ERROR:", err)