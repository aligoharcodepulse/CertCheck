"""demo_parse.py - parse one certificate file and print the result as JSON."""
import json
import sys

from modules.certificate_parser import CertificateParseError, parse_certificate

if len(sys.argv) != 2:
    print("Usage: python backend\\demo_parse.py <certificate file>")
    sys.exit(1)

with open(sys.argv[1], "rb") as f:
    raw = f.read()

try:
    print(json.dumps(parse_certificate(raw), indent=2))
except CertificateParseError as err:
    print("PARSE ERROR:", err)