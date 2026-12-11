"""demo_report.py - analyze a certificate file and save a PDF report."""
import argparse
from pathlib import Path

from config import REPORT_DIR
from modules.analyzer import analyze_certificate
from modules.certificate_parser import CertificateParseError
from modules.report_generator import build_pdf

ap = argparse.ArgumentParser(description="CertCheck PDF report demo")
ap.add_argument("certificate", help="PEM or DER certificate file")
ap.add_argument("--domain", help="domain to verify (optional)")
ap.add_argument("-o", "--output", help="output PDF path")
args = ap.parse_args()

try:
    raw = Path(args.certificate).read_bytes()
    report = analyze_certificate(raw, domain=args.domain,
                                 source=Path(args.certificate).name)
except CertificateParseError as err:
    raise SystemExit(f"PARSE ERROR: {err}")

REPORT_DIR.mkdir(parents=True, exist_ok=True)
out = Path(args.output) if args.output else REPORT_DIR / "demo_report.pdf"
out.write_bytes(build_pdf(report))
print("Saved", out)