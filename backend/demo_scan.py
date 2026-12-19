"""demo_scan.py - live-scan one domain and print a short summary."""
import argparse
import json

from modules.live_scanner import scan_domain
from modules.ssrf_guard import ScanError

ap = argparse.ArgumentParser(description="CertCheck live scan demo")
ap.add_argument("target", help="domain name to scan (port 443 only)")
ap.add_argument("--json", action="store_true", help="print the full report as JSON")
args = ap.parse_args()

try:
    report = scan_domain(args.target)
except ScanError as err:
    raise SystemExit(f"SCAN REFUSED OR FAILED [{err.code}]: {err.message}")

if args.json:
    print(json.dumps(report, indent=2))
else:
    scan, risk = report["scan"], report["risk"]
    print(f"Target       : {scan['target']} ({scan['connected_ip']}:{scan['port']})")
    print(f"TLS          : {scan['tls_version']}, {scan['cipher']}")
    print(f"Certificates : {scan['certificates_sent']} sent by the server")
    print(f"Subject      : {report['certificate']['subject']}")
    print(f"Issuer       : {report['certificate']['issuer']}")
    for name in ("validity", "domain", "trust", "crypto"):
        print(f"{name.capitalize():13}: {report[name]['status']} ({report[name]['state']})")
    rev = report["revocation"]
    print(f"Revocation   : {rev['status']} ({rev['state']}) via {rev['method'] or 'none'}")
    print(f"Score        : {risk['score']} / {risk['max_score']}  ({risk['risk_class']})")
    print("Findings     :")
    for f in risk["findings"]:
        print(f"   [{f['severity']}] {f['title']}  (-{f['deduction']})")