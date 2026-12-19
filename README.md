# CertCheck: Digital Certificate Verification and Trust Analyzer

A web application that analyzes X.509 certificates (uploaded or fetched from
a live website) and reports validity, domain match, trust chain, cryptographic
strength and a transparent risk score, with a downloadable PDF report.

University semester project: Information Security.

## Features
- PEM/DER certificate upload and parsing
- Validity check (valid, expired, not yet valid, expiring within 30 days)
- Hostname verification (SAN only, exact and single-label wildcard matching)
- Chain and trust validation against the Mozilla CA list (certifi)
- Cryptographic analysis (RSA/EC/DSA key size, SHA-1/MD5 signatures)
- Rule-based risk score with critical-findings override
- Live scanner on port 443 with SSRF protection
- SQLite scan history (summary only)
- PDF security reports
- React dashboard (dark theme)
- Revocation checking via OCSP and CRL (plain http, leaf certificate only)
- Signature check per chain link and a "valid but not trusted" explanation

## Not implemented (by design)
Fetching missing intermediate certificates (AIA), revocation of intermediate
certificates, TLS cipher auditing, PDF/PKCS#7/PKCS#12 input, user accounts,
Public Suffix List checks.

## Requirements
Python 3.13 or newer (tested on 3.15), Node.js 20.19 or newer. All
dependencies are free and open source.

## Setup (Windows PowerShell)
```powershell
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
python tests\generate_test_certs.py
python tests\generate_chain_certs.py
pytest -v
```
Test certificates are generated locally and are not stored in the repository.

## Run
Terminal 1 (backend, http://127.0.0.1:5000):
```powershell
venv\Scripts\Activate.ps1
python backend\app.py
```
Terminal 2 (frontend, http://localhost:5173):
```powershell
cd frontend
npm install
npm run dev
```

## Project structure
```
backend/
  app.py                   Flask API (HTTP only)
  config.py                all limits and scoring thresholds
  modules/
    certificate_parser.py  Module 1: parsing
    validity_checker.py    Module 2: dates
    domain_checker.py      Module 3: hostname verification
    trust_validator.py     Module 4: chain / trust
    crypto_analyzer.py     Module 5: key and signature strength
    risk_analyzer.py       Module 6: score and findings
    ssrf_guard.py, live_scanner.py   Module 7: live scan
    history_store.py       Module 8: SQLite history
    report_generator.py    Module 9: PDF
    analyzer.py, statuses.py, report_cache.py, rate_limiter.py
frontend/                  React + Vite + Bootstrap
tests/                     pytest suite and test-certificate generators
docs/                      report and threat model
```

## Scoring (project-defined, not an industry standard)
Start at 100. Expired -40, not yet valid -40, domain mismatch -35,
untrusted chain -30, weak key -20, weak signature -20, expiring within
30 days -10. Classes: 80-100 Low, 50-79 Medium, 0-49 High Risk.
A critical failure can never be labelled Low Risk.

## Responsible use
Scan only systems you own or have permission to assess.
The API has no authentication and must run on 127.0.0.1 only.