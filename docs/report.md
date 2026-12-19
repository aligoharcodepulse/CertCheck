# CertCheck: Digital Certificate Verification and Trust Analyzer
Semester project report, Information Security, BS Computer Science

Student: [FILL IN]    Supervisor: [FILL IN]    Date: [FILL IN]

## 1. Abstract
CertCheck is a web-based tool that analyzes X.509 digital certificates and
evaluates their trustworthiness. Users upload a PEM or DER certificate or
enter a public domain for live inspection. The system extracts certificate
fields and performs separate checks for validity period, hostname match,
chain-of-trust verification, and cryptographic strength. A transparent,
rule-based scoring model combines the results into a score, a risk class and
an explained list of findings, and a PDF report can be downloaded. The
application is built with Python (Flask, cryptography), React and SQLite, and
uses only free software. Security is treated as a design requirement:
the live scanner blocks server-side request forgery, uploads are never stored,
and the system reports checks it did not perform as "not checked" rather than
as passed.

## 2. Problem statement
Certificates are central to secure communication, but their status is hard to
judge by eye. A certificate can be unexpired yet untrusted, trusted yet issued
for another name, or valid yet signed with a broken hash. Users and
administrators need a tool that checks each property separately, explains the
result, and does not give false assurance.

## 3. Objectives
1. Parse and display PEM/DER X.509 certificates.
2. Check validity, hostname, trust chain and cryptographic strength.
3. Produce an explainable risk score and risk class.
4. Inspect live websites safely.
5. Store a minimal scan history and generate PDF reports.
6. Test the system against hostile input.

## 4. Scope and limitations
In scope: the modules above. Out of scope or not implemented:
- Revocation is checked only for the leaf certificate, through plain-http OCSP or CRL       addresses listed in the certificate (port 80). https and ldap addresses are skipped; no OCSP nonce is sent; delta CRLs are unsupported; CRLs over 2 MB end as an Error. If no valid, fresh, correctly signed answer arrives, the result is Not checked or Error, never Passed.
- Missing intermediate certificates are not fetched (browsers sometimes do),
  so an incomplete chain is reported as a failure.
- Trust uses the Mozilla list in the `certifi` package, which may differ from
  an operating system or browser store.
- Wildcards are not checked against the Public Suffix List.
- Only port 443 is scanned; servers that only support obsolete TLS versions
  produce a handshake error.
- TLS protocol version and cipher suite are displayed but not scored.
- No authentication; the API must listen on 127.0.0.1 only.
- Rate limiting and the report cache are in memory and single-process.
- The scoring model is project-defined, not an industry standard. Under it,
  a weak key alone scores 80 (Low Risk) but is shown as a HIGH finding.
- The permission checkbox is a notice, not proof of authorization.

## 5. Functional requirements
| ID | Requirement |
|----|-------------|
| FR1 | Accept PEM/DER uploads up to 100 KB; reject private keys |
| FR2 | Extract subject, issuer, serial, dates, key, signature, SAN, SHA-256 fingerprint |
| FR3 | Report valid / expired / not yet valid, and a 30-day expiry warning |
| FR4 | Match a domain or IP against SAN entries (exact and wildcard) |
| FR5 | Verify the chain against trusted roots; distinguish self-signed, incomplete, untrusted root |
| FR6 | Flag weak RSA/EC/DSA keys and SHA-1/MD5 signatures |
| FR7 | Compute a score, a risk class and a list of critical findings |
| FR8 | Scan a public domain on port 443 |
| FR9 | Store and list scan summaries; delete entries |
| FR10 | Generate a PDF report |
| FR11 | Use five result statuses: Passed, Failed, Warning, Not Checked, Error |
| FR12 | Check revocation through OCSP and CRL where the certificate lists endpoints | and | FR13 | Verify signatures along the chain and explain why a well-formed certificate may be untrusted |.

## 6. Non-functional requirements
| ID | Requirement |
|----|-------------|
| NFR1 | Security: SSRF protection, parameterized SQL, escaped output, size limits, rate limiting |
| NFR2 | Accuracy: never report an unperformed check as passed |
| NFR3 | Privacy: no private keys, files or certificates stored; history holds summaries only |
| NFR4 | Reliability: network timeouts of 5 s (DNS) and 10 s (connect); errors never crash the server |
| NFR5 | Maintainability: modular design; analysis modules contain no Flask or database code |
| NFR6 | Cost: free and open-source components only |
| NFR7 | Usability: every result explains why it passed or failed |

## 7. System architecture
```mermaid
flowchart LR
    B[React dashboard] -->|HTTP JSON| A[Flask API app.py]
    A --> O[analyzer.py orchestrator]
    O --> P[certificate_parser]
    O --> V[validity_checker]
    O --> D[domain_checker]
    O --> T[trust_validator]
    O --> C[crypto_analyzer]
    O --> R[risk_analyzer]
    A --> L[live_scanner + ssrf_guard]
    L --> O
    A --> H[(SQLite history)]
    A --> M[report_cache memory]
    A --> G[report_generator PDF]
    L -->|TLS port 443| N[Public website]
```
The analysis modules do not import Flask or SQLite. Only `app.py` handles
HTTP, rate limiting, history and report caching.

## 7a. Processing flow
```mermaid
flowchart LR
    C[Certificate or chain] --> P[Parse]
    P --> V[Validity check]
    P --> CH[Chain validation]
    P --> S[Signature check]
    P --> R[Revocation check (OCSP / CRL)]
    V --> T[Trust report]
    CH --> T
    S --> T
    R --> T
```

## 8. Use case diagram
```mermaid
flowchart LR
    U((User))
    U --- A[Upload certificate]
    U --- B[Scan live website]
    U --- C[View risk score and findings]
    U --- D[Download PDF report]
    U --- E[View or delete scan history]
    B -.includes.-> F[Safe target validation SSRF]
    A -.includes.-> G[Run analysis modules]
    B -.includes.-> G
```

## 9. Data flow diagram
```mermaid
flowchart TD
    U[User] -->|file + optional domain| P1[1 Validate input]
    U -->|domain + permission| P2[2 Validate target and resolve DNS]
    P2 -->|public IPs only| P3[3 Fetch chain over TLS]
    P1 --> P4[4 Parse and run checks]
    P3 --> P4
    P4 --> P5[5 Risk assessment]
    P5 --> D1[(Scan history)]
    P5 --> D2[(Report cache, memory)]
    P5 -->|JSON result| U
    D2 -->|PDF| U
```

## 10. Database ER diagram
```mermaid
erDiagram
    SCANS {
        INTEGER id PK
        TEXT scan_type "upload or domain"
        TEXT source "domain or file name"
        TEXT subject
        TEXT issuer
        TEXT not_after
        INTEGER score "NULL if not assessed"
        TEXT risk_class
        INTEGER has_critical
        TEXT scanned_at
    }
```
One table. Certificates, fingerprints, findings and files are deliberately
not stored (data minimization).

## 11. Module descriptions
| Module | Purpose |
|---|---|
| certificate_parser | Decodes PEM/DER by content; rejects empty, oversize, private-key and malformed input; returns a dictionary |
| validity_checker | Compares notBefore/notAfter with the current UTC time; inclusive boundaries |
| domain_checker | SAN-only hostname verification following RFC 9525; whole-label comparison |
| trust_validator | Path validation with the cryptography library against certifi roots; detects self-signed by checking the signature |
| crypto_analyzer | Judges key size and signature hash against documented thresholds |
| risk_analyzer | Combines results into score, class, findings and limitations |
| ssrf_guard / live_scanner | Validates targets, resolves DNS, blocks non-public addresses, connects to the validated IP |
| history_store | SQLite persistence with parameterized queries |
| report_generator | Builds the PDF with ReportLab from server-cached results |
| rate_limiter, report_cache | In-memory sliding-window limiter and expiring report store |

## 12. Algorithms and implementation details
**Hostname matching.** Normalize (lowercase, remove trailing dot, convert to
punycode, validate each label). A SAN entry matches if it equals the host, or
if it is `*.rest` with at least two labels after the wildcard, the host has
the same number of labels, and all labels after the first are identical. IP
addresses match only IP SAN entries. The Common Name is ignored.

**Trust validation.** The chain is built from the certificates the server sent
plus the trust store and verified with the cryptography library's server
verification policy. A probe name taken from the certificate's own SAN is
supplied so hostname problems are not reported as trust problems. If the
leaf is outside its validity period, verification runs at a date inside that
period so expiry is not also counted as untrusted. Failures are classified as
self-signed, issuer not found, untrusted root, or verification failed.

**Cryptographic thresholds (project-defined).** RSA below 2048 bits fails;
3072 or more is strong. EC below 224 bits fails, 224-255 warns. DSA below
2048 fails, otherwise warns. SHA-1 and MD5 signatures fail; hashes outside
the SHA-2/SHA-3 families warn.

**Risk score.** score = max(0, 100 - sum of deductions). Deductions:
expired 40, not yet valid 40, domain mismatch 35, untrusted chain 30,
weak key 20, weak signature 20, expiring soon 10. Expired / not yet valid /
expiring soon are mutually exclusive; every trust failure costs 30 once.
Not-checked and error results deduct nothing but make the assessment
"incomplete". If no check produced a verdict the result is "Not Assessed"
with no score. A critical finding forbids the Low Risk label.

**SSRF defence.** Validate input, resolve DNS ourselves with a timeout,
refuse if any resolved address is loopback, private, link-local, multicast,
reserved or otherwise non-public (including IPv4-mapped IPv6), connect to the
validated IP with the hostname only as SNI, follow no redirects, and never
reveal the blocked address in the error.

Revocation. OCSP is tried first, then CRL. An answer counts only if its signature verifies with the issuer's key (or an authorised delegated responder), it concerns this certificate, and it is fresh. Unusable results are Error, never Passed. A revoked certificate is a critical finding that deducts 40 points. All URLs come from the certificate, so every fetch uses the same public-address-only, IP-pinned guard as the live scanner, http port 80 only, no redirects, with size and time caps.

## 13. Test cases and results
Automated tests use pytest; test certificates are generated locally.

| Required case | Covered by |
|---|---|
| Valid certificate | test_validity, test_api |
| Expired | expired.pem, test_validity, test_risk |
| Not yet valid | not_yet_valid.pem, test_validity |
| Self-signed | test_trust, test_risk |
| Domain mismatch | test_domain |
| Weak RSA key | weak_rsa1024.pem, test_crypto |
| SHA-1 signature | sha1_signed.pem, test_crypto |
| Malformed file | malformed.pem, test_parser, fuzz tests |
| Expiring within 30 days | expiring_soon.pem, test_validity |
| Valid chain | chain_full.pem with the test root, test_trust |

Results of the final run (Python 3.15.2, pytest 9.2.0, Windows):

`297 passed, 1 warning in 22.00s`

| Test file | Tests passed |
|---|---|
| test_parser.py | 10 |
| test_validity.py | 16 |
| test_domain.py | 23 |
| test_trust.py | 16 |
| test_crypto.py | 25 |
| test_risk.py | 29 |
| test_api.py | 17 |
| test_ssrf.py | 14 |
| test_scanner.py | 7 |
| test_scan_api.py | 6 |
| test_history.py | 13 |
| test_history_api.py | 12 |
| test_report.py | 12 |
| test_report_cache.py | 5 |
| test_report_api.py | 9 |
| test_rate_limit.py | 9 |
| test_security.py | 18 |
| **Total** | **241** |

The single warning is a `CryptographyDeprecationWarning` about a
non-standard serial number inside one certificate of the third-party
`certifi` bundle. It comes from Mozilla's data, not from CertCheck code.

Environment: Python 3.15.2, Flask 3.1.3, flask-cors 6.0.5, cryptography
51.0.0, certifi 2026.11.20, reportlab 5.1.3, pytest 9.2.0, Node.js v24.16.0.

Dependency audit (run on [DATE]):
- pip-audit: [paste summary line, e.g. "No known vulnerabilities found"]
- npm audit: [paste summary line, e.g. "found 0 vulnerabilities"]
[If anything was reported: name the package, severity, and your decision.]

Fresh-clone verification: the repository was cloned into a new folder,
dependencies installed from requirements.txt, both certificate generator
scripts run, and the suite executed: [paste final pytest line]. The
frontend was installed and built with npm install and npm run build:
[success / describe].

Fuzz tests (random bytes, malformed PEM framing, truncation, single-bit
flips) produced no server errors. One test failed during development
because it wrongly treated trailing whitespace in a domain as hostile; the
checker's trimming was correct, so the test was fixed and a separate test
now documents the intended behaviour.

Manual attack checks (oversize upload, rate limit, foreign origin, debug
console, SSRF targets): [FILL IN results].

## 14. Security considerations
See docs/threat_model.md. Summary: SSRF defences with DNS pinning; no file
storage; parameterized SQL; escaped output in the UI and the PDF; size,
rate and timeout limits; generic error messages; PDFs built only from
server-side results; CORS allow-list. Known gaps: no authentication, a
foreign web page could still cause a simple POST to be sent to a local
instance, and DNS rebinding against 127.0.0.1 is not blocked because the
Host header is not checked.

## 15. Future enhancements
AIA fetching of missing intermediates; Public
Suffix List for wildcards; TLS version and cipher scoring; Certificate
Transparency lookups; Host header validation; authentication and per-user
history; a persistent shared rate limiter.

## 16. Conclusion
CertCheck meets the stated objectives: it parses certificates, verifies
validity, hostname, trust and cryptographic strength, produces an
explainable score, scans live sites with SSRF protection, stores a minimal
history and produces PDF reports. Its main design principle is honesty:
unperformed checks are reported as not checked, and a high score is never
presented as proof that a website is safe.

## 17. References
- RFC 5280: Internet X.509 Public Key Infrastructure Certificate and CRL Profile
- RFC 9525: Service Identity in TLS (replaces RFC 6125)
- RFC 6066: TLS Extensions (Server Name Indication)
- CA/Browser Forum Baseline Requirements
- NIST SP 800-57 Part 1: Recommendation for Key Management
- Stevens et al., "The First Collision for Full SHA-1" (2017)
- OWASP: Server-Side Request Forgery Prevention Cheat Sheet
- Python `cryptography`, `ssl`, `sqlite3`; Flask; ReportLab; React documentation
- Mozilla CA Certificate Program (source of the certifi bundle)