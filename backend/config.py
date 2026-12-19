"""
config.py - central settings for CertCheck.
Keeping thresholds here means every security rule is visible in one file.
"""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

# Folders
UPLOAD_DIR = BASE_DIR / "uploads"
REPORT_DIR = BASE_DIR / "reports"
DATABASE_PATH = BASE_DIR / "database" / "certcheck.db"

# Upload safety
MAX_UPLOAD_BYTES = 100 * 1024          # 100 KB is plenty for a certificate

# Network safety
CONNECT_TIMEOUT_SECONDS = 10
SCAN_PORT = 443

# Validity rules
EXPIRY_WARNING_DAYS = 30

# Crypto thresholds (project-defined, not official standards)
MIN_RSA_BITS = 2048                    # below this = weak
STRONG_RSA_BITS = 3072                 # at or above this = strong
WEAK_HASH_ALGORITHMS = {"md5", "sha1"}


# Extra crypto thresholds (Phase 7)
MIN_EC_BITS = 224                      # below this = weak
PREFERRED_EC_BITS = 256                # below this (but >= MIN) = warning
MIN_DSA_BITS = 2048
STRONG_HASH_ALGORITHMS = {
    "sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512",
}


# Risk scoring (Phase 8) - project-defined rules, NOT an industry standard
SCORE_START = 100
DEDUCTIONS = {
    "EXPIRED": 40,
    "NOT_YET_VALID": 40,
    "DOMAIN_MISMATCH": 35,
    "UNTRUSTED_CHAIN": 30,
    "WEAK_KEY": 20,
    "WEAK_SIGNATURE": 20,
    "EXPIRING_SOON": 10,
}
LOW_RISK_MIN = 80       # 80-100 Low Risk
MEDIUM_RISK_MIN = 50    # 50-79 Medium Risk, 0-49 High Risk


# API settings (Phase 9)
MAX_REQUEST_BYTES = MAX_UPLOAD_BYTES + 16 * 1024   # file plus multipart overhead
ALLOWED_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]  # React dev server
MAX_DOMAIN_INPUT_LENGTH = 300


# Live scanner (Phase 9B)
DNS_TIMEOUT_SECONDS = 5
MAX_ADDRESSES_TRIED = 3            # try at most this many resolved IPs
MAX_SCAN_CHAIN_LENGTH = 10
BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".lan",
                         ".home.arpa", ".corp")


# PDF reports (Phase 12)
REPORT_TTL_SECONDS = 15 * 60       # a report can be downloaded for 15 minutes
REPORT_CACHE_MAX = 50              # at most 50 reports kept in memory


# Hardening (Phase 13)
# path: (maximum requests, per this many seconds), counted per client address
RATE_LIMITS = {
    "/api/analyze/domain": (10, 60),    # live scans: 10 per minute
    "/api/analyze/upload": (30, 60),    # uploads: 30 per minute
}


# Revocation checking (Phase 16)
REVOCATION_ENABLED = True
REVOCATION_TIMEOUT_SECONDS = 5
REVOCATION_TOTAL_SECONDS = 15
REVOCATION_MAX_URLS = 2                 # per method (OCSP / CRL)
REVOCATION_ALLOWED_PORTS = (80,)
MAX_OCSP_BYTES = 100 * 1024
MAX_CRL_BYTES = 2 * 1024 * 1024
MAX_URL_LENGTH = 2000
DEDUCTIONS["REVOKED"] = 40              # same impact as an expired certificate