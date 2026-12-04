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