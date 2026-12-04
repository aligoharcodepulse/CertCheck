"""
check_env.py - verifies the development environment before we build anything.
Run it once now, and again any time something behaves strangely.
"""
import os
import shutil
import ssl
import sys
from importlib.metadata import version, PackageNotFoundError

print("Python version :", sys.version.split()[0])
print("OpenSSL (ssl)  :", ssl.OPENSSL_VERSION)
print()

# 1. Are all required packages installed?
all_ok = True
for package in ["Flask", "flask-cors", "cryptography", "certifi", "reportlab", "pytest"]:
    try:
        print(f"[OK]   {package} {version(package)}")
    except PackageNotFoundError:
        print(f"[FAIL] {package} is NOT installed")
        all_ok = False

print()

# 2. Does the CA bundle exist? (Used for trust validation in Phase 6)
import certifi
ca_path = certifi.where()
if os.path.exists(ca_path):
    print(f"[OK]   CA bundle found: {ca_path}")
else:
    print("[FAIL] CA bundle missing")
    all_ok = False

# 3. Can Python return a certificate chain from a TLS connection?
if hasattr(ssl.SSLSocket, "get_verified_chain"):
    print("[OK]   ssl.SSLSocket.get_verified_chain is available")
else:
    print("[WARN] get_verified_chain not available (we will need another approach)")

# 4. Does the cryptography library include chain verification? (Phase 6)
try:
    from cryptography.x509.verification import PolicyBuilder, Store  # noqa: F401
    print("[OK]   cryptography chain verification API is available")
except ImportError:
    print("[WARN] cryptography is too old for the chain verification API")

# 5. Is the OpenSSL command-line tool installed? (Used to create test certs)
openssl_path = shutil.which("openssl")
if openssl_path:
    print(f"[OK]   openssl command found: {openssl_path}")
else:
    print("[WARN] openssl command not found (see notes below)")

print()
print("RESULT:", "environment ready" if all_ok else "fix the FAIL items above")