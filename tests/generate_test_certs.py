"""
generate_test_certs.py - creates local test certificates with the
`cryptography` library (no OpenSSL command needed).

Only CERTIFICATES are written to disk. The private keys exist in memory
during generation and are then discarded, in line with the project rule
of never storing private keys.

Later phases will add more cases here (expired, SHA-1, chains, ...).
"""
import datetime as dt
from cryptography.hazmat.primitives.asymmetric import padding
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

OUT_DIR = Path(__file__).resolve().parent / "certs"


def utc_now():
    return dt.datetime.now(dt.timezone.utc)


def make_self_signed(common_name, dns_names, key, hash_alg=None,
                     start_offset_days=-1, end_offset_days=365):
    """Build a self-signed certificate (subject == issuer, signed by its own key)."""
    if hash_alg is None:
        hash_alg = hashes.SHA256()
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CertCheck Test"),
    ])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(utc_now() + dt.timedelta(days=start_offset_days))
        .not_valid_after(utc_now() + dt.timedelta(days=end_offset_days))
    )
    if dns_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in dns_names]),
            critical=False,
        )
    return builder.sign(private_key=key, algorithm=hash_alg)


def make_sha1_signed(common_name, dns_names, key):
    """
    The cryptography library refuses to build SHA-1 certificates, so:
      1. build a normal SHA-256 certificate,
      2. swap the signature-algorithm OID sha256WithRSA -> sha1WithRSA
         (both OIDs are 9 bytes, so no DER length field changes),
      3. re-sign the certificate body with RSA + SHA-1.
    The result is a genuinely SHA-1-signed test certificate (RSA-2048 only).
    """
    cert = make_self_signed(common_name, dns_names, key)
    der = cert.public_bytes(serialization.Encoding.DER)

    sha256_rsa = bytes.fromhex("2a864886f70d01010b")   # 1.2.840.113549.1.1.11
    sha1_rsa = bytes.fromhex("2a864886f70d010105")     # 1.2.840.113549.1.1.5
    if der.count(sha256_rsa) != 2:                     # once in the body, once outside
        raise RuntimeError("Unexpected certificate layout; cannot build SHA-1 test cert.")
    der = der.replace(sha256_rsa, sha1_rsa)

    tbs = x509.load_der_x509_certificate(der).tbs_certificate_bytes
    signature = key.sign(tbs, padding.PKCS1v15(), hashes.SHA1())
    sig_len = key.key_size // 8                        # 256 bytes for RSA-2048
    if len(signature) != sig_len:
        raise RuntimeError("Unexpected signature length.")
    der = der[:-sig_len] + signature                   # signature is the last field
    return x509.load_der_x509_certificate(der)

def save(cert, filename, encoding):
    (OUT_DIR / filename).write_bytes(cert.public_bytes(encoding))
    print("created", filename)


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    pem, der = serialization.Encoding.PEM, serialization.Encoding.DER

    # 1. Normal certificate: RSA 2048, SHA-256, valid for a year, with SANs.
    rsa2048 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    good = make_self_signed("example.com", ["example.com", "*.example.com"], rsa2048)
    save(good, "valid_selfsigned.pem", pem)
    save(good, "valid_selfsigned.der", der)      # same certificate, DER format

    # 2. Weak RSA key (1024 bits).
    rsa1024 = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    save(make_self_signed("weak.example.com", ["weak.example.com"], rsa1024),
         "weak_rsa1024.pem", pem)

    # 3. Elliptic-curve certificate (P-256).
    ec_key = ec.generate_private_key(ec.SECP256R1())
    save(make_self_signed("ec.example.com", ["ec.example.com"], ec_key,
                          hash_alg=hashes.SHA256()), "ec_p256.pem", pem)
        # 5. Expired: started 400 days ago, ended 10 days ago.
    save(make_self_signed("expired.example.com", ["expired.example.com"], rsa2048,
                          start_offset_days=-400, end_offset_days=-10),
         "expired.pem", pem)

    # 6. Not yet valid: starts in 10 days.
    save(make_self_signed("future.example.com", ["future.example.com"], rsa2048,
                          start_offset_days=10, end_offset_days=375),
         "not_yet_valid.pem", pem)

    # 7. Expiring soon: started 335 days ago, ends in 15 days.
    save(make_self_signed("soon.example.com", ["soon.example.com"], rsa2048,
                          start_offset_days=-335, end_offset_days=15),
         "expiring_soon.pem", pem)
    # 8. No SAN extension at all (only a Common Name).
    save(make_self_signed("nosan.example.com", [], rsa2048),
         "no_san.pem", pem)
    
    # 9. SHA-1 signature (weak hash) on an otherwise normal RSA-2048 certificate.
    save(make_sha1_signed("sha1.example.com", ["sha1.example.com"], rsa2048),
         "sha1_signed.pem", pem)
    
    # 4. Malformed file: correct PEM header, but the content is not a certificate.
    (OUT_DIR / "malformed.pem").write_text(
        "-----BEGIN CERTIFICATE-----\n"
        "Tm90IGEgcmVhbCBjZXJ0aWZpY2F0ZQ==\n"
        "-----END CERTIFICATE-----\n"
    )
    
    print("created malformed.pem")


if __name__ == "__main__":
    main()