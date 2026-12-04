"""
generate_chain_certs.py - builds a local CA hierarchy for testing Module 4:

    CertCheck Test Root CA
        └── CertCheck Test Intermediate CA
                └── chain.example.com   (end-entity / leaf)

Only certificates are written. Private keys stay in memory and are discarded.
"""
import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OUT_DIR = Path(__file__).resolve().parent / "certs"
PEM = serialization.Encoding.PEM


def now():
    return dt.datetime.now(dt.timezone.utc)


def new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_name(common_name):
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CertCheck Test"),
    ])


def build(common_name, key, issuer_name, issuer_key, is_ca, path_length=None,
          dns_names=None, start=-1, end=365):
    """Create one certificate signed by issuer_key (the root signs itself)."""
    builder = (
        x509.CertificateBuilder()
        .subject_name(make_name(common_name))
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now() + dt.timedelta(days=start))
        .not_valid_after(now() + dt.timedelta(days=end))
        .add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=path_length if is_ca else None),
            critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                       critical=False)
    )
    if issuer_key is not key:    # everything except the root names its issuer's key
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False)
    if is_ca:
        builder = builder.add_extension(
            x509.KeyUsage(digital_signature=False, content_commitment=False,
                          key_encipherment=False, data_encipherment=False,
                          key_agreement=False, key_cert_sign=True, crl_sign=True,
                          encipher_only=False, decipher_only=False),
            critical=True)
    else:
        builder = builder.add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False,
                          key_encipherment=False, data_encipherment=False,
                          key_agreement=False, key_cert_sign=False, crl_sign=False,
                          encipher_only=False, decipher_only=False),
            critical=True)
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        if dns_names:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(d) for d in dns_names]),
                critical=False)
    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


def pem_of(*certs):
    return b"".join(c.public_bytes(PEM) for c in certs)


def write(filename, data):
    (OUT_DIR / filename).write_bytes(data)
    print("created", filename)


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # Root CA: self-signed, valid 10 years
    root_key = new_key()
    root = build("CertCheck Test Root CA", root_key, make_name("CertCheck Test Root CA"),
                 root_key, is_ca=True, start=-500, end=3650)

    # Intermediate CA: signed by the root, may not sign further CAs
    inter_key = new_key()
    inter = build("CertCheck Test Intermediate CA", inter_key, root.subject, root_key,
                  is_ca=True, path_length=0, start=-500, end=1825)

    # Leaf: signed by the intermediate
    leaf_key = new_key()
    leaf = build("chain.example.com", leaf_key, inter.subject, inter_key,
                 is_ca=False, dns_names=["chain.example.com"])

    # Expired leaf from the same CA (400 days ago until 10 days ago)
    expired_leaf = build("expired-chain.example.com", new_key(), inter.subject, inter_key,
                         is_ca=False, dns_names=["expired-chain.example.com"],
                         start=-400, end=-10)

    # Leaf with no SAN extension, from the same CA
    nosan_leaf = build("nosan-chain.example.com", new_key(), inter.subject, inter_key,
                       is_ca=False, dns_names=None)

    # A completely unrelated root, used as the "wrong trust anchor"
    other_key = new_key()
    other_root = build("Other Unrelated Root CA", other_key,
                       make_name("Other Unrelated Root CA"), other_key,
                       is_ca=True, end=3650)

    write("chain_root.pem", pem_of(root))
    write("chain_intermediate.pem", pem_of(inter))
    write("chain_leaf.pem", pem_of(leaf))                       # leaf ONLY (incomplete)
    write("chain_full.pem", pem_of(leaf, inter))                # what a good server sends
    write("chain_bundle_with_root.pem", pem_of(leaf, inter, root))
    write("chain_expired_full.pem", pem_of(expired_leaf, inter))
    write("chain_nosan_leaf.pem", pem_of(nosan_leaf))
    write("other_root.pem", pem_of(other_root))


if __name__ == "__main__":
    main()