"""
crypto_analyzer.py - Module 5: cryptographic analyzer.

Judges two things on the certificate we were given:
  1. the public key (algorithm and size)
  2. the signature hash the issuer used
It does not judge dates, names, trust or revocation.
"""
from config import (MIN_DSA_BITS, MIN_EC_BITS, MIN_RSA_BITS, PREFERRED_EC_BITS,
                    STRONG_HASH_ALGORITHMS, STRONG_RSA_BITS, WEAK_HASH_ALGORITHMS)
from modules.statuses import ERROR, FAILED, PASSED, WARNING


def _component(status, state, message, explanation):
    """Same keys for every outcome, so the API and PDF code stay simple."""
    return {"status": status, "state": state,
            "message": message, "explanation": explanation}


def _unknown(what):
    return _component(ERROR, "UNKNOWN", f"The {what} could not be analyzed.",
                      "The data was missing or not understood, so this check "
                      "gives no assurance either way.")


# ------------------------------------------------------------ public key

def analyze_key(public_key) -> dict:
    if not isinstance(public_key, dict):
        return _unknown("public key")
    algorithm = public_key.get("algorithm")
    bits = public_key.get("size_bits")
    curve = public_key.get("curve")

    if algorithm in ("Ed25519", "Ed448"):
        return _component(PASSED, "STRONG", f"{algorithm} key.",
                          "Modern elliptic-curve signature key with a fixed, "
                          "strong security level.")

    if algorithm not in ("RSA", "EC", "DSA") or not isinstance(bits, int):
        return _unknown("public key")

    if algorithm == "RSA":
        if bits < MIN_RSA_BITS:
            return _component(
                FAILED, "WEAK", f"RSA key is only {bits} bits (minimum {MIN_RSA_BITS}).",
                "RSA security depends on how hard it is to factor a very large "
                "number. Keys below 2048 bits are within reach of well-funded "
                "attackers, and guidance such as NIST and the CA/Browser Forum "
                "no longer accepts them.")
        if bits >= STRONG_RSA_BITS:
            return _component(PASSED, "STRONG", f"RSA key of {bits} bits.",
                              "This is above the 2048-bit minimum.")
        return _component(PASSED, "ACCEPTABLE", f"RSA key of {bits} bits.",
                          "This meets the 2048-bit minimum. 3072 bits or more "
                          "would be considered strong.")

    if algorithm == "EC":
        label = f"EC key on curve {curve}" if curve else "EC key"
        if bits < MIN_EC_BITS:
            return _component(
                FAILED, "WEAK", f"{label} is only {bits} bits (minimum {MIN_EC_BITS}).",
                "Elliptic-curve keys are much smaller than RSA keys for the "
                "same strength, but curves below 224 bits are too small to be "
                "considered secure today.")
        if bits < PREFERRED_EC_BITS:
            return _component(
                WARNING, "OUTDATED", f"{label} of {bits} bits is below the preferred "
                f"{PREFERRED_EC_BITS}.",
                "Not broken, but modern certificates use P-256 or larger.")
        return _component(PASSED, "ACCEPTABLE", f"{label} of {bits} bits.",
                          "A 256-bit EC key gives security comparable to a "
                          "3072-bit RSA key.")

    # DSA
    if bits < MIN_DSA_BITS:
        return _component(FAILED, "WEAK", f"DSA key is only {bits} bits.",
                          "DSA keys below 2048 bits are too small to be secure.")
    return _component(WARNING, "OUTDATED", f"DSA key of {bits} bits.",
                      "DSA is outdated and not used for modern web certificates.")


# ------------------------------------------------------------ signature

def analyze_signature(signature) -> dict:
    if not isinstance(signature, dict):
        return _unknown("signature algorithm")
    name = str(signature.get("algorithm") or "").lower()
    hash_name = signature.get("hash")

    if hash_name is None:
        # Ed25519 / Ed448 have a built-in hash and no separate hash name.
        if name in ("ed25519", "ed448"):
            return _component(PASSED, "STRONG", f"Signed with {name}.",
                              "This algorithm includes its own strong hashing.")
        return _unknown("signature hash")

    normalized = str(hash_name).lower().replace("-", "_")
    shown = signature.get("algorithm") or hash_name
    if normalized in WEAK_HASH_ALGORITHMS:
        return _component(
            FAILED, "WEAK", f"Signature uses {normalized.upper()} ({shown}).",
            f"{normalized.upper()} has known collision attacks. An attacker "
            "could build a different certificate with the same hash and reuse "
            "the issuer's signature. Browsers reject such certificates.")
    if normalized in STRONG_HASH_ALGORITHMS:
        return _component(PASSED, "ACCEPTABLE", f"Signature uses {normalized.upper()} ({shown}).",
                          "This hash function has no known practical attacks.")
    return _component(
        WARNING, "OUTDATED", f"Signature hash {normalized.upper()} is not on the strong list.",
        "Not known to be broken, but it is not one of the hash functions "
        "CertCheck recommends (SHA-256, SHA-384, SHA-512, SHA-3).")


# ------------------------------------------------------------ main check

_ORDER = [FAILED, ERROR, WARNING, PASSED]          # worst first
_OVERALL_STATE = {FAILED: "WEAK", ERROR: "UNKNOWN", WARNING: "OUTDATED", PASSED: "ACCEPTABLE"}


def check_crypto(parsed: dict) -> dict:
    """parsed : dictionary from parse_certificate()"""
    parsed = parsed if isinstance(parsed, dict) else {}
    key = analyze_key(parsed.get("public_key"))
    sig = analyze_signature(parsed.get("signature"))

    # The overall status is the WORST of the two. It is PASSED only if both passed.
    overall = next(s for s in _ORDER if key["status"] == s or sig["status"] == s)

    problems = [c["message"] for c in (key, sig) if c["status"] != PASSED]
    message = ("Public key and signature algorithm are acceptable." if not problems
               else " ".join(problems))
    return {
        "check": "crypto",
        "status": overall,
        "state": _OVERALL_STATE[overall],
        "message": message,
        "explanation": "Key strength and signature hash were assessed separately. "
                       "Strong cryptography does not make a certificate trusted.",
        "key": key,
        "signature": sig,
        # Flags for the risk engine: True ONLY for a confirmed failure.
        "weak_key": key["status"] == FAILED,
        "weak_signature": sig["status"] == FAILED,
    }