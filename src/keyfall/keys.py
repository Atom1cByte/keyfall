"""Turn public keys into canonical ALGS names and stable fingerprints."""
from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x25519

_CURVES = {
    "secp192r1": "ecdsa-p192",
    "secp256r1": "ecdsa-p256",
    "secp384r1": "ecdsa-p384",
    "secp521r1": "ecdsa-p521",
    "secp256k1": "ecdsa-secp256k1",
}


def alg_of(pub) -> str:
    """Canonical ALGS name for a `cryptography` public key object."""
    if isinstance(pub, rsa.RSAPublicKey):
        return {1024: "rsa-1024", 2048: "rsa-2048", 3072: "rsa-3072", 4096: "rsa-4096"}.get(pub.key_size, "rsa-other")
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return _CURVES.get(pub.curve.name, "unknown")
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "ed25519"
    if isinstance(pub, ed448.Ed448PublicKey):
        return "ed448"
    if isinstance(pub, x25519.X25519PublicKey):
        return "x25519"
    if isinstance(pub, dsa.DSAPublicKey):
        return "unknown"
    name = type(pub).__name__.lower()  # ML-DSA classes in cryptography>=46
    for lvl in ("44", "65", "87"):
        if "mldsa" in name and lvl in name:
            return f"ml-dsa-{lvl}"
    return "unknown"


def spki_sha256(pub) -> str:
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def raw_sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()
