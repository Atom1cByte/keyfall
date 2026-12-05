"""Find raw uncompressed EC points and DER SPKI public keys inside binaries."""
from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .. import keys
from ..model import Anchor

# NIST prime and curve coefficient b, as exact integers.
P256_P = int("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
P256_B = int("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
P384_P = int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
    "FFFFFFFF0000000000000000FFFFFFFF",
    16,
)
P384_B = int(
    "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A"
    "C656398D8A2ED19D2A85C8EDD3EC2AEF",
    16,
)

# id-ecPublicKey and rsaEncryption OIDs, with their DER tag+length bytes.
_EC_OID = bytes.fromhex("06072A8648CE3D0201")
_RSA_OID = bytes.fromhex("06092A864886F70D010101")


def _on_curve(x: int, y: int, p: int, b: int) -> bool:
    """True iff (x, y) satisfies y^2 = x^3 - 3x + b (mod p)."""
    if x < 0 or y < 0 or x >= p or y >= p:
        return False
    return (y * y - (x * x * x - 3 * x + b)) % p == 0


def _gen_and_2g(curve):
    g = ec.derive_private_key(1, curve).public_key().public_numbers()
    d = ec.derive_private_key(2, curve).public_key().public_numbers()
    return (g.x, g.y), (d.x, d.y)


# Generators (and 2G) occur in nearly every crypto library binary; skip them.
_P256_G, _P256_2G = _gen_and_2g(ec.SECP256R1())
_P384_G, _P384_2G = _gen_and_2g(ec.SECP384R1())


def _der_length(data: bytes, pos: int):
    """Return (content_length, header_length) for a DER length at *pos*."""
    if pos >= len(data):
        return None
    first = data[pos]
    if first < 0x80:
        return first, 1
    n = first & 0x7F
    if n == 0 or n > 4 or pos + 1 + n > len(data):
        return None
    return int.from_bytes(data[pos + 1 : pos + 1 + n], "big"), 1 + n


def _der_spki_anchors(data: bytes, seen: set[str], prefix: str):
    out: list[Anchor] = []
    ranges: list[tuple[int, int]] = []
    for oid in (_EC_OID, _RSA_OID):
        pos = data.find(oid)
        while pos != -1:
            low = max(pos - 32, 0)
            for start in range(pos, low - 1, -1):
                if data[start] != 0x30:  # SEQUENCE tag
                    continue
                parsed = _der_length(data, start + 1)
                if parsed is None:
                    continue
                length, header = parsed
                end = start + 1 + header + length
                if end > len(data):
                    continue
                try:
                    pub = serialization.load_der_public_key(data[start:end])
                except Exception:
                    continue
                digest = keys.spki_sha256(pub)
                if digest in seen:
                    break
                seen.add(digest)
                out.append(
                    Anchor(
                        purpose="unknown",
                        alg=keys.alg_of(pub),
                        source="der-spki",
                        location=f"{prefix}offset:0x{start:x}",
                        key_sha256=digest,
                        storage="unknown",
                        rekeyable="unknown",
                    )
                )
                ranges.append((start, end))
                break
            pos = data.find(oid, pos + 1)
    return out, ranges


def _raw_point_anchors(data: bytes, ranges, seen: set[str], prefix: str) -> list[Anchor]:
    out: list[Anchor] = []
    specs = (
        (32, P256_P, P256_B, ec.SECP256R1(), "ecdsa-p256", (_P256_G, _P256_2G)),
        (48, P384_P, P384_B, ec.SECP384R1(), "ecdsa-p384", (_P384_G, _P384_2G)),
    )
    pos = data.find(b"\x04")
    while pos != -1:
        if not any(start <= pos < end for start, end in ranges):
            for half, p, b, curve, alg, skip in specs:
                end = pos + 1 + 2 * half
                if end > len(data):
                    continue
                x = int.from_bytes(data[pos + 1 : pos + 1 + half], "big")
                if x >= p:  # cheap filter before the modular check
                    continue
                y = int.from_bytes(data[pos + 1 + half : end], "big")
                if y >= p:
                    continue
                if not _on_curve(x, y, p, b):
                    continue
                if (x, y) in skip:
                    continue
                try:
                    pub = ec.EllipticCurvePublicNumbers(x, y, curve).public_key()
                except Exception:
                    continue
                digest = keys.spki_sha256(pub)
                if digest in seen:
                    continue
                seen.add(digest)
                out.append(
                    Anchor(
                        purpose="unknown",
                        alg=alg,
                        source="raw-ec-point",
                        location=f"{prefix}offset:0x{pos:x}",
                        key_sha256=digest,
                        storage="unknown",
                        rekeyable="unknown",
                        notes=["raw point found in binary; purpose unknown"],
                    )
                )
        pos = data.find(b"\x04", pos + 1)
    return out


# Crypto libraries carry precomputed tables of curve points (e.g. mbedTLS comb tables): not keys.
_CRYPTO_LIB_HINTS = ("libmbedcrypto", "libcrypto", "libwolfssl", "libgcrypt", "libnettle", "libhogweed",
                     "libsodium", "libgnutls", "libtomcrypt", "libbearssl", "libssl")
TABLE_CLUSTER = 4          # this many raw points ...
TABLE_WINDOW = 8192        # ... within this many bytes look like a precomputed table


def _drop_tables(raw: list[Anchor]) -> list[Anchor]:
    offs = sorted((int(a.location.rsplit("offset:0x", 1)[1], 16), a) for a in raw)
    drop = set()
    for i in range(len(offs)):
        j = i
        while j + 1 < len(offs) and offs[j + 1][0] - offs[i][0] <= TABLE_WINDOW:
            j += 1
        if j - i + 1 >= TABLE_CLUSTER:
            drop.update(id(a) for _, a in offs[i:j + 1])
    return [a for a in raw if id(a) not in drop]


def find_ec_points(data: bytes, location_prefix: str = "") -> list[Anchor]:
    """Find raw EC points and DER-encoded SPKI public keys in *data*.

    Raw points are skipped inside known crypto libraries and when they cluster like a
    precomputed point table; DER SPKI keys are always reported (they are structured keys).
    """
    seen: set[str] = set()
    spki_anchors, covered = _der_spki_anchors(data, seen, location_prefix)
    name = location_prefix.rstrip(":").rsplit("/", 1)[-1].lower()
    if any(h in name for h in _CRYPTO_LIB_HINTS):
        return spki_anchors
    return spki_anchors + _drop_tables(_raw_point_anchors(data, covered, seen, location_prefix))
