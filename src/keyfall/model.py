"""Shared data model. Every module produces or consumes these types.

Values are plain strings (not Enums) so records serialize to JSON as-is;
the allowed values are listed in the *_VALUES tuples and checked by validate().
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

PURPOSES = (
    "secure-boot", "update", "recovery", "package-signing", "admin-login",
    "sso", "tunnel", "tls-server", "ca-bundle", "unknown",
)
STORAGES = ("rom", "efuse", "otp", "flash", "filesystem", "unknown")
REKEYABLE = ("yes", "limited", "no", "unknown")
VERDICTS = ("forgeable", "rejects", "unknown", "n/a")
TWIN_SCOPES = ("verifier-only", "bootloader", "device")
FIXABILITY = ("not-affected", "fixable-by-update", "fixable-limited", "unfixable-in-silicon", "unknown")
PQ_PATH = ("yes", "no", "unknown")

# Canonical algorithm names. Parsers MUST map to one of these.
ALGS = (
    "rsa-1024", "rsa-2048", "rsa-3072", "rsa-4096", "rsa-other",
    "ecdsa-p192", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "ecdsa-secp256k1",
    "ed25519", "ed448", "x25519",
    "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa", "lms", "xmss",
    "hmac", "unknown",
)
# Algorithms flagged by NSA PP-26-4956 (256-bit-and-below curves).
WEAK_CURVES = {"ecdsa-p192", "ecdsa-p256", "ecdsa-secp256k1", "ed25519", "x25519"}
PQ_ALGS = {"ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa", "lms", "xmss"}


def alg_risk(alg: str) -> str:
    """'pq' | 'weak-curve' | 'classical' | 'unknown'."""
    if alg in PQ_ALGS:
        return "pq"
    if alg in WEAK_CURVES:
        return "weak-curve"
    if alg in ("unknown", "hmac"):
        return "unknown"
    return "classical"


@dataclass
class Anchor:
    """One trust anchor: a public key (or key digest) the device trusts for something."""
    purpose: str                      # PURPOSES
    alg: str                          # ALGS
    storage: str = "unknown"          # STORAGES
    rekeyable: str = "unknown"        # REKEYABLE
    location: str = ""                # where found: file path inside image, or "offset:0x1234"
    source: str = ""                  # which detector found it, e.g. "fit-dtb", "mcuboot-tlv", "pem"
    key_sha256: str = ""              # sha256 of DER SubjectPublicKeyInfo (or raw key bytes if no SPKI)
    subject: str = ""                 # cert subject / key comment / DTB key-name-hint
    notes: list[str] = field(default_factory=list)
    spare_slots: int | None = None    # for efuse/otp with revocation slots

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ImageInfo:
    """What the identify step learned about an image or an extracted component."""
    format: str                       # e.g. "u-boot-fit", "mcuboot", "esp-idf-app", "esp-idf-bootloader", "uimage", "dtb", "filesystem", "unknown"
    path: str = ""                    # path inside the unpacked tree ("" = the top-level file)
    chip_family: str = ""             # e.g. "esp32", "esp32-c3", "imx8m", "" if unknown
    version: str = ""                 # firmware version if the format carries one
    signed: bool | None = None        # does the image carry a signature
    sig_algs: list[str] = field(default_factory=list)  # ALGS used by signatures on this image
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class Verdict:
    test: str                         # forged-classical | unsigned | hybrid-downgrade | rollback | fallback
    result: str                       # VERDICTS
    twin: str                         # e.g. "u-boot-sandbox", "mcuboot-sim"
    twin_scope: str                   # TWIN_SCOPES
    evidence_sha256: str = ""
    detail: str = ""


@dataclass
class FirmwareReport:
    """Output of `keyfall firmware`. Also the body of an atlas firmware record."""
    image_sha256: str
    image_name: str
    images: list[ImageInfo] = field(default_factory=list)
    anchors: list[Anchor] = field(default_factory=list)
    verdicts: list[Verdict] = field(default_factory=list)
    fixability: str = "unknown"       # FIXABILITY: can trust move off the NSA-flagged curves?
    pq_path: str = "unknown"          # PQ_PATH: can this silicon ever do post-quantum secure boot?
    chip_family: str = ""
    reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_anchor(a: Anchor) -> list[str]:
    errs = []
    if a.purpose not in PURPOSES:
        errs.append(f"bad purpose {a.purpose!r}")
    if a.alg not in ALGS:
        errs.append(f"bad alg {a.alg!r}")
    if a.storage not in STORAGES:
        errs.append(f"bad storage {a.storage!r}")
    if a.rekeyable not in REKEYABLE:
        errs.append(f"bad rekeyable {a.rekeyable!r}")
    return errs
