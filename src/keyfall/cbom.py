"""CycloneDX 1.6 CBOM export: one firmware component per image, one algorithm and one key asset per anchor."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from . import __version__
from .model import PQ_ALGS, FirmwareReport

_ALG_PROPS = {
    "rsa-1024": ("signature", None, "1024"), "rsa-2048": ("signature", None, "2048"),
    "rsa-3072": ("signature", None, "3072"), "rsa-4096": ("signature", None, "4096"),
    "ecdsa-p192": ("signature", "nist/P-192", None), "ecdsa-p256": ("signature", "nist/P-256", None),
    "ecdsa-p384": ("signature", "nist/P-384", None), "ecdsa-p521": ("signature", "nist/P-521", None),
    "ecdsa-secp256k1": ("signature", "secg/secp256k1", None), "ed25519": ("signature", "edwards/Ed25519", None),
    "ed448": ("signature", "edwards/Ed448", None), "x25519": ("key-agree", "montgomery/Curve25519", None),
    "ml-dsa-44": ("signature", None, "44"), "ml-dsa-65": ("signature", None, "65"), "ml-dsa-87": ("signature", None, "87"),
}
_PQ_LEVEL = {"ml-dsa-44": 2, "ml-dsa-65": 3, "ml-dsa-87": 5}


def _alg_component(alg: str) -> dict:
    primitive, curve, param = _ALG_PROPS.get(alg, ("other", None, None))
    props: dict = {"primitive": primitive, "nistQuantumSecurityLevel": _PQ_LEVEL.get(alg, 0)}
    if curve:
        props["curve"] = curve
    if param:
        props["parameterSetIdentifier"] = param
    return {"type": "cryptographic-asset", "bom-ref": f"alg:{alg}", "name": alg,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props}}


def to_cbom(reports: list[FirmwareReport]) -> dict:
    components, algs = [], {}
    for rep in reports:
        fw_ref = f"fw:{rep.image_sha256}"
        components.append({
            "type": "firmware", "bom-ref": fw_ref, "name": rep.image_name,
            "hashes": [{"alg": "SHA-256", "content": rep.image_sha256}],
            "properties": [
                {"name": "keyfall:fixability", "value": rep.fixability},
                {"name": "keyfall:pq_path", "value": rep.pq_path},
                {"name": "keyfall:chip_family", "value": rep.chip_family or "unknown"},
            ],
        })
        for n, a in enumerate(rep.anchors):
            algs.setdefault(a.alg, _alg_component(a.alg))
            components.append({
                "type": "cryptographic-asset", "bom-ref": f"key:{rep.image_sha256[:16]}:{n}",
                "name": f"{a.purpose} key ({a.alg})",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "public-key", "algorithmRef": f"alg:{a.alg}",
                        **({"id": a.key_sha256} if a.key_sha256 else {}),
                    },
                },
                "properties": [
                    {"name": "keyfall:firmware", "value": fw_ref},
                    {"name": "keyfall:purpose", "value": a.purpose},
                    {"name": "keyfall:storage", "value": a.storage},
                    {"name": "keyfall:rekeyable", "value": a.rekeyable},
                    {"name": "keyfall:location", "value": a.location},
                    {"name": "keyfall:post_quantum", "value": str(a.alg in PQ_ALGS).lower()},
                ],
            })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "tools": {"components": [{"type": "application", "name": "keyfall", "version": __version__}]}},
        "components": list(algs.values()) + components,
    }
