"""Atlas directory loading and ML-DSA signed bundles."""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from keyfall.atlas.schema import validate

BUNDLE_FORMAT = "keyfall-atlas-bundle/1"
SIG_ALG = "ml-dsa-65"


class BundleError(Exception):
    """Invalid bundle format or signature."""


def load_dir(path: str | Path) -> list[dict]:
    """Load and validate all *.json records under path (any depth)."""
    root = Path(path)
    if not root.is_dir():
        raise FileNotFoundError(f"not a directory: {root}")

    records: list[dict] = []
    for json_path in sorted(root.rglob("*.json")):
        try:
            raw = json_path.read_text(encoding="utf-8")
            record = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{json_path.name}: invalid JSON: {exc}") from exc
        errs = validate(record)
        if errs:
            raise ValueError(f"{json_path.name}: " + "; ".join(errs))
        records.append(record)
    return records


def build_bundle(records: list[dict], out_path: str | Path) -> None:
    """Write an unsigned atlas bundle JSON file."""
    for i, record in enumerate(records):
        errs = validate(record)
        if errs:
            raise ValueError(f"records[{i}]: " + "; ".join(errs))

    bundle = {
        "format": BUNDLE_FORMAT,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "records": records,
    }
    path = Path(out_path)
    path.write_text(
        json.dumps(bundle, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def sign_bundle(bundle_path: str | Path, private_key_pem_path: str | Path) -> None:
    """Sign the bundle file bytes; write a detached .sig JSON next to it."""
    bundle_path = Path(bundle_path)
    pem = Path(private_key_pem_path).read_bytes()
    private_key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(private_key, mldsa.MLDSA65PrivateKey):
        raise BundleError("private key must be ML-DSA-65")

    bundle_bytes = bundle_path.read_bytes()
    signature = private_key.sign(bundle_bytes)
    pub_raw = private_key.public_key().public_bytes_raw()
    key_id = hashlib.sha256(pub_raw).hexdigest()

    sig_path = Path(f"{bundle_path}.sig")
    sig_doc = {
        "alg": SIG_ALG,
        "key_id": key_id,
        "sig": base64.b64encode(signature).decode("ascii"),
    }
    sig_path.write_text(json.dumps(sig_doc, indent=2) + "\n", encoding="utf-8")


def verify_bundle(bundle_path: str | Path, public_key_bytes: bytes) -> list[dict]:
    """Verify detached signature and return validated records."""
    bundle_path = Path(bundle_path)
    sig_path = Path(f"{bundle_path}.sig")
    if not sig_path.is_file():
        raise BundleError(f"missing signature file: {sig_path}")

    try:
        sig_doc = json.loads(sig_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BundleError(f"invalid signature JSON: {exc}") from exc

    if sig_doc.get("alg") != SIG_ALG:
        raise BundleError(f"unsupported signature alg: {sig_doc.get('alg')!r}")

    pub_key = mldsa.MLDSA65PublicKey.from_public_bytes(public_key_bytes)
    expected_key_id = hashlib.sha256(public_key_bytes).hexdigest()
    if sig_doc.get("key_id") != expected_key_id:
        raise BundleError("signature key_id does not match public key")

    try:
        signature = base64.b64decode(sig_doc["sig"])
    except (KeyError, ValueError) as exc:
        raise BundleError("invalid signature document") from exc

    bundle_bytes = bundle_path.read_bytes()
    try:
        pub_key.verify(signature, bundle_bytes)
    except Exception as exc:
        raise BundleError("bundle signature verification failed") from exc

    try:
        bundle = json.loads(bundle_bytes.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise BundleError(f"invalid bundle JSON: {exc}") from exc

    if bundle.get("format") != BUNDLE_FORMAT:
        raise BundleError(f"bad bundle format: {bundle.get('format')!r}")

    records = bundle.get("records")
    if not isinstance(records, list):
        raise BundleError("bundle records must be a list")

    for i, record in enumerate(records):
        errs = validate(record)
        if errs:
            raise BundleError(f"records[{i}]: " + "; ".join(errs))
    return records


def generate_keypair(out_dir: str | Path) -> tuple[Path, Path]:
    """Generate ML-DSA-65 keypair; returns (private_pem_path, public_raw_path)."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    private_key = mldsa.MLDSA65PrivateKey.generate()
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = private_key.public_key().public_bytes_raw()

    priv_path = out / "atlas-private.pem"
    pub_path = out / "atlas-pubkey.bin"
    priv_path.write_bytes(pem)
    pub_path.write_bytes(pub_raw)
    return priv_path, pub_path


def trusted_public_key() -> bytes | None:
    """Embedded atlas signing public key (raw bytes), if shipped."""
    path = Path(__file__).resolve().parent.parent / "data" / "atlas-pubkey.bin"
    if not path.is_file():
        return None
    return path.read_bytes()