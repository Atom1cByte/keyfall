"""U-Boot control DTB — public verification keys under /signature."""
from __future__ import annotations

import struct

from cryptography.hazmat.primitives.asymmetric import ec, rsa

from .. import keys
from ..model import Anchor, ImageInfo
from .dtb import Node, find_fdts, parse_fdt
from .fit import sig_alg_from_algo

NAME = "u-boot-control-dtb"

_CURVE_BY_UBOOT = {
    "prime256v1": ec.SECP256R1(),
    "secp256r1": ec.SECP256R1(),
    "secp384r1": ec.SECP384R1(),
}


def _cells_to_int(data: bytes) -> int:
    """Big-endian integer from u32 cells (U-Boot ``fdt_add_bignum`` layout) or raw bytes."""
    if not data:
        return 0
    if len(data) % 4 == 0:
        n = 0
        for i in range(0, len(data), 4):
            n = (n << 32) | struct.unpack(">I", data[i : i + 4])[0]
        return n
    return int.from_bytes(data, "big")


def _read_u64(prop: bytes) -> int:
    if len(prop) >= 8:
        return struct.unpack(">Q", prop[:8])[0]
    return int.from_bytes(prop, "big")


def _parse_rsa_pubkey(node: Node) -> rsa.RSAPublicKey | None:
    bits = node.prop_u32("rsa,num-bits", 0)
    mod_raw = node.props.get("rsa,modulus")
    exp_raw = node.props.get("rsa,exponent")
    if not mod_raw or not exp_raw or not bits:
        return None
    try:
        n = _cells_to_int(mod_raw)
        e = _read_u64(exp_raw)
        return rsa.RSAPublicNumbers(e, n).public_key()
    except (ValueError, TypeError):
        return None


def _parse_ec_pubkey(node: Node) -> ec.EllipticCurvePublicKey | None:
    curve_name = node.prop_str("ecdsa,curve")
    x_raw = node.props.get("ecdsa,x-point")
    y_raw = node.props.get("ecdsa,y-point")
    if not curve_name or not x_raw or not y_raw:
        return None
    curve = _CURVE_BY_UBOOT.get(curve_name)
    if curve is None:
        return None
    order_bytes = (curve.key_size + 7) // 8
    try:
        xb = x_raw if len(x_raw) == order_bytes else x_raw[-order_bytes:]
        yb = y_raw if len(y_raw) == order_bytes else y_raw[-order_bytes:]
        if len(xb) != order_bytes or len(yb) != order_bytes:
            xb = _cells_to_int(x_raw).to_bytes(order_bytes, "big")
            yb = _cells_to_int(y_raw).to_bytes(order_bytes, "big")
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(xb, "big"),
            int.from_bytes(yb, "big"),
            curve,
        ).public_key()
    except (ValueError, TypeError):
        return None


def _required_note(node: Node) -> str:
    if "required" not in node.props:
        return "not required: verification is optional for this key"
    val = node.prop_str("required")
    return f"required={val!r}"


def _key_anchors(sig_node: Node, dtb_offset: int) -> list[Anchor]:
    out: list[Anchor] = []
    for child in sig_node.children:
        if not child.name.startswith("key-"):
            continue
        algo_str = child.prop_str("algo")
        alg = sig_alg_from_algo(algo_str)
        subject = child.prop_str("key-name-hint") or child.name.removeprefix("key-")
        notes = [_required_note(child), f"algo={algo_str}" if algo_str else "algo absent"]

        key_sha = ""
        pub = _parse_rsa_pubkey(child)
        if pub is None:
            pub = _parse_ec_pubkey(child)
        if pub is not None:
            alg = keys.alg_of(pub)
            key_sha = keys.spki_sha256(pub)
        elif alg == "unknown" and algo_str:
            notes.append("could not parse key material from DTB properties")

        loc = f"offset:0x{dtb_offset:x}:/signature/{child.name}"
        out.append(
            Anchor(
                purpose="secure-boot",
                alg=alg,
                storage="flash",
                rekeyable="unknown",
                location=loc,
                source=NAME,
                key_sha256=key_sha,
                subject=subject,
                notes=notes,
            )
        )
    return out


def identify(data: bytes, path: str = "") -> ImageInfo | None:
    for off in find_fdts(data):
        try:
            root = parse_fdt(data, off)
        except (ValueError, struct.error):
            continue
        sig = root.get("/signature")
        if sig is None:
            continue
        if not any(c.name.startswith("key-") for c in sig.children):
            continue
        return ImageInfo(
            format=NAME,
            path=path,
            signed=None,
            details={"dtb_offset": off},
        )
    return None


def anchors(data: bytes, info: ImageInfo) -> list[Anchor]:
    off = int(info.details.get("dtb_offset", 0))
    try:
        root = parse_fdt(data, off)
    except (ValueError, struct.error):
        return []
    sig = root.get("/signature")
    if sig is None:
        return []
    return _key_anchors(sig, off)