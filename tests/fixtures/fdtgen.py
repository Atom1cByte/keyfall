"""Build FDT byte blobs for tests (mimics U-Boot FIT / control-DTB layout)."""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric import ec, rsa

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_END = 9


def _align4(n: int) -> int:
    return (n + 3) & ~3


def _pstr(s: str) -> bytes:
    return s.encode("utf-8") + b"\x00"


def _pu32(n: int) -> bytes:
    return struct.pack(">I", n & 0xFFFFFFFF)


def _pu64(n: int) -> bytes:
    return struct.pack(">Q", n & 0xFFFFFFFFFFFFFFFF)


def bignum_prop(value: int, num_bits: int) -> bytes:
    """Encode like U-Boot ``fdt_add_bignum`` (big-endian u32 cells, MSW first)."""
    nwords = num_bits // 32
    buf = bytearray(nwords * 4)
    v = value
    for idx in range(nwords - 1, -1, -1):
        struct.pack_into(">I", buf, idx * 4, v & 0xFFFFFFFF)
        v >>= 32
    return bytes(buf)


@dataclass
class FdtNode:
    name: str
    props: dict[str, bytes] = field(default_factory=dict)
    children: list[FdtNode] = field(default_factory=list)

    def set_str(self, key: str, val: str) -> None:
        self.props[key] = val.encode("utf-8") + b"\x00"

    def set_u32(self, key: str, val: int) -> None:
        self.props[key] = _pu32(val)

    def set_bytes(self, key: str, val: bytes) -> None:
        self.props[key] = val


def build_fdt(root: FdtNode) -> bytes:
    struct_block = bytearray()
    string_offsets: dict[str, int] = {}
    strings_len = 0

    def intern_name(n: str) -> int:
        nonlocal strings_len
        if n not in string_offsets:
            string_offsets[n] = strings_len
            strings_len += len(_pstr(n))
        return string_offsets[n]

    def write_node(node: FdtNode) -> None:
        struct_block.extend(struct.pack(">I", FDT_BEGIN_NODE))
        name_bytes = _pstr(node.name)
        struct_block.extend(name_bytes)
        pad = _align4(len(name_bytes)) - len(name_bytes)
        struct_block.extend(b"\x00" * pad)

        for key in sorted(node.props.keys()):
            val = node.props[key]
            struct_block.extend(struct.pack(">I", FDT_PROP))
            struct_block.extend(struct.pack(">I", len(val)))
            struct_block.extend(struct.pack(">I", intern_name(key)))
            struct_block.extend(val)
            pad = _align4(len(val)) - len(val)
            struct_block.extend(b"\x00" * pad)

        for child in node.children:
            write_node(child)

        struct_block.extend(struct.pack(">I", FDT_END_NODE))

    write_node(root)
    struct_block.extend(struct.pack(">I", FDT_END))

    strings_block = b"".join(_pstr(n) for n in string_offsets.keys())
    mem_rsv = struct.pack(">QQ", 0, 0)

    off_mem = _align4(40)  # FDT_ALIGN(sizeof(fdt_header), 8) for v17
    off_struct = off_mem + len(mem_rsv)
    off_strings = off_struct + len(struct_block)
    totalsize = off_strings + len(strings_block)

    header = struct.pack(
        ">10I",
        FDT_MAGIC,
        totalsize,
        off_struct,
        off_strings,
        off_mem,
        17,
        16,
        0,
        len(strings_block),
        len(struct_block),
    )

    return header + mem_rsv + bytes(struct_block) + strings_block


def _rsa_key_node(name: str, priv: rsa.RSAPrivateKey, *, required: str | None = "conf") -> FdtNode:
    pub = priv.public_key()
    nums = pub.public_numbers()
    bits = pub.key_size
    node = FdtNode(name)
    hint = name.removeprefix("key-")
    node.set_str("key-name-hint", hint)
    node.set_str("algo", f"sha256,rsa{bits}")
    if required is not None:
        node.set_str("required", required)
    node.set_u32("rsa,num-bits", bits)
    node.props["rsa,modulus"] = bignum_prop(nums.n, bits)
    node.props["rsa,exponent"] = _pu64(nums.e)
    r_squared = pow(2, 2 * bits, nums.n)
    node.props["rsa,r-squared"] = bignum_prop(r_squared, bits)
    word0 = nums.n & 0xFFFFFFFF
    inv = pow(word0, -1, 2**32)
    node.set_u32("rsa,n0-inverse", (2**32 - inv) & 0xFFFFFFFF)
    return node


def _ec_key_node(name: str, priv: ec.EllipticCurvePrivateKey) -> FdtNode:
    pub = priv.public_key()
    nums = pub.public_numbers()
    curve_name = "prime256v1" if pub.curve.name == "secp256r1" else pub.curve.name
    bits = pub.curve.key_size
    node = FdtNode(name)
    hint = name.removeprefix("key-")
    node.set_str("key-name-hint", hint)
    node.set_str("algo", "sha256,ecdsa256")
    node.set_str("ecdsa,curve", curve_name)
    node.props["ecdsa,x-point"] = bignum_prop(nums.x, bits)
    node.props["ecdsa,y-point"] = bignum_prop(nums.y, bits)
    return node


def generate_rsa2048() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def generate_ec_p256() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def build_control_dtb(
    rsa_priv: rsa.RSAPrivateKey | None = None,
    ec_priv: ec.EllipticCurvePrivateKey | None = None,
) -> tuple[bytes, rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]:
    if rsa_priv is None:
        rsa_priv = generate_rsa2048()
    if ec_priv is None:
        ec_priv = generate_ec_p256()

    root = FdtNode("")
    sig = FdtNode("signature")
    sig.children.append(_rsa_key_node("key-dev", rsa_priv))
    sig.children.append(_ec_key_node("key-ec", ec_priv))
    root.children.append(sig)
    return build_fdt(root), rsa_priv, ec_priv


def build_signed_fit() -> bytes:
    root = FdtNode("")
    images = FdtNode("images")
    kernel = FdtNode("kernel")
    kernel.set_str("type", "kernel")
    kernel.set_str("arch", "arm")
    kernel.set_bytes("data", b"\x00" * 16)
    hash1 = FdtNode("hash-1")
    hash1.set_str("algo", "sha256")
    hash1.set_bytes("value", b"\xaa" * 32)
    kernel.children.append(hash1)
    images.children.append(kernel)

    configs = FdtNode("configurations")
    configs.set_str("default", "conf-1")
    conf = FdtNode("conf-1")
    conf.set_str("kernel", "kernel")
    sig = FdtNode("signature-1")
    sig.set_str("algo", "sha256,rsa2048")
    sig.set_str("key-name-hint", "dev")
    sig.set_str("sign-images", "kernel")
    sig.set_bytes("value", b"\xbb" * 256)
    conf.children.append(sig)
    configs.children.append(conf)

    root.children.append(images)
    root.children.append(configs)
    return build_fdt(root)


def build_unsigned_fit() -> bytes:
    root = FdtNode("")
    images = FdtNode("images")
    kernel = FdtNode("kernel")
    kernel.set_str("type", "kernel")
    kernel.set_str("arch", "arm")
    kernel.set_bytes("data", b"\x00" * 8)
    images.children.append(kernel)

    configs = FdtNode("configurations")
    configs.set_str("default", "conf-1")
    conf = FdtNode("conf-1")
    conf.set_str("kernel", "kernel")
    configs.children.append(conf)

    root.children.append(images)
    root.children.append(configs)
    return build_fdt(root)


def build_embedded_control_blob() -> tuple[bytes, rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, int]:
    dtb, rsa_priv, ec_priv = build_control_dtb()
    pad = 1000
    junk = os.urandom(pad)
    return junk + dtb, rsa_priv, ec_priv, pad