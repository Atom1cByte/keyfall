"""U-Boot FIT (Flattened Image Tree) format identification."""
from __future__ import annotations

import struct

from ..model import Anchor, ImageInfo
from .dtb import Node, parse_fdt

NAME = "u-boot-fit"


def sig_alg_from_algo(algo: str) -> str:
    """Map FIT ``algo`` property (e.g. ``sha256,rsa2048``) to canonical ALGS."""
    _, _, tail = algo.partition(",")
    tail = (tail or algo).lower().replace(" ", "")
    if tail.startswith("rsa"):
        bits = tail[3:]
        return {
            "1024": "rsa-1024",
            "2048": "rsa-2048",
            "3072": "rsa-3072",
            "4096": "rsa-4096",
        }.get(bits, "rsa-other")
    if tail in ("ecdsa256", "ecdsa-p256"):
        return "ecdsa-p256"
    if tail in ("ecdsa384", "ecdsa-p384"):
        return "ecdsa-p384"
    if tail in ("ecdsa521", "ecdsa-p521"):
        return "ecdsa-p521"
    return "unknown"


def _signature_child_names(node: Node) -> list[str]:
    return [c.name for c in node.children if c.name.startswith("signature")]


def _has_signature_subnode(node: Node) -> bool:
    return bool(_signature_child_names(node))


def _collect_sig_algs(images: Node, configs: Node) -> list[str]:
    algs: list[str] = []
    seen: set[str] = set()
    for parent in (images, configs):
        for child in parent.children:
            for sig_node in child.children:
                if not sig_node.name.startswith("signature"):
                    continue
                a = sig_alg_from_algo(sig_node.prop_str("algo"))
                if a != "unknown" and a not in seen:
                    seen.add(a)
                    algs.append(a)
    return algs


def _image_details(images: Node) -> list[dict]:
    out = []
    for img in images.children:
        has_sig = _has_signature_subnode(img)
        has_hash = any(c.name.startswith("hash") for c in img.children)
        out.append(
            {
                "name": img.name,
                "type": img.prop_str("type"),
                "arch": img.prop_str("arch"),
                "has_signature": has_sig,
                "has_hash_only": has_hash and not has_sig,
            }
        )
    return out


def _config_details(configs: Node, default_name: str) -> list[dict]:
    out = []
    for conf in configs.children:
        sig_nodes = [c for c in conf.children if c.name.startswith("signature")]
        signed = bool(sig_nodes)
        sig_info = None
        if sig_nodes:
            s = sig_nodes[0]
            sig_info = {
                "algo": s.prop_str("algo"),
                "sig_alg": sig_alg_from_algo(s.prop_str("algo")),
                "key-name-hint": s.prop_str("key-name-hint"),
                "sign-images": s.prop_str("sign-images"),
            }
        out.append(
            {
                "name": conf.name,
                "signed": signed,
                "is_default": conf.name == default_name,
                "default_signed": signed and conf.name == default_name,
                "signature": sig_info,
            }
        )
    return out


def _parse_fit_root(root: Node) -> ImageInfo | None:
    images = root.get("/images")
    configs = root.get("/configurations")
    if images is None or configs is None:
        return None

    signed = False
    for section_node in (images, configs):
        for child in section_node.children:
            if _has_signature_subnode(child):
                signed = True
                break
        if signed:
            break

    default_name = configs.prop_str("default")
    sig_algs = _collect_sig_algs(images, configs)

    return ImageInfo(
        format=NAME,
        signed=signed,
        sig_algs=sig_algs,
        details={
            "configurations": _config_details(configs, default_name),
            "images": _image_details(images),
            "default_configuration": default_name,
        },
    )


def identify(data: bytes, path: str = "") -> ImageInfo | None:
    try:
        root = parse_fdt(data, 0)
    except (ValueError, struct.error):
        return None
    info = _parse_fit_root(root)
    if info is None:
        return None
    info.path = path
    return info


def anchors(data: bytes, info: ImageInfo) -> list[Anchor]:
    return []