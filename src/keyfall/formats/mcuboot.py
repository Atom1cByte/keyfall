"""MCUboot signed image parser (constants from imgtool/image.py TLV_VALUES)."""
from __future__ import annotations

import hashlib
import struct
from typing import Any

from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from ..keys import raw_sha256
from ..model import ALGS, Anchor, ImageInfo

# imgtool/image.py
NAME = "mcuboot"
IMAGE_MAGIC = 0x96F3B83D  # imgtool/image.py IMAGE_MAGIC
TLV_INFO_MAGIC = 0x6907  # imgtool/image.py TLV_INFO_MAGIC
TLV_PROT_INFO_MAGIC = 0x6908  # imgtool/image.py TLV_PROT_INFO_MAGIC
TLV_SIZE = 4  # imgtool/image.py TLV_SIZE
TLV_INFO_SIZE = 4  # imgtool/image.py TLV_INFO_SIZE

# imgtool/image.py TLV_VALUES
_TLV_KEYHASH = 0x01
_TLV_PUBKEY = 0x02
_TLV_SHA256 = 0x10
_TLV_SHA384 = 0x11
_TLV_SHA512 = 0x12
_TLV_RSA2048 = 0x20
_TLV_ECDSASIG = 0x22
_TLV_RSA3072 = 0x23
_TLV_ED25519 = 0x24
_TLV_SIG_PURE = 0x25
_TLV_ENCRSA2048 = 0x30
_TLV_ENCKW = 0x31
_TLV_ENCEC256 = 0x32
_TLV_ENCX25519 = 0x33
_TLV_ENCX25519_SHA512 = 0x34
_TLV_DEPENDENCY = 0x40
_TLV_SEC_CNT = 0x50

_TLV_NAMES: dict[int, str] = {
    0x01: "KEYHASH",
    0x02: "PUBKEY",
    0x10: "SHA256",
    0x11: "SHA384",
    0x12: "SHA512",
    0x20: "RSA2048",
    0x22: "ECDSASIG",
    0x23: "RSA3072",
    0x24: "ED25519",
    0x25: "SIG_PURE",
    0x30: "ENCRSA2048",
    0x31: "ENCKW",
    0x32: "ENCEC256",
    0x33: "ENCX25519",
    0x34: "ENCX25519_SHA512",
    0x40: "DEPENDENCY",
    0x50: "SEC_CNT",
    0x60: "BOOT_RECORD",
    0x70: "DECOMP_SIZE",
    0x71: "DECOMP_SHA",
    0x72: "DECOMP_SIGNATURE",
    0x73: "COMP_DEC_SIZE",
    0x74: "UUID_VID",
    0x75: "UUID_CID",
}

_SIG_TLV = frozenset({_TLV_RSA2048, _TLV_ECDSASIG, _TLV_RSA3072, _TLV_ED25519, _TLV_SIG_PURE})
_ENC_TLV = frozenset(
    {_TLV_ENCRSA2048, _TLV_ENCKW, _TLV_ENCEC256, _TLV_ENCX25519, _TLV_ENCX25519_SHA512}
)


def _ecdsa_alg_from_der(sig: bytes) -> tuple[str, list[str]]:
    notes: list[str] = []
    try:
        sig = sig[: sig[1] + 2]
        r, s = decode_dss_signature(sig)
        nbytes = max((r.bit_length() + 7) // 8, (s.bit_length() + 7) // 8)
        if nbytes <= 32:
            return "ecdsa-p256", notes
        if nbytes <= 48:
            return "ecdsa-p384", notes
        notes.append("ECDSASIG DER r/s length not P-256/P-384")
        return "unknown", notes
    except Exception:
        notes.append("could not parse ECDSASIG TLV as DER")
        return "unknown", notes


def _sig_alg(tlv_type: int, payload: bytes) -> tuple[str, list[str]]:
    notes: list[str] = []
    if tlv_type == _TLV_RSA2048:
        return "rsa-2048", notes
    if tlv_type == _TLV_RSA3072:
        return "rsa-3072", notes
    if tlv_type == _TLV_ED25519:
        return "ed25519", notes
    if tlv_type == _TLV_ECDSASIG:
        return _ecdsa_alg_from_der(payload)
    if tlv_type == _TLV_SIG_PURE:
        notes.append("SIG_PURE TLV present; algorithm depends on signing key type")
        return "unknown", notes
  # MCUboot bootutil historically used 0x21 for P-224; not in imgtool 2.5.2 TLV_VALUES
    if tlv_type == 0x21:
        notes.append("ECDSA224 TLV type (not defined in imgtool/image.py TLV_VALUES)")
        return "unknown", notes
    return "unknown", notes


def _walk_tlvs(data: bytes, tlv_off: int, tlv_tot: int) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    pos = tlv_off + TLV_INFO_SIZE
    end = tlv_off + tlv_tot
    while pos + TLV_SIZE <= end:
        tlv_type, _reserved, tlv_len = struct.unpack_from("<BBH", data, pos)
        pos += TLV_SIZE
        if pos + tlv_len > len(data):
            break
        payload = data[pos : pos + tlv_len]
        pos += tlv_len
        out.append((tlv_type, payload))
    return out


def _parse_tlvs(data: bytes, header_size: int, img_size: int) -> tuple[list[tuple[int, bytes]], dict[str, Any]] | None:
    if header_size + img_size > len(data):
        return None
    tlv_off = header_size + img_size
    if tlv_off + TLV_INFO_SIZE > len(data):
        return None
    area_magic, tlv_tot = struct.unpack_from("<HH", data, tlv_off)
    had_protected = False
    if area_magic == TLV_PROT_INFO_MAGIC:
        had_protected = True
        prot_entries = _walk_tlvs(data, tlv_off, tlv_tot)
        tlv_off += tlv_tot
        if tlv_off + TLV_INFO_SIZE > len(data):
            return None
        area_magic, tlv_tot = struct.unpack_from("<HH", data, tlv_off)
    else:
        prot_entries = []
    if area_magic != TLV_INFO_MAGIC:
        return None
    unprot_entries = _walk_tlvs(data, tlv_off, tlv_tot)
    all_entries = prot_entries + unprot_entries

    details: dict[str, Any] = {
        "load_addr": None,
        "had_protected_tlv": had_protected,
        "tlv_types": [],
        "encryption_tlvs": [],
        "security_counter": None,
        "dependency": None,
    }
    for tlv_type, payload in all_entries:
        name = _TLV_NAMES.get(tlv_type, f"0x{tlv_type:04x}")
        details["tlv_types"].append(name)
        if tlv_type in _ENC_TLV:
            details["encryption_tlvs"].append(name)
        if tlv_type == _TLV_SEC_CNT and len(payload) >= 4:
            details["security_counter"] = struct.unpack_from("<I", payload, 0)[0]
        if tlv_type == _TLV_DEPENDENCY and len(payload) >= 12:
            img_id, dep_major, dep_minor, dep_revision, dep_build = struct.unpack_from(
                "<B3xBBHI", payload, 0
            )  # imgtool/image.py struct pack for DEPENDENCY
            details["dependency"] = {
                "image_id": img_id,
                "version": f"{dep_major}.{dep_minor}.{dep_revision}+{dep_build}",
            }
    return all_entries, details


def identify(data: bytes, path: str) -> ImageInfo | None:
    try:
        if len(data) < 32:
            return None
        magic, load_addr, header_size, prot_tlv_size, img_size = struct.unpack_from(
            "<IIHHI", data, 0
        )  # imgtool/image.py Image.verify header prefix
        (flags,) = struct.unpack_from("<I", data, 16)
        if magic != IMAGE_MAGIC:
            return None
        if header_size < 32 or header_size > len(data):
            return None
        major, minor, revision, build = struct.unpack_from("<BBHI", data, 20)
        version = f"{major}.{minor}.{revision}+{build}"

        parsed = _parse_tlvs(data, header_size, img_size)
        if parsed is None:
            return None
        tlv_entries, details = parsed
        details["load_addr"] = load_addr
        details["hdr_size"] = header_size
        details["protect_tlv_size"] = prot_tlv_size
        details["img_size"] = img_size
        details["flags"] = flags

        sig_algs: list[str] = []
        signed = False
        for tlv_type, payload in tlv_entries:
            if tlv_type in _SIG_TLV:
                signed = True
                alg, _ = _sig_alg(tlv_type, payload)
                if alg in ALGS and alg not in sig_algs:
                    sig_algs.append(alg)

        return ImageInfo(
            format=NAME,
            path=path,
            version=version,
            signed=signed,
            sig_algs=sig_algs,
            details=details,
        )
    except Exception:
        return None


def anchors(data: bytes, info: ImageInfo) -> list[Anchor]:
    try:
        header_size = int(info.details.get("hdr_size", 0))
        img_size = int(info.details.get("img_size", 0))
        parsed = _parse_tlvs(data, header_size, img_size)
        if parsed is None:
            return []
        tlv_entries, _ = parsed

        pubkey: bytes | None = None
        keyhash: bytes | None = None
        sig_alg = info.sig_algs[0] if info.sig_algs else "unknown"

        for tlv_type, payload in tlv_entries:
            if tlv_type == _TLV_PUBKEY:
                pubkey = payload
            elif tlv_type == _TLV_KEYHASH:
                keyhash = payload
            elif tlv_type in _SIG_TLV and sig_alg == "unknown":
                alg, _ = _sig_alg(tlv_type, payload)
                if alg != "unknown":
                    sig_alg = alg

        if pubkey is None and keyhash is None:
            return []

        notes = ["anchor embedded in bootloader image; app carries reference only"]
        if keyhash is not None and pubkey is None:
            notes.append("mcuboot KEYHASH (hash of key as embedded in bootloader)")

        if pubkey is not None:
            digest = raw_sha256(pubkey)
        else:
            assert keyhash is not None
            digest = keyhash.hex()

        return [
            Anchor(
                purpose="secure-boot",
                alg=sig_alg,
                source="mcuboot-tlv",
                storage="flash",
                rekeyable="unknown",
                key_sha256=digest,
                location="tlv",
                notes=notes,
            )
        ]
    except Exception:
        return []