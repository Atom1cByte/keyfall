"""ESP-IDF / esptool firmware image parser."""
from __future__ import annotations

import hashlib
import struct
import zlib
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa
from esptool.targets import CHIP_DEFS

from ..keys import spki_sha256
from ..model import Anchor, ImageInfo

# esptool/loader.py ESPLoader.ESP_IMAGE_MAGIC; espsecure/__init__.py SIG_BLOCK_*
NAME = "esp-idf-image"
ESP_IMAGE_MAGIC = 0xE9
APP_DESC_MAGIC = 0xABCD5432  # ESP-IDF esp_app_desc_t (not in esptool sources)
SIG_BLOCK_MAGIC = 0xE7  # espsecure/__init__.py
SIG_BLOCK_VERSION_RSA = 0x02  # espsecure/__init__.py
SIG_BLOCK_VERSION_ECDSA = 0x03  # espsecure/__init__.py
ECDSA_SHA_256 = 0x0  # espsecure/__init__.py
ECDSA_SHA_384 = 0x1  # espsecure/__init__.py
CURVE_ID_P192 = 1  # espsecure/__init__.py
CURVE_ID_P256 = 2  # espsecure/__init__.py
CURVE_ID_P384 = 3  # espsecure/__init__.py
SECTOR_SIZE = 4096  # espsecure/__init__.py
SIG_BLOCK_SIZE = 1216  # espsecure/__init__.py

# esptool/targets/* IMAGE_CHIP_ID → chip_family string
_CHIP_ID_TO_FAMILY: dict[int, str] = {}
for _chip, _cls in CHIP_DEFS.items():
    _cid = getattr(_cls, "IMAGE_CHIP_ID", None)
    if _cid is not None:
        if _chip == "esp32":
            _CHIP_ID_TO_FAMILY[_cid] = "esp32"
        elif _chip.startswith("esp32") and len(_chip) > 5:
            _CHIP_ID_TO_FAMILY[_cid] = "esp32-" + _chip[5:]
        else:
            _CHIP_ID_TO_FAMILY[_cid] = _chip

EXTENDED_HEADER_FMT = "<BBBBHBHH" + ("B" * 4) + "B"  # esptool/bin_image.py ESP32FirmwareImage


def _chip_family_from_id(chip_id: int) -> str:
    return _CHIP_ID_TO_FAMILY.get(chip_id, "")


def _align16(n: int) -> int:
    return (n + 15) & ~15


def _parse_segments(data: bytes) -> tuple[list[tuple[int, bytes]], int, dict[str, Any]] | None:
    if len(data) < 8:
        return None
    magic, seg_count, _fm, _fsf, entry = struct.unpack_from("<BBBBI", data, 0)
    if magic != ESP_IMAGE_MAGIC:
        return None
    if seg_count > 16:
        return None
    pos = 8
    meta: dict[str, Any] = {"entry": entry, "segment_count": seg_count}
    chip_id = 0
    append_digest = 0
    if len(data) >= 8 + 16:
        try:
            fields = list(struct.unpack_from(EXTENDED_HEADER_FMT, data, 8))
            chip_id = fields[4]
            append_digest = fields[-1]
            meta["chip_id"] = chip_id
            meta["append_digest"] = append_digest
            pos = 24
        except struct.error:
            return None
    segments: list[tuple[int, bytes]] = []
    for _ in range(seg_count):
        if pos + 8 > len(data):
            return None
        load_addr, size = struct.unpack_from("<II", data, pos)
        pos += 8
        if pos + size > len(data):
            return None
        segments.append((load_addr, data[pos : pos + size]))
        pos += size
    checksum_end = _align16(pos)
    if checksum_end > len(data):
        return None
    pos = checksum_end
    if append_digest == 1:
        if pos + 32 > len(data):
            return None
        meta["image_sha256"] = data[pos : pos + 32].hex()
        pos += 32
    meta["body_end"] = pos
    return segments, pos, meta


def _find_app_desc(segments: list[tuple[int, bytes]]) -> dict[str, str] | None:
    if not segments:
        return None
    blob = segments[0][1]
    idx = blob.find(struct.pack("<I", APP_DESC_MAGIC))
    if idx < 0 or idx + 128 > len(blob):
        return None
    _magic, _sec = struct.unpack_from("<II", blob, idx)
    version = blob[idx + 8 : idx + 40].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    project = blob[idx + 40 : idx + 72].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    idf_ver = blob[idx + 88 : idx + 120].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    return {"version": version, "project_name": project, "idf_ver": idf_ver}


def _image_kind(segments: list[tuple[int, bytes]], app_desc: dict[str, str] | None) -> str:
    if app_desc is not None:
        return "esp-idf-app"
    if segments:
        first_addr = segments[0][0]
        if 0x40370000 <= first_addr < 0x40400000:
            return "esp-idf-bootloader"
    return "esp-idf-image"


def _digest_pubkey_rsa(sig_block: bytes) -> bytes:
    # espsecure/__init__.py verify_signature_v2 (RSA branch)
    return hashlib.sha256(sig_block[36:812]).digest()


def _digest_pubkey_ecdsa(sig_block: bytes, sha_ver: int) -> bytes:
    if sha_ver == ECDSA_SHA_384:
        return hashlib.sha256(sig_block[52:149]).digest()
    return hashlib.sha256(sig_block[36:101]).digest()


def _rsa_pubkey_from_block(sig_block: bytes) -> rsa.RSAPublicKey | None:
    try:
        n_le = sig_block[36:420]
        e = struct.unpack_from("<I", sig_block, 420)[0]
        n = int.from_bytes(n_le[::-1], "big")
        return rsa.RSAPublicNumbers(e, n).public_key()
    except Exception:
        return None


def _ecdsa_alg(curve_id: int) -> str:
    return {
        CURVE_ID_P192: "ecdsa-p192",
        CURVE_ID_P256: "ecdsa-p256",
        CURVE_ID_P384: "ecdsa-p384",
    }.get(curve_id, "unknown")


def _parse_sig_blocks(data: bytes) -> list[dict[str, Any]]:
    if len(data) < SECTOR_SIZE:
        return []
    sector = data[-SECTOR_SIZE:]
    blocks: list[dict[str, Any]] = []
    for i in range(3):
        off = i * SIG_BLOCK_SIZE
        blk = sector[off : off + SIG_BLOCK_SIZE]
        if len(blk) != SIG_BLOCK_SIZE:
            break
        magic, version, sha_ver = struct.unpack_from("<BBB", blk, 0)
        crc_stored = struct.unpack_from("<I", blk, 1196)[0]
        crc_calc = zlib.crc32(blk[:1196]) & 0xFFFFFFFF
        if magic != SIG_BLOCK_MAGIC or version not in (SIG_BLOCK_VERSION_RSA, SIG_BLOCK_VERSION_ECDSA):
            break
        if crc_stored != crc_calc:
            blocks.append(
                {
                    "index": i,
                    "valid": False,
                    "alg": "unknown",
                    "key_digest": "",
                    "crc_ok": False,
                }
            )
            continue
        if version == SIG_BLOCK_VERSION_RSA:
            alg = "rsa-3072"
            key_digest = _digest_pubkey_rsa(blk)
            pubkey_rsa = _rsa_pubkey_from_block(blk)
        else:
            curve_id = blk[36]  # espsecure/__init__.py generate_ecdsa_signature_block
            alg = _ecdsa_alg(curve_id)
            key_digest = _digest_pubkey_ecdsa(blk, sha_ver)
            pubkey_rsa = None
        blocks.append(
            {
                "index": i,
                "valid": True,
                "alg": alg,
                "key_digest": key_digest.hex(),
                "crc_ok": True,
                "pubkey_rsa": pubkey_rsa,
            }
        )
    return blocks


def _detect_sbv1(data: bytes, body_end: int) -> dict[str, Any] | None:
    # espsecure/__init__.py verify_signature_v1: trailer u32 version + 64-byte sig
    if len(data) != body_end + 68:
        return None
    if len(data) % SECTOR_SIZE == 0 and len(data) > body_end:
        return None
    sig_version, _sig = struct.unpack_from("<I64s", data, body_end)
    if sig_version != 0:
        return None
    return {"signed": True, "sig_algs": ["ecdsa-p256"], "note": "secure-boot-v1 trailer (espsecure layout)"}


def identify(data: bytes, path: str) -> ImageInfo | None:
    try:
        parsed = _parse_segments(data)
        if parsed is None:
            return None
        segments, body_end, meta = parsed
        chip_family = _chip_family_from_id(int(meta.get("chip_id", 0)))
        app_desc = _find_app_desc(segments)
        kind = _image_kind(segments, app_desc)

        details: dict[str, Any] = {
            "segment_count": meta.get("segment_count"),
            "entry": hex(meta.get("entry", 0)),
            "chip_id": meta.get("chip_id"),
            "append_digest": meta.get("append_digest"),
            "body_end": body_end,
        }
        version = ""
        if app_desc:
            version = app_desc.get("version", "")
            details.update(app_desc)

        sig_blocks = _parse_sig_blocks(data)
        valid_blocks = [b for b in sig_blocks if b.get("valid")]
        signed = bool(valid_blocks)
        sig_algs = []
        for b in valid_blocks:
            alg = b.get("alg", "unknown")
            if alg not in sig_algs:
                sig_algs.append(alg)
        details["signature_blocks"] = [
            {k: v for k, v in b.items() if k != "pubkey_rsa"} for b in sig_blocks
        ]

        sbv1 = _detect_sbv1(data, body_end) if not signed else None
        if sbv1:
            signed = sbv1["signed"]
            sig_algs = sbv1["sig_algs"]
            details["sbv1"] = sbv1.get("note")
        elif not signed and len(data) >= body_end:
            details["sbv1"] = "not detected; SBV2 images are sector-padded"

        return ImageInfo(
            format=kind,
            path=path,
            chip_family=chip_family,
            version=version,
            signed=signed,
            sig_algs=sig_algs,
            details=details,
        )
    except Exception:
        return None


def anchors(data: bytes, info: ImageInfo) -> list[Anchor]:
    try:
        out: list[Anchor] = []
        sig_blocks = _parse_sig_blocks(data)
        for b in sig_blocks:
            if not b.get("valid"):
                continue
            notes = ["eFuse stores SHA-256 digest of this public key"]
            rsa_pub = b.get("pubkey_rsa")
            if rsa_pub is not None:
                notes.append(f"spki_sha256={spki_sha256(rsa_pub)}")
            out.append(
                Anchor(
                    purpose="secure-boot",
                    alg=b.get("alg", "unknown"),
                    source="esp-sbv2",
                    storage="efuse",
                    rekeyable="unknown",
                    key_sha256=b.get("key_digest", ""),
                    location=f"sigblock:{b['index']}",
                    notes=notes,
                )
            )
        return out
    except Exception:
        return []