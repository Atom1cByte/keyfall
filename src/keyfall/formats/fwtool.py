"""OpenWrt fwtool firmware image trailers (FWIMAGE_*)."""
from __future__ import annotations

import json
import struct
import zlib

from ..model import Anchor, ImageInfo

NAME = "openwrt-fwtool"

_MAGIC = b"FWx0"
_FWIMAGE_SIGNATURE = 0
_FWIMAGE_INFO = 1
_HDR_SIZES = (20, 16)


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def _unpack_hdr(chunk: bytes) -> tuple[int, int, int, int, int] | None:
    if len(chunk) < 16 or chunk[:4] != _MAGIC:
        return None
    if len(chunk) >= 20:
        _magic, crc_exp, typ, pad, size = struct.unpack(">4sIIII", chunk[:20])
        if pad == 0:
            return 20, crc_exp, typ, pad, size
    magic, crc_exp, typ, size = struct.unpack(">4sIII", chunk[:16])
    return 16, crc_exp, typ, 0, size


def parse_trailers(data: bytes) -> list[dict] | None:
    """Walk trailer chain backwards from EOF. Return None if tail is not fwtool."""
    pos = len(data)
    out: list[dict] = []
    while pos > 0:
        found = False
        for hdr_len in _HDR_SIZES:
            if pos < hdr_len:
                continue
            hdr = data[pos - hdr_len : pos]
            parsed = _unpack_hdr(hdr)
            if parsed is None:
                continue
            hlen, crc_exp, typ, pad, size = parsed
            if hlen != hdr_len:
                continue
            pay_end = pos - hdr_len
            pay_start = pay_end - size
            if pay_start < 0:
                break
            payload = data[pay_start:pay_end]
            entry = {
                "type": typ,
                "size": size,
                "header_len": hdr_len,
                "crc32": crc_exp,
                "crc_ok": _crc32(payload) == crc_exp,
                "payload": payload,
            }
            if typ == _FWIMAGE_INFO:
                try:
                    entry["metadata"] = json.loads(payload.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    entry["metadata"] = None
            out.append(entry)
            pos = pay_start
            found = True
            break
        if not found:
            break
    if not out:
        return None
    out.reverse()
    if out[-1]["type"] not in (_FWIMAGE_SIGNATURE, _FWIMAGE_INFO):
        return None
    return out


def _usign_key_fingerprint(payload: bytes) -> str:
    """Best-effort 8-byte usign key number (hex) from signature / ucert blob."""
    marker = b"TRUSTED\n"
    idx = payload.find(marker)
    if idx >= 0:
        body = payload[idx + len(marker) :]
        for line in body.split(b"\n"):
            if line.startswith(b"ugo:") and len(line) >= 13:
                return line[4:12].hex()
    if payload[:4] == _MAGIC:
        inner = parse_trailers(payload)
        if inner:
            for tr in inner:
                if tr["type"] == _FWIMAGE_SIGNATURE:
                    return _usign_key_fingerprint(tr["payload"])
    if len(payload) >= 8 and payload[:4] != _MAGIC:
        return payload[:8].hex()
    return ""


def identify(data: bytes, path: str) -> ImageInfo | None:
    try:
        trailers = parse_trailers(data)
    except Exception:
        return None
    if not trailers:
        return None

    metadata: dict | None = None
    signed = False
    sig_payload = b""
    key_fp = ""
    records = []

    for tr in trailers:
        rec = {
            "type": tr["type"],
            "size": tr["size"],
            "crc_ok": tr["crc_ok"],
        }
        if tr["type"] == _FWIMAGE_INFO:
            metadata = tr.get("metadata") if isinstance(tr.get("metadata"), dict) else None
            rec["has_metadata"] = metadata is not None
        elif tr["type"] == _FWIMAGE_SIGNATURE:
            signed = True
            sig_payload = tr["payload"]
            key_fp = _usign_key_fingerprint(sig_payload)
            rec["key_fingerprint"] = key_fp
        records.append(rec)

    if key_fp == "" and metadata:
        for val in metadata.values():
            if isinstance(val, str) and len(val) == 16 and all(c in "0123456789abcdef" for c in val):
                key_fp = val
                break

    details: dict = {
        "trailers": records,
        "key_fingerprint": key_fp,
    }
    if metadata is not None:
        details["metadata"] = metadata
    if sig_payload:
        details["signature_bytes"] = len(sig_payload)

    return ImageInfo(
        format=NAME,
        path=path,
        signed=signed,
        sig_algs=["ed25519"] if signed else [],
        details=details,
    )


def anchors(data: bytes, info: ImageInfo) -> list[Anchor]:
    return []