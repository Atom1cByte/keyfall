"""Tests for OpenWrt fwtool trailer identification."""
from __future__ import annotations

import json
import struct
import zlib

from keyfall.formats import fwtool as mod


def _trailer(typ: int, payload: bytes, hdr_len: int = 16) -> bytes:
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    if hdr_len == 20:
        hdr = struct.pack(">4sIIII", b"FWx0", crc, typ, 0, len(payload))
    else:
        hdr = struct.pack(">4sIII", b"FWx0", crc, typ, len(payload))
    return payload + hdr


def test_identify_metadata_and_signature_trailers():
    meta = json.dumps({"version": {"dist": "OpenWrt", "version": "24.10.4"}}).encode()
    sig = b"TRUSTED\nugo:deadbeef\nend of signature"
    image = b"\x00" * 64 + _trailer(1, meta, hdr_len=20) + _trailer(0, sig, hdr_len=16)

    info = mod.identify(image, "sysupgrade.bin")
    assert info is not None
    assert info.format == "openwrt-fwtool"
    assert info.signed is True
    assert info.sig_algs == ["ed25519"]
    assert info.details.get("metadata", {}).get("version", {}).get("version") == "24.10.4"
    assert info.details.get("key_fingerprint")
    assert mod.anchors(image, info) == []


def test_identify_rejects_garbage_tail():
    assert mod.identify(b"\x00" * 128, "x.bin") is None


def test_parse_trailers_roundtrip():
    payload = b'{"ok":true}'
    blob = _trailer(1, payload, hdr_len=20)
    chain = mod.parse_trailers(blob)
    assert chain is not None
    assert len(chain) == 1
    assert chain[0]["metadata"]["ok"] is True