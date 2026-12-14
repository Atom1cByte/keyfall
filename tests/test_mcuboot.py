"""MCUboot parser tests using imgtool-generated images."""
from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

import pytest

from keyfall.formats import mcuboot as fmt

PY = sys.executable
HDR = 0x200
SLOT = 0x10000
VERSION = "1.2.3+4"


def _run_imgtool(args: list[str], cwd: Path) -> None:
    subprocess.run(
        [PY, "-m", "imgtool.main", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
    )


def _mcuboot_image(tmp_path: Path, key_type: str, *, full_pubkey: bool = False, sign: bool = True) -> bytes:
    tmp_path.mkdir(parents=True, exist_ok=True)
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"\xcc" * 4096)
    out = tmp_path / "image.bin"
    args = [
        "create",
        "--align",
        "8",
        "-H",
        str(HDR),
        "--pad-header",
        "--pad",
        "-v",
        VERSION,
        "-S",
        hex(SLOT),
        str(payload),
        str(out),
    ]
    if sign:
        key = tmp_path / f"{key_type}.pem"
        if not key.exists():
            _run_imgtool(["keygen", "-k", str(key), "-t", key_type], tmp_path)
        args.extend(["-k", str(key)])
        if full_pubkey:
            args.extend(["--public-key-format", "full"])
    _run_imgtool(args, tmp_path)
    return out.read_bytes()


@pytest.mark.parametrize(
    "key_type,alg",
    [
        ("rsa-2048", "rsa-2048"),
        ("rsa-3072", "rsa-3072"),
        ("ecdsa-p256", "ecdsa-p256"),
        ("ed25519", "ed25519"),
    ],
)
def test_mcuboot_signed_hash_pubkey(tmp_path: Path, key_type: str, alg: str) -> None:
    data = _mcuboot_image(tmp_path / f"h_{key_type}", key_type, full_pubkey=False)
    info = fmt.identify(data, "image.bin")
    assert info is not None
    assert info.format == "mcuboot"
    assert info.version == VERSION
    assert info.signed is True
    assert alg in info.sig_algs
    anchors = fmt.anchors(data, info)
    assert len(anchors) == 1
    assert anchors[0].alg == alg
    assert anchors[0].source == "mcuboot-tlv"
    assert any("KEYHASH" in n for n in anchors[0].notes)


@pytest.mark.parametrize("key_type", ["rsa-2048", "ecdsa-p256"])
def test_mcuboot_signed_full_pubkey(tmp_path: Path, key_type: str) -> None:
    work = tmp_path / f"f_{key_type}"
    data = _mcuboot_image(work, key_type, full_pubkey=True)
    info = fmt.identify(data, "image.bin")
    assert info is not None and info.signed
    anchors = fmt.anchors(data, info)
    assert len(anchors) == 1
    assert not any("KEYHASH" in n for n in anchors[0].notes)
    # PUBKEY TLV payload bytes fingerprint
    pubkey_tlv = None
    from keyfall.formats.mcuboot import _parse_tlvs

    parsed = _parse_tlvs(data, 0x200, 4096)
    assert parsed is not None
    for t, pl in parsed[0]:
        if t == 0x02:
            pubkey_tlv = pl
    assert pubkey_tlv is not None
    assert anchors[0].key_sha256 == hashlib.sha256(pubkey_tlv).hexdigest()


def test_mcuboot_unsigned(tmp_path: Path) -> None:
    data = _mcuboot_image(tmp_path, "rsa-2048", sign=False)
    info = fmt.identify(data, "image.bin")
    assert info is not None
    assert info.signed is False
    assert info.sig_algs == []
    assert fmt.anchors(data, info) == []


def test_mcuboot_malformed() -> None:
    assert fmt.identify(b"\x00" * 16, "") is None
    assert fmt.identify(b"\x3d\xb8\xf3\x96" + b"\x00" * 60, "") is None