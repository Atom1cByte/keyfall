"""ESP-IDF image parser tests using espsecure-signed binaries."""
from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

import espsecure
import pytest
from esptool.bin_image import ESP32FirmwareImage, ImageSegment

from keyfall.formats import espidf as fmt

PY = sys.executable
APP_DESC_MAGIC = 0xABCD5432


def _make_app_desc(version: str = "2.1.0", project: str = "pytest-app", idf: str = "v5.2") -> bytes:
    blob = bytearray(256)
    struct.pack_into("<I", blob, 0, APP_DESC_MAGIC)
    blob[8 : 8 + len(version) + 1] = version.encode() + b"\x00"
    blob[40 : 40 + len(project) + 1] = project.encode() + b"\x00"
    blob[88 : 88 + len(idf) + 1] = idf.encode() + b"\x00"
    return bytes(blob)


def _minimal_esp32_app(tmp_path: Path) -> Path:
    seg_data = _make_app_desc() + b"\x00" * 256
    img = ESP32FirmwareImage(append_digest=False)
    img.flash_mode = 0x02
    img.flash_size_freq = 0x3F
    img.entrypoint = 0x40080674
    img.segments = [ImageSegment(0x3F400020, seg_data)]
    raw = img.save(None)
    path = tmp_path / "esp_app.bin"
    path.write_bytes(raw)
    return path


def _sign_v2(tmp_path: Path, scheme: str, src: Path) -> tuple[Path, Path]:
    key = tmp_path / f"{scheme}.pem"
    signed = tmp_path / f"{scheme}_signed.bin"
    digest_out = tmp_path / f"{scheme}_digest.bin"
    subprocess.run(
        [PY, "-m", "espsecure", "generate-signing-key", "--version", "2", "--scheme", scheme, str(key)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [PY, "-m", "espsecure", "sign-data", "-v", "2", "-k", str(key), "-o", str(signed), str(src)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [PY, "-m", "espsecure", "digest-sbv2-public-key", "-k", str(key), "-o", str(digest_out)],
        check=True,
        capture_output=True,
    )
    return signed, digest_out


@pytest.mark.parametrize("scheme,alg", [("rsa3072", "rsa-3072"), ("ecdsa256", "ecdsa-p256")])
def test_espidf_sbv2(tmp_path: Path, scheme: str, alg: str) -> None:
    work = tmp_path / scheme
    work.mkdir()
    src = _minimal_esp32_app(work)
    signed, digest_file = _sign_v2(work, scheme, src)
    data = signed.read_bytes()
    info = fmt.identify(data, "signed.bin")
    assert info is not None
    assert info.format == "esp-idf-app"
    assert info.chip_family == "esp32"
    assert info.version == "2.1.0"
    assert info.details.get("project_name") == "pytest-app"
    assert info.signed is True
    assert alg in info.sig_algs
    anchors = fmt.anchors(data, info)
    assert len(anchors) >= 1
    assert anchors[0].alg == alg
    assert anchors[0].storage == "efuse"
    expected = digest_file.read_bytes().hex()
    assert anchors[0].key_sha256 == expected
    if alg == "rsa-3072":
        assert any(n.startswith("spki_sha256=") for n in anchors[0].notes)


def test_espidf_malformed() -> None:
    assert fmt.identify(b"\x00" * 8, "") is None
    # One segment header claims 100 bytes but file ends early
    truncated = b"\xE9\x01\x02\x02\x00" + b"\x00" * 3 + struct.pack("<I", 0x40080674)
    truncated += b"\x00" * 16 + struct.pack("<II", 0x3F400020, 100)
    assert fmt.identify(truncated, "") is None
    app = _make_app_desc()
    bad = b"\xE9\x01\x02\x02\x00" + b"\x00" * 3 + struct.pack("<I", 0x40080674)
    assert fmt.identify(bad, "") is None


def test_espidf_digest_matches_library(tmp_path: Path) -> None:
    work = tmp_path / "lib"
    work.mkdir()
    src = _minimal_esp32_app(work)
    signed, digest_file = _sign_v2(work, "ecdsa256", src)
    with open(work / "ecdsa256.pem", "rb") as kf:
        dig = espsecure._digest_sbv2_public_key(kf).hex()
    assert digest_file.read_bytes().hex() == dig
    data = signed.read_bytes()
    info = fmt.identify(data, "")
    anchors = fmt.anchors(data, info)
    assert anchors[0].key_sha256 == dig