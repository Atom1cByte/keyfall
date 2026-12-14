"""Tests for the safe recursive firmware unpacker.

All fixtures are built at test time with the standard library so the tests
never depend on downloaded sample firmware (or on unblob being installed).
"""
from __future__ import annotations

import gzip
import importlib.util
import io
import secrets
import shutil
import struct
import subprocess
import tarfile
import zipfile
import zlib
from pathlib import Path

import pytest

from keyfall.firmware import analyze
from keyfall.unpack import unpack

_sqfsgen_path = Path(__file__).parent / "fixtures" / "sqfsgen.py"
_sqfsgen_spec = importlib.util.spec_from_file_location("sqfsgen", _sqfsgen_path)
assert _sqfsgen_spec and _sqfsgen_spec.loader
_sqfsgen = importlib.util.module_from_spec(_sqfsgen_spec)
_sqfsgen_spec.loader.exec_module(_sqfsgen)
build_squashfs = _sqfsgen.build_squashfs


@pytest.fixture(autouse=True)
def _no_unblob(monkeypatch):
    """Never let a real unblob installation change what these tests exercise."""
    monkeypatch.setattr(shutil, "which", lambda *args, **kwargs: None)


def _tar_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_nested_tar_gz_zip(tmp_path):
    key = b"-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----\n"
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("inner.txt", key)

    image = tmp_path / "firmware.tar.gz"
    with gzip.open(image, "wb") as fh:
        fh.write(_tar_bytes([("firmware.zip", zbuf.getvalue())]))

    blobs, warnings = unpack(image, tmp_path / "work")

    hits = [b for b in blobs if b.path.endswith("inner.txt")]
    assert len(hits) == 1
    assert hits[0].data_path.read_bytes() == key
    assert hits[0].size == len(key)
    assert hits[0].container == "zip"
    assert blobs[0].path == "" and blobs[0].data_path == image
    assert {b.container for b in blobs} >= {"gzip", "tar", "zip"}
    assert warnings == []


def test_traversal_rejected(tmp_path):
    tar_image = tmp_path / "evil.tar"
    tar_image.write_bytes(_tar_bytes([("../../evil.txt", b"evil")]))
    blobs_tar, warnings_tar = unpack(tar_image, tmp_path / "work-tar")
    assert not (tmp_path / "evil.txt").exists()
    assert not any(b.path.endswith("evil.txt") for b in blobs_tar)
    assert any("rejected unsafe tar member" in w for w in warnings_tar)

    zip_image = tmp_path / "evil.zip"
    with zipfile.ZipFile(zip_image, "w") as zf:
        zf.writestr("/abs.txt", b"abs")
        zf.writestr("a/../../b.txt", b"b")
    blobs_zip, warnings_zip = unpack(zip_image, tmp_path / "work-zip")
    assert not (tmp_path / "abs.txt").exists()
    assert not (tmp_path / "b.txt").exists()
    assert not (tmp_path / "work-zip" / "b.txt").exists()
    assert not any(b.path.endswith(("abs.txt", "b.txt")) for b in blobs_zip)
    assert len([w for w in warnings_zip if "rejected unsafe zip member" in w]) == 2


def test_tar_symlink_skipped(tmp_path):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        link = tarfile.TarInfo("symlink.txt")
        link.type = tarfile.SYMTYPE
        link.linkname = "target.txt"
        tf.addfile(link)
        real = tarfile.TarInfo("real.txt")
        real.size = 4
        tf.addfile(real, io.BytesIO(b"real"))
    image = tmp_path / "links.tar"
    image.write_bytes(buf.getvalue())

    blobs, warnings = unpack(image, tmp_path / "work")

    assert not any(b.path.endswith("symlink.txt") for b in blobs)
    assert not (tmp_path / "work" / "1" / "symlink.txt").exists()
    assert any("skipped special tar member" in w for w in warnings)
    assert any(b.path.endswith("real.txt") for b in blobs)


def test_gzip_bomb_stops_at_byte_limit(tmp_path):
    image = tmp_path / "bomb.gz"
    chunk = b"\x00" * (1024 * 1024)
    with gzip.open(image, "wb") as fh:
        for _ in range(300):
            fh.write(chunk)

    limit = 50 * 1024 * 1024
    blobs, warnings = unpack(image, tmp_path / "work", max_total_bytes=limit)

    assert any("size limit" in w for w in warnings)
    written = sum(
        p.stat().st_size
        for p in (tmp_path / "work").rglob("*")
        if p.is_file()
    )
    assert written <= limit + len(chunk)
    assert blobs


def test_corrupt_gzip_is_a_warning(tmp_path):
    image = tmp_path / "truncated.gz"
    good = gzip.compress(b"hello world " * 20)
    image.write_bytes(good[: len(good) // 2])

    blobs, warnings = unpack(image, tmp_path / "work")

    assert blobs
    assert any("gzip" in w for w in warnings)


def test_max_depth_respected(tmp_path):
    payload = b"deep payload"
    for level in range(5):
        payload = _tar_bytes([(f"level{level + 1}.bin", payload)])
    image = tmp_path / "deep.tar"
    image.write_bytes(payload)

    blobs, _warnings = unpack(image, tmp_path / "work", max_depth=2)

    extracted = [b for b in blobs if b.path]
    assert len(extracted) == 2
    assert {Path(b.path).name for b in extracted} == {"level5.bin", "level4.bin"}


def test_squashfs_when_available(tmp_path):
    pytest.importorskip("PySquashfsImage", reason="PySquashfsImage unavailable")
    try:
        probe = subprocess.run(
            ["mksquashfs", "-version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pytest.skip("mksquashfs unavailable; cannot build a squashfs fixture")
    if probe.returncode != 0:
        pytest.skip("mksquashfs unavailable; cannot build a squashfs fixture")

    src = tmp_path / "src"
    src.mkdir()
    (src / "inside.txt").write_bytes(b"squashfs payload")
    image = tmp_path / "image.squashfs"
    made = subprocess.run(
        ["mksquashfs", str(src), str(image), "-noappend"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=60,
        check=False,
    )
    if made.returncode != 0 or not image.exists():
        pytest.skip("could not create a squashfs fixture")

    blobs, warnings = unpack(image, tmp_path / "work")
    hits = [b for b in blobs if b.path.endswith("inside.txt")]
    assert len(hits) == 1
    assert hits[0].data_path.read_bytes() == b"squashfs payload"
    assert hits[0].container == "squashfs"


def test_unblob_outputs_collected(tmp_path, monkeypatch):
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name, *a, **k: "/usr/bin/unblob" if name == "unblob" else None,
    )
    image = tmp_path / "firmware.bin"
    image.write_bytes(b"opaque top-level image")

    def fake_run(cmd, **kwargs):
        outdir = Path(cmd[cmd.index("-e") + 1])
        (outdir / "extracted.txt").write_bytes(b"from unblob")
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", fake_run)

    blobs, warnings = unpack(image, tmp_path / "work")

    hits = [b for b in blobs if b.container == "unblob"]
    assert len(hits) == 1
    assert hits[0].path == "unblob/extracted.txt"
    assert hits[0].data_path.read_bytes() == b"from unblob"
    assert warnings == []


def _uimage_gzip(payload: bytes, name: bytes = b"kernel") -> bytes:
    compressed = gzip.compress(payload)
    header = bytearray(64)
    struct.pack_into(">I", header, 0, 0x27051956)
    struct.pack_into(">I", header, 8, 0)  # timestamp
    struct.pack_into(">I", header, 12, len(compressed))
    header[31] = 1  # ih_comp = gzip (os 28, arch 29, type 30, comp 31)
    header[32:64] = name.ljust(32, b"\x00")[:32]
    struct.pack_into(">I", header, 4, 0)
    hcrc = zlib.crc32(header) & 0xFFFFFFFF
    struct.pack_into(">I", header, 4, hcrc)
    return bytes(header) + compressed


def test_vendor_image_carving_finds_uimage_and_squashfs(tmp_path):
    pytest.importorskip("PySquashfsImage", reason="PySquashfsImage unavailable")
    pem = (
        b"-----BEGIN PUBLIC KEY-----\n"
        b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n"
        b"-----END PUBLIC KEY-----\n"
    )
    squash_payload = b"file inside squashfs"
    sqfs = build_squashfs([("inside.txt", squash_payload)])
    header_len = 512
    uimage_off = header_len
    uimage = _uimage_gzip(pem)
    align = 64 * 1024
    sqfs_off = align
    total = sqfs_off + len(sqfs)
    buf = bytearray(total)
    buf[:header_len] = secrets.token_bytes(header_len)
    buf[uimage_off : uimage_off + len(uimage)] = uimage
    buf[sqfs_off : sqfs_off + len(sqfs)] = sqfs
    image = tmp_path / "vendor.bin"
    image.write_bytes(buf)

    blobs, warnings = unpack(image, tmp_path / "work")
    assert warnings == []

    pem_hits = [
        b
        for b in blobs
        if b.data_path.is_file() and pem in b.data_path.read_bytes()
    ]
    assert pem_hits, "PEM from uImage payload should appear as a blob"
    sq_hits = [
        b
        for b in blobs
        if b.path.endswith("inside.txt") and b.data_path.read_bytes() == squash_payload
    ]
    assert sq_hits, "SquashFS member should be extracted"
    assert any(b.container == "carve" for b in blobs)
    assert any(b.container == "squashfs" for b in blobs)

    report = analyze(image, raw_scan=False, workdir=tmp_path / "analyze")
    locations = " ".join(a.location or "" for a in report.anchors)
    assert "inside.txt" in locations or any(
        b.path.endswith("inside.txt") for b in blobs
    )
    assert pem_hits or "pem" in locations.lower() or "PUBLIC KEY" in locations


def test_gzip_first_member_emits_trailer_blob(tmp_path):
    payload = b"combined-disk-image-" * 200
    trailer = b'{"openwrt":true}' + b"FWx0trailer-bytes"
    image = tmp_path / "combined.img.gz"
    image.write_bytes(gzip.compress(payload) + trailer)

    blobs, warnings = unpack(image, tmp_path / "work")

    assert not any("gzip extraction failed" in w for w in warnings)
    trailers = [b for b in blobs if b.path.endswith("payload.trailer")]
    assert len(trailers) == 1
    assert trailers[0].data_path.read_bytes() == trailer
    payloads = [b for b in blobs if b.path.endswith("payload") and b.container == "gzip"]
    assert len(payloads) == 1
    assert payloads[0].data_path.read_bytes() == payload


def test_gzip_carve_stops_at_member_end(tmp_path):
    pytest.importorskip("PySquashfsImage", reason="PySquashfsImage unavailable")
    sqfs = build_squashfs([("keyfile.txt", b"trusted-key")])
    prefix = gzip.compress(b"junk")
    image = tmp_path / "vendor.bin"
    # gzip member then squashfs — carving gzip must not swallow squashfs.
    image.write_bytes(prefix + sqfs)
    blobs, warnings = unpack(image, tmp_path / "work")
    assert not any("gzip extraction failed" in w for w in warnings)
    assert any(b.container == "squashfs" for b in blobs)
    assert any(b.path.endswith("keyfile.txt") for b in blobs)


def test_false_squashfs_magic_does_not_extract(tmp_path):
    pytest.importorskip("PySquashfsImage", reason="PySquashfsImage unavailable")
    # Plausible-looking magic/version fields but corrupt table pointers.
    sb = bytearray(96)
    struct.pack_into("<I", sb, 0, 0x73717368)
    struct.pack_into("<I", sb, 12, 4096)
    struct.pack_into("<HH", sb, 28, 4, 0)
    struct.pack_into("<Q", sb, 40, 96)
    struct.pack_into("<Q", sb, 48, 80)
    for off in (64, 72, 80, 88):
        struct.pack_into("<Q", sb, off, 70)
    image = tmp_path / "fake.sqfs"
    image.write_bytes(bytes(sb) + b"\xff" * 4096)
    blobs, warnings = unpack(image, tmp_path / "work")
    assert not any(b.container == "squashfs" for b in blobs)
    assert not any("unpack requires a buffer" in w for w in warnings)


def test_squashfs_lzma_compressor_registered():
    pytest.importorskip("PySquashfsImage", reason="PySquashfsImage unavailable")
    import lzma

    from PySquashfsImage.compressor import compressors
    from PySquashfsImage.const import Compression

    from keyfall.unpack import _ensure_squashfs_lzma

    _ensure_squashfs_lzma()
    comp = compressors[Compression.LZMA]()
    assert comp.name == "lzma"
    raw = b"firmware-lzma-block-" * 40
    alone = lzma.compress(raw, format=lzma.FORMAT_ALONE)
    out = comp.uncompress(alone, len(alone), len(raw))
    assert out == raw


def test_uimage_at_offset_zero_is_not_recarved(tmp_path):
    """Regression: a uImage at offset 0 was copied onto itself until max_depth (5 duplicate images)."""
    pytest.importorskip("PySquashfsImage", reason="PySquashfsImage unavailable")
    from keyfall.firmware import analyze

    uimage = _uimage_gzip(b"kernel payload " * 100)
    sqfs = build_squashfs([("release", b"demo")])
    buf = bytearray(64 * 1024 + len(sqfs))
    buf[: len(uimage)] = uimage
    buf[64 * 1024 :] = sqfs
    image = tmp_path / "sysupgrade.bin"
    image.write_bytes(buf)
    rep = analyze(image)
    assert [i.format for i in rep.images].count("uimage") == 1
    blobs, _ = unpack(image, tmp_path / "w")
    assert sum(b.path.endswith(".uimage") for b in blobs) == 0
    assert any(b.path.endswith(".uimage.payload") for b in blobs)


def test_squashfs_validator_accepts_real_table_order_with_fragments():
    """Regression: id table sits AFTER fragment/export tables in SquashFS 4.0; the validator
    demanded the opposite and rejected every real OpenWrt rootfs with a fragment table."""
    import struct
    from keyfall.unpack import _squashfs_superblock_valid
    size = 1 << 16
    buf = bytearray(size)
    inode, directory, frag, export, idt = 0x1000, 0x2000, 0x3000, 0x3100, 0x3200
    struct.pack_into("<IIIIIHHHHHHQQQQQQQQ", buf, 0, 0x73717368, 10, 0, 131072, 1, 4, 17, 0, 1, 4, 0,
                     0, size, idt, 0xFFFFFFFFFFFFFFFF, inode, directory, frag, export)
    struct.pack_into("<Q", buf, idt, 0x3300)  # id table pointer -> metadata block inside image
    assert _squashfs_superblock_valid(memoryview(bytes(buf)), 0, size) == size


def test_report_locations_are_in_image_paths(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    pub = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    image = tmp_path / "fw.tar"
    image.write_bytes(_tar_bytes([("etc/keys/update.pem", pub)]))
    report = analyze(image, raw_scan=False, workdir=tmp_path / "work")
    assert [a.location for a in report.anchors] == ["/etc/keys/update.pem"]
