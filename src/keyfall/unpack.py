"""Safe recursive firmware unpacker.

Firmware is untrusted input.  Containers are recognised by *magic bytes*, not
by file name; every extracted member is checked before anything is written;
special files (links, devices, FIFOs) are never materialised; and both a byte
budget and a recursion limit bound the work.  A corrupt or hostile container
produces a warning instead of an exception.

Public API::

    blobs, warnings = unpack(image, workdir, max_depth=4, max_total_bytes=...)
"""
from __future__ import annotations

import bz2
import gzip
import logging
import lzma
import mmap
import shutil
import stat
import struct
import subprocess
import tarfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

from keyfall.formats.dtb import _plausible_fdt_at

try:  # optional: zstd is only handled when the module is installed
    import zstandard  # type: ignore
except ImportError:  # pragma: no cover - depends on the environment
    zstandard = None  # type: ignore[assignment]

try:  # optional: SquashFS support
    from PySquashfsImage import SquashFsImage  # type: ignore
except ImportError:  # pragma: no cover - depends on the environment
    SquashFsImage = None  # type: ignore[assignment]

_log = logging.getLogger(__name__)

_UBI_EC_MAGIC = 0x55424923
_UBI_VID_MAGIC = 0x55424921
_SEAMA_MAGIC = 0x5EA3A417
_BCM4908_BOOTFS_MAGIC_BE16 = 0x8519
_PEB_CANDIDATES = (0x20000, 0x40000, 0x1F000)


CHUNK = 1024 * 1024
_WIN_ILLEGAL = set('<>:"|?*')
_CARVE_MAX_BYTES = 512 * 1024 * 1024
_CARVE_MAX_COUNT = 64
_CARVE_XZ_MAX_BYTES = 64 * 1024 * 1024
_CARVE_KIND_RANK = {
    "squashfs": 0,
    "fit": 1,
    "uimage": 2,
    "zip": 3,
    "gzip": 4,
    "xz": 5,
    "lzma": 6,
}
_UIMAGE_MAGIC_BE = struct.pack(">I", 0x27051956)
_SQUASHFS_MAGIC = b"hsqs"
_FDT_MAGIC_BE = struct.pack(">I", 0xD00DFEED)
_SQUASHFS_SUPERBLOCK_SIZE = 96


@dataclass
class Blob:
    """One file in the unpacked tree.

    ``path`` is relative to the work directory using forward slashes; ``""``
    is the original (never copied) input image.  ``data_path`` is the file on
    disk and ``container`` names the format it was extracted from (``"tar"``,
    ``"zip"``, ``"gzip"``, ``"squashfs"``, ``"unblob"``, ...).
    """

    path: str
    data_path: Path
    size: int
    container: str
    parent: str = ""


class _Ctx:
    """Mutable state shared by one unpack() run."""

    def __init__(self, workdir: Path, max_depth: int, max_total_bytes: int) -> None:
        self.workdir = workdir
        self.max_depth = max_depth
        self.max_total_bytes = max_total_bytes
        self.written = 0
        self.counter = 0
        self.blobs: list[Blob] = []
        self.warnings: list[str] = []
        self.carve_validation_failures = 0

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    def carve_validate_failed(self, kind: str, path: str) -> None:
        self.carve_validation_failures += 1
        _log.debug("carve candidate %s failed validation for %r", kind, path)

    def newdir(self) -> Path:
        """Fresh ``workdir/<n>`` directory for one extraction step."""
        self.counter += 1
        target = self.workdir / str(self.counter)
        target.mkdir(parents=True, exist_ok=True)
        return target

    def target(self, outdir: Path, rel: str) -> Path | None:
        """Resolve a sanitised member path and confirm it stays in workdir."""
        candidate = outdir.joinpath(*rel.split("/"))
        try:
            base = self.workdir.resolve()
            resolved = candidate.resolve()
            if not resolved.is_relative_to(base):
                return None
            if not candidate.parent.resolve().is_relative_to(base):
                return None
        except (OSError, ValueError):
            return None
        return candidate

    def emit(
        self, outdir: Path, rel: str, size: int, container: str, parent: str
    ) -> Blob:
        prefix = outdir.relative_to(self.workdir).as_posix()
        blob = Blob(
            path=f"{prefix}/{rel}" if prefix else rel,
            data_path=outdir.joinpath(*rel.split("/")),
            size=size,
            container=container,
            parent=parent,
        )
        self.blobs.append(blob)
        return blob


def _safe_member_path(name: str) -> str | None:
    """Return a Windows-safe relative path, or None if the name is unusable.

    Rejects absolute/UNC/drive paths and any ``..`` component (zip-slip, tar
    traversal).  Characters illegal on Windows and trailing dots/spaces are
    replaced with underscores.  The result always uses forward slashes.
    """
    if not name:
        return None
    name = name.replace("\\", "/")
    if "\x00" in name:
        return None
    if name.startswith("/"):
        return None
    if len(name) >= 2 and name[0].isalpha() and name[0].isascii() and name[1] == ":":
        return None

    parts: list[str] = []
    for raw in name.split("/"):
        if raw in ("", "."):
            continue
        # Windows ignores trailing spaces, so ".. " is also traversal.
        trimmed = raw.rstrip(" ")
        if trimmed == "..":
            return None
        part = "".join("_" if ch in _WIN_ILLEGAL else ch for ch in trimmed)
        part = part.rstrip(". ")
        if part in ("", "."):
            continue
        if part == "..":  # e.g. produced after illegal-character replacement
            return None
        parts.append(part)
    return "/".join(parts) if parts else None


def _plausible_lzma(head: bytes) -> bool:
    """Conservative check for a real LZMA-alone header (5d 00 00 ...)."""
    if len(head) < 14:
        return False
    props = head[0]
    if props > 224:  # (pb=4, lp=4, lc=4) is the highest valid encoding
        return False
    rest = props // 9
    lp, pb = rest % 5, rest // 5
    if props % 9 + lp > 4 or pb > 4:
        return False
    dict_size = struct.unpack("<I", head[1:5])[0]
    if not (4096 <= dict_size <= (1 << 31)):
        return False
    uncompressed = struct.unpack("<Q", head[5:13])[0]
    if uncompressed != 0xFFFFFFFFFFFFFFFF and uncompressed > (1 << 40):
        return False
    return True


def detect(path: Path) -> str | None:
    """Identify a container by the first bytes of *path* only."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(512)
    except OSError:
        return None
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if head[:3] == b"BZh":
        return "bzip2"
    if head[:4] == b"\x28\xb5\x2f\xfd" and zstandard is not None:
        return "zstd"
    if head[:4] == b"hsqs":
        return "squashfs"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    if head[:3] == b"\x5d\x00\x00" and _plausible_lzma(head):
        return "lzma"
    return None


def _write_stream(ctx: _Ctx, target: Path, chunks) -> int:
    """Write *chunks* to *target* under the shared byte budget.

    Returns the number of bytes written.  On exhaustion the file is truncated
    at the budget and a warning is recorded; no exception escapes.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with open(target, "wb") as out:
        for chunk in chunks:
            if not chunk:
                continue
            remaining = ctx.max_total_bytes - ctx.written
            if remaining <= 0:
                ctx.warn(
                    f"size limit of {ctx.max_total_bytes} bytes reached; "
                    f"stopped writing {target.name} (possible decompression bomb)"
                )
                break
            clipped = len(chunk) > remaining
            if clipped:
                chunk = chunk[:remaining]
            out.write(chunk)
            ctx.written += len(chunk)
            written += len(chunk)
            if clipped:
                ctx.warn(
                    f"size limit of {ctx.max_total_bytes} bytes reached while "
                    f"writing {target.name} (possible decompression bomb)"
                )
                break
    return written


def _decompressed_name(blob: Blob, kind: str) -> str:
    """Pick a sensible file name for a single-stream decompressor."""
    base = Path(blob.path).name or "payload"
    lower = base.lower()
    suffixes = {
        "gzip": (".gz", ".tgz"),
        "xz": (".xz",),
        "bzip2": (".bz2", ".tbz2"),
        "lzma": (".lzma",),
        "zstd": (".zst", ".zstd"),
    }
    for suffix in suffixes.get(kind, ()):
        if lower.endswith(suffix):
            base = base[: -len(suffix)]
            break
    return _safe_member_path(base) or "payload"


def _extract_tar(path: Path, ctx: _Ctx, outdir: Path) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    try:
        with tarfile.open(path, "r:*") as tf:
            for member in tf:
                name = member.name
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    ctx.warn(f"skipped special tar member {name!r}")
                    continue
                if not (member.isfile() or member.isdir()):
                    ctx.warn(f"skipped unsupported tar member {name!r}")
                    continue
                rel = _safe_member_path(name)
                if rel is None:
                    ctx.warn(f"rejected unsafe tar member {name!r}")
                    continue
                target = ctx.target(outdir, rel)
                if target is None:
                    ctx.warn(f"rejected escaping tar member {name!r}")
                    continue
                # Extra validation by the stdlib data filter when available;
                # all extraction itself is done member-by-member above.
                data_filter = getattr(tarfile, "data_filter", None)
                if data_filter is not None:
                    try:
                        data_filter(member, str(outdir))
                    except Exception as exc:
                        ctx.warn(f"data filter rejected tar member {name!r}: {exc!r}")
                        continue
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                try:
                    src = tf.extractfile(member)
                except Exception as exc:
                    ctx.warn(f"could not read tar member {name!r}: {exc!r}")
                    continue
                if src is None:
                    ctx.warn(f"could not read tar member {name!r}")
                    continue
                with src:
                    written = _write_stream(ctx, target, iter(lambda: src.read(CHUNK), b""))
                out.append((rel, written))
    except Exception as exc:
        ctx.warn(f"tar extraction failed: {exc!r}")
    return out


def _extract_zip(path: Path, ctx: _Ctx, outdir: Path) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    try:
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                mode = (info.external_attr >> 16) & 0xFFFF
                if (
                    stat.S_ISLNK(mode)
                    or stat.S_ISCHR(mode)
                    or stat.S_ISBLK(mode)
                    or stat.S_ISFIFO(mode)
                    or stat.S_ISSOCK(mode)
                ):
                    ctx.warn(f"skipped special zip member {info.filename!r}")
                    continue
                rel = _safe_member_path(info.filename)
                if rel is None:
                    ctx.warn(f"rejected unsafe zip member {info.filename!r}")
                    continue
                target = ctx.target(outdir, rel)
                if target is None:
                    ctx.warn(f"rejected escaping zip member {info.filename!r}")
                    continue
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                try:
                    with zf.open(info) as src:
                        written = _write_stream(ctx, target, iter(lambda: src.read(CHUNK), b""))
                except Exception as exc:
                    ctx.warn(f"could not extract zip member {info.filename!r}: {exc!r}")
                    continue
                out.append((rel, written))
    except Exception as exc:
        ctx.warn(f"zip extraction failed: {exc!r}")
    return out


def _extract_compressed(
    path: Path, ctx: _Ctx, outdir: Path, blob: Blob, kind: str, opener
) -> list[tuple[str, int]]:
    rel = _decompressed_name(blob, kind)
    target = ctx.target(outdir, rel)
    if target is None:
        ctx.warn(f"rejected decompressed name for {blob.path or path.name!r}")
        return []
    written = 0
    try:
        with opener(str(path)) as src:
            written = _write_stream(ctx, target, iter(lambda: src.read(CHUNK), b""))
    except Exception as exc:
        if blob.container == "carve" and kind in ("gzip", "xz"):
            ctx.carve_validate_failed(kind, blob.path or path.name)
        else:
            ctx.warn(f"{kind} extraction failed for {blob.path or path.name!r}: {exc!r}")
    if target.exists():
        return [(rel, written)]
    return []


def _extract_gzip(
    path: Path, ctx: _Ctx, outdir: Path, blob: Blob
) -> list[tuple[str, int]]:
    rel = _decompressed_name(blob, "gzip")
    target = ctx.target(outdir, rel)
    if target is None:
        ctx.warn(f"rejected decompressed name for {blob.path or path.name!r}")
        return []
    try:
        raw = path.read_bytes()
    except OSError as exc:
        ctx.warn(f"gzip extraction failed for {blob.path or path.name!r}: {exc!r}")
        return []
    extent = _gzip_member_extent(memoryview(raw), 0, len(raw))
    if extent is None:
        if blob.container == "carve":
            ctx.carve_validate_failed("gzip", blob.path or path.name)
        else:
            ctx.warn(
                f"gzip extraction failed for {blob.path or path.name!r}: "
                "invalid or truncated member"
            )
        return []
    member_len, trail_len = extent
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        member = raw[:member_len]
        out = dec.decompress(member)
        if member_len < 18:
            raise zlib.error("gzip member too small")
        crc_expected = struct.unpack("<I", member[-8:-4])[0]
        isize = struct.unpack("<I", member[-4:])[0]
        if isize != (len(out) & 0xFFFFFFFF):
            raise zlib.error("gzip isize mismatch")
        if (zlib.crc32(out) & 0xFFFFFFFF) != crc_expected:
            raise zlib.error("gzip crc mismatch")
    except zlib.error as exc:
        if blob.container == "carve":
            ctx.carve_validate_failed("gzip", blob.path or path.name)
        else:
            ctx.warn(f"gzip extraction failed for {blob.path or path.name!r}: {exc!r}")
        return []
    written = _write_stream(ctx, target, iter([out])) if out else 0
    out_entries: list[tuple[str, int]] = []
    if target.exists() and written:
        out_entries.append((rel, written))
    if trail_len > 0:
        trailer = raw[member_len : member_len + trail_len]
        base = Path(rel).name or "payload"
        trail_rel = _safe_member_path(f"{base}.trailer")
        trail_target = ctx.target(outdir, trail_rel) if trail_rel else None
        if trail_target is not None:
            tw = _write_path_bytes(ctx, trail_target, trailer)
            if tw:
                out_entries.append((trail_rel, tw))
    return out_entries


def _extract_squashfs(path: Path, ctx: _Ctx, outdir: Path) -> list[tuple[str, int]]:
    if SquashFsImage is None:
        ctx.warn("SquashFS support unavailable: PySquashfsImage could not be imported")
        return []
    _ensure_squashfs_lzma()
    out: list[tuple[str, int]] = []
    image = None
    skipped_special = 0
    try:
        image = SquashFsImage.from_file(str(path))
        for entry in image.root.riter():
            if entry.is_dir:
                continue
            if (
                entry.is_symlink
                or entry.is_fifo
                or entry.is_block_device
                or entry.is_char_device
                or entry.is_socket
            ):
                skipped_special += 1
                continue
            rel = _safe_member_path(entry.path.lstrip("/"))
            if rel is None:
                ctx.warn(f"rejected unsafe squashfs member {entry.path!r}")
                continue
            target = ctx.target(outdir, rel)
            if target is None:
                ctx.warn(f"rejected escaping squashfs member {entry.path!r}")
                continue
            if (ctx.max_total_bytes - ctx.written) <= 0:
                ctx.warn(
                    f"size limit of {ctx.max_total_bytes} bytes reached; "
                    "stopped squashfs extraction"
                )
                break
            try:
                written = _write_stream(ctx, target, image.iter_file(entry.inode))
            except Exception as exc:
                ctx.warn(f"could not extract squashfs member {entry.path!r}: {exc!r}")
                continue
            out.append((rel, written))
    except Exception as exc:
        ctx.warn(f"squashfs extraction failed: {exc!r}")
    finally:
        if image is not None:
            try:
                image.close()
            except Exception:
                pass
    if skipped_special:
        ctx.warn(f"squashfs: skipped {skipped_special} symlinks/special files (not extracted by design)")
    return out


def _extract(kind: str, path: Path, blob: Blob, ctx: _Ctx) -> list[Blob]:
    outdir = ctx.newdir()
    if kind == "tar":
        entries = _extract_tar(path, ctx, outdir)
    elif kind == "zip":
        entries = _extract_zip(path, ctx, outdir)
    elif kind == "gzip":
        entries = _extract_gzip(path, ctx, outdir, blob)
    elif kind == "xz":
        entries = _extract_compressed(path, ctx, outdir, blob, kind, lzma.open)
    elif kind == "bzip2":
        entries = _extract_compressed(path, ctx, outdir, blob, kind, bz2.open)
    elif kind == "lzma":
        entries = _extract_compressed(
            path, ctx, outdir, blob, kind,
            lambda p: lzma.open(p, "rb", format=lzma.FORMAT_ALONE),
        )
    elif kind == "zstd":
        entries = _extract_compressed(path, ctx, outdir, blob, kind, zstandard.open)
    elif kind == "squashfs":
        entries = _extract_squashfs(path, ctx, outdir)
    else:  # pragma: no cover - _detect only returns the names above
        return []
    return [ctx.emit(outdir, rel, size, kind, blob.path) for rel, size in entries]


def _is_power_of_two(n: int) -> bool:
    return n > 0 and (n & (n - 1)) == 0


def _ensure_squashfs_lzma() -> None:
    if SquashFsImage is None:
        return
    try:
        from PySquashfsImage.compressor import Compressor, compressors  # type: ignore
        from PySquashfsImage.const import Compression  # type: ignore
    except ImportError:
        return
    if Compression.LZMA in compressors and compressors[Compression.LZMA].name == "lzma":
        return

    class _LZMACompressor(Compressor):
        name = "lzma"

        def uncompress(self, src, size, outsize):
            limit = max(outsize, size) * 8 + 65536
            try:
                return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(
                    src, max_length=limit
                )
            except lzma.LZMAError:
                pass
            dict_size = max(4096, min(outsize or 1 << 18, 1 << 20))
            filters = [
                {
                    "id": lzma.FILTER_LZMA1,
                    "lc": 3,
                    "lp": 0,
                    "pb": 2,
                    "dict_size": dict_size,
                }
            ]
            return lzma.decompress(src, format=lzma.FORMAT_RAW, filters=filters)

    compressors[Compression.LZMA] = _LZMACompressor


def _gzip_member_extent(view: memoryview, offset: int, total: int) -> tuple[int, int] | None:
    """Return (compressed_member_len, trailing_len) starting at *offset*."""
    if offset + 10 > total:
        return None
    if bytes(view[offset : offset + 2]) != b"\x1f\x8b" or view[offset + 2] != 8:
        return None
    if view[offset + 3] & 0xE0:
        return None
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        dec.decompress(bytes(view[offset:total]))
        unused = len(dec.unused_data)
        member_len = (total - offset) - unused
        if member_len <= 0:
            return None
        return (member_len, unused)
    except zlib.error:
        return None


def _squashfs_superblock_valid(view: memoryview, offset: int, total: int) -> int | None:
    """Return squashfs bytes_used when the superblock at *offset* looks genuine."""
    if offset + _SQUASHFS_SUPERBLOCK_SIZE > total:
        return None
    if bytes(view[offset : offset + 4]) != _SQUASHFS_MAGIC:
        return None
    s_major, s_minor = struct.unpack_from("<HH", view, offset + 28)
    if s_major != 4 or s_minor != 0:
        return None
    block_size = struct.unpack_from("<I", view, offset + 12)[0]
    if not (4096 <= block_size <= 1 << 20 and _is_power_of_two(block_size)):
        return None
    bytes_used = struct.unpack_from("<Q", view, offset + 40)[0]
    if bytes_used < _SQUASHFS_SUPERBLOCK_SIZE or offset + bytes_used > total:
        return None
    id_table = struct.unpack_from("<Q", view, offset + 48)[0]
    inode_table = struct.unpack_from("<Q", view, offset + 64)[0]
    directory_table = struct.unpack_from("<Q", view, offset + 72)[0]
    fragment_table = struct.unpack_from("<Q", view, offset + 80)[0]
    lookup_table = struct.unpack_from("<Q", view, offset + 88)[0]
    invalid = 0xFFFFFFFFFFFFFFFF
    core = (inode_table, directory_table, id_table)
    if any(t >= bytes_used or t == invalid for t in core):
        return None
    # On-disk order in SquashFS 4.0 (squashfs-tools mksquashfs): inode, directory, fragment
    # (optional), export (optional), id. The id table comes AFTER the optional tables.
    present = [inode_table, directory_table]
    for t in (fragment_table, lookup_table):
        if t < bytes_used and t != invalid:
            present.append(t)
    present.append(id_table)
    if present != sorted(present):
        return None
    if id_table + 8 > bytes_used:
        return None
    id_ptr = int.from_bytes(
        bytes(view[offset + id_table : offset + id_table + 8]), "little"
    )
    if id_ptr < _SQUASHFS_SUPERBLOCK_SIZE or id_ptr >= bytes_used:
        return None
    return int(bytes_used)


def _ubi_volumes_by_physical(data: bytes, peb_size: int) -> dict[int, bytes]:
    chunks: dict[int, list[bytes]] = {}
    for peb in range(0, len(data), peb_size):
        block = data[peb : peb + peb_size]
        if len(block) < 4096:
            continue
        if struct.unpack_from(">I", block, 0)[0] != _UBI_EC_MAGIC:
            continue
        vid_off = struct.unpack_from(">I", block, 16)[0]
        data_off = struct.unpack_from(">I", block, 20)[0]
        if vid_off + 64 > len(block) or data_off >= len(block):
            continue
        vh = block[vid_off : vid_off + 64]
        if struct.unpack_from(">I", vh, 0)[0] != _UBI_VID_MAGIC:
            continue
        vol_id = struct.unpack_from(">I", vh, 12)[0]
        if vol_id == 0:
            continue
        payload = block[data_off : peb_size - 64]
        chunks.setdefault(vol_id, []).append(payload)
    return {vid: b"".join(parts) for vid, parts in chunks.items()}


def _best_ubi_volumes(data: bytes) -> dict[int, bytes]:
    best: dict[int, bytes] = {}
    best_score = -1
    for peb_size in _PEB_CANDIDATES:
        vols = _ubi_volumes_by_physical(data, peb_size)
        score = sum(len(blob) for blob in vols.values())
        if score > best_score:
            best_score = score
            best = vols
    return best


def _find_bcm4908_rootfs_offset(data: bytes) -> int | None:
    tail_off = max(0, len(data) - 20)
    scan_end = tail_off
    bootfs = None
    step = 0x20000
    start = 0
    for off in range(start, scan_end, step):
        if off + 2 > len(data):
            break
        if struct.unpack_from(">H", data, off)[0] != _BCM4908_BOOTFS_MAGIC_BE16:
            continue
        bootfs = off
        break
    if bootfs is None:
        bootfs = 0
    for off in range(bootfs, scan_end, step):
        if off + 4 > len(data):
            break
        if struct.unpack_from(">I", data, off)[0] == _UBI_EC_MAGIC:
            return off
    return None


def _seama_inner_slice(data: bytes) -> tuple[int, int] | None:
    """Return offset and length of the last SEAMA-wrapped payload (recursive peel)."""
    if len(data) < 12:
        return None
    if struct.unpack_from("<I", data, 0)[0] != _SEAMA_MAGIC:
        return None
    off = 0
    inner: tuple[int, int] | None = None
    while off + 12 <= len(data):
        if struct.unpack_from("<I", data, off)[0] != _SEAMA_MAGIC:
            break
        meta_len, img_len = struct.unpack_from("<II", data, off + 4)
        img_start = off + 12 + meta_len
        img_end = img_start + img_len
        if img_end > len(data):
            break
        inner = (img_start, img_len)
        off = img_start
        if struct.unpack_from("<I", data, off)[0] != _SEAMA_MAGIC:
            break
    return inner


def _unwrap_vendor_layout(path: Path, ctx: _Ctx, blob: Blob) -> list[Blob]:
    """Emit inner payloads hidden in bcm4908 / SEAMA / UBI layouts before carving."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        ctx.warn(f"could not read {blob.path or path.name!r} for layout unwrap: {exc!r}")
        return []
    if len(data) > _CARVE_MAX_BYTES:
        return []
    outdir = ctx.newdir()
    emitted: list[Blob] = []
    candidates: list[tuple[str, bytes]] = []

    if data[:4] == b"UBI#":
        for _vid, vol in sorted(_best_ubi_volumes(data).items()):
            if vol:
                candidates.append((f"ubi-vol-{_vid}.ubi", vol))

    rootfs = _find_bcm4908_rootfs_offset(data)
    if rootfs is not None and rootfs > 0:
        tail_off = max(0, len(data) - 32)
        candidates.append(("bcm4908-rootfs.ubi", data[rootfs:tail_off]))

    seama = _seama_inner_slice(data)
    if seama is not None:
        start, length = seama
        candidates.append(("seama-payload.bin", data[start : start + length]))

    for name, payload in candidates:
        if not payload:
            continue
        rel = _safe_member_path(name)
        if rel is None:
            continue
        target = ctx.target(outdir, rel)
        if target is None:
            continue
        written = _write_path_bytes(ctx, target, payload)
        if written:
            emitted.append(ctx.emit(outdir, rel, written, "unwrap", blob.path))
    return emitted


def _region_overlaps(start: int, end: int, regions: list[tuple[int, int]]) -> bool:
    return any(start < r_end and end > r_start for r_start, r_end in regions)


def _point_in_regions(offset: int, regions: list[tuple[int, int]]) -> bool:
    return any(start <= offset < end for start, end in regions)


def _uimage_header_crc(header: bytes) -> int:
    patched = bytearray(header[:64])
    struct.pack_into(">I", patched, 4, 0)
    return zlib.crc32(patched) & 0xFFFFFFFF


def _squashfs_carve_size(view: memoryview, offset: int, total: int) -> int | None:
    return _squashfs_superblock_valid(view, offset, total)


def _uimage_carve_size(view: memoryview, offset: int, total: int) -> tuple[int, int, int] | None:
    if offset + 64 > total:
        return None
    if bytes(view[offset : offset + 4]) != _UIMAGE_MAGIC_BE:
        return None
    magic, hcrc, _ts, ih_size, _load, _ep = struct.unpack_from(">IIIIII", view, offset)
    if magic != 0x27051956:
        return None
    header = bytes(view[offset : offset + 64])
    if _uimage_header_crc(header) != hcrc:
        return None
    if ih_size > total - offset - 64:
        return None
    comp = header[31]  # image_header_t: ih_os 28, ih_arch 29, ih_type 30, ih_comp 31
    return (64 + ih_size, ih_size, comp)


def _fit_carve_size(view: memoryview, offset: int, total: int) -> int | None:
    if offset + 8 > total:
        return None
    if bytes(view[offset : offset + 4]) != _FDT_MAGIC_BE:
        return None
    totalsize = struct.unpack_from(">I", view, offset + 4)[0]
    if totalsize < 40 or offset + totalsize > total:
        return None
    sample = bytes(view[offset : offset + totalsize])
    if not _plausible_fdt_at(sample, 0):
        return None
    return totalsize


def _gzip_carve_size(view: memoryview, offset: int, total: int) -> int | None:
    parsed = _gzip_member_extent(view, offset, total)
    return parsed[0] if parsed is not None else None


def _xz_stream_extent(view: memoryview, offset: int, total: int) -> int | None:
    if offset + 6 > total:
        return None
    if bytes(view[offset : offset + 6]) != b"\xfd7zXZ\x00":
        return None
    dec = lzma.LZMADecompressor()
    pos = offset
    try:
        while pos < total:
            chunk = bytes(view[pos : min(total, pos + 65536)])
            if not chunk:
                break
            dec.decompress(chunk)
            pos += len(chunk)
            if dec.unused_data:
                member_end = total - len(dec.unused_data)
                member_len = member_end - offset
                return member_len if member_len > 0 else None
        if dec.eof:
            return total - offset
    except lzma.LZMAError:
        return None
    except EOFError:
        if dec.unused_data:
            member_end = total - len(dec.unused_data)
            member_len = member_end - offset
            return member_len if member_len > 0 else None
    return None


def _xz_carve_size(view: memoryview, offset: int, total: int) -> int | None:
    extent = _xz_stream_extent(view, offset, total)
    if extent is None or extent > _CARVE_XZ_MAX_BYTES:
        return None
    return extent


def _lzma_carve_size(view: memoryview, offset: int, total: int) -> int | None:
    if offset + 14 > total:
        return None
    head = bytes(view[offset : offset + 14])
    if not _plausible_lzma(head):
        return None
    probe_end = min(total, offset + 2 * 1024 * 1024)
    payload = bytes(view[offset:probe_end])
    try:
        out = lzma.decompress(payload, format=lzma.FORMAT_ALONE)
    except lzma.LZMAError:
        return None
    if len(out) < 1024:
        return None
    return total - offset


def _zip_carve_size(view: memoryview, offset: int, total: int) -> int | None:
    if offset + 4 > total or bytes(view[offset : offset + 4]) != b"PK\x03\x04":
        return None
    raw = bytes(view[offset:total])
    eocd = raw.rfind(b"PK\x05\x06")
    if eocd < 0 or eocd + 22 > len(raw):
        return None
    comment_len = struct.unpack_from("<H", raw, eocd + 20)[0]
    end = eocd + 22 + comment_len
    if end > len(raw):
        return None
    return end


def _decompress_uimage_payload(comp: int, payload: bytes, limit: int = 256 * 1024**2) -> bytes | None:
    """U-Boot IH_COMP_*: 1 gzip, 2 bzip2, 3 lzma, 6 zstd. Output is capped at `limit` bytes."""
    try:
        if comp == 1:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            return d.decompress(payload, limit)
        if comp == 2:
            return bz2.BZ2Decompressor().decompress(payload, max_length=limit)
        if comp == 3:
            return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(payload, max_length=limit)
        if comp == 6 and zstandard is not None:
            return zstandard.ZstdDecompressor().decompressobj().decompress(payload)[:limit]
    except Exception:
        return None
    return None


def _write_path_slice(ctx: _Ctx, src: Path, offset: int, length: int, target: Path) -> int:
    target.parent.mkdir(parents=True, exist_ok=True)
    remaining = length
    written = 0
    with open(src, "rb") as fh, open(target, "wb") as out:
        fh.seek(offset)
        while remaining > 0:
            budget = ctx.max_total_bytes - ctx.written
            if budget <= 0:
                ctx.warn(
                    f"size limit of {ctx.max_total_bytes} bytes reached; "
                    f"stopped carving {target.name}"
                )
                break
            chunk = fh.read(min(CHUNK, remaining, budget))
            if not chunk:
                break
            out.write(chunk)
            remaining -= len(chunk)
            written += len(chunk)
            ctx.written += len(chunk)
    return written


def _write_path_bytes(ctx: _Ctx, target: Path, data: bytes) -> int:
    return _write_stream(ctx, target, iter([data])) if data else 0


def _carve_candidates(
    mm: mmap.mmap, view: memoryview, total: int, regions: list[tuple[int, int]]
) -> list[tuple[int, str, int, tuple]]:
    out: list[tuple[int, str, int, tuple]] = []

    def add(offset: int, kind: str, length: int, extra: tuple = ()) -> None:
        if length <= 0 or _region_overlaps(offset, offset + length, regions):
            return
        out.append((offset, kind, length, extra))

    signatures: list[tuple[bytes, str]] = [
        (_SQUASHFS_MAGIC, "squashfs"),
        (_UIMAGE_MAGIC_BE, "uimage"),
        (_FDT_MAGIC_BE, "fit"),
        (b"\x1f\x8b", "gzip"),
        (b"\xfd7zXZ\x00", "xz"),
        (b"\x5d\x00\x00", "lzma"),
        (b"PK\x03\x04", "zip"),
    ]
    for magic, kind in signatures:
        pos = 0
        while pos < total:
            if _point_in_regions(pos, regions):
                pos += 1
                continue
            idx = mm.find(magic, pos)
            if idx < 0:
                break
            pos = idx
            if kind == "squashfs":
                length = _squashfs_carve_size(view, idx, total)
                if length is not None:
                    add(idx, kind, length)
            elif kind == "uimage":
                parsed = _uimage_carve_size(view, idx, total)
                if parsed is not None:
                    length, ih_size, comp = parsed
                    add(idx, kind, length, (ih_size, comp))
            elif kind == "fit":
                length = _fit_carve_size(view, idx, total)
                if length is not None:
                    add(idx, kind, length)
            elif kind == "gzip":
                if bytes(view[idx : idx + 2]) == b"\x1f\x8b":
                    length = _gzip_carve_size(view, idx, total)
                    if length is not None:
                        add(idx, kind, length)
            elif kind == "xz":
                length = _xz_carve_size(view, idx, total)
                if length is not None:
                    add(idx, kind, length)
            elif kind == "lzma":
                if bytes(view[idx : idx + 3]) == b"\x5d\x00\x00":
                    length = _lzma_carve_size(view, idx, total)
                    if length is not None:
                        add(idx, kind, length)
            elif kind == "zip":
                length = _zip_carve_size(view, idx, total)
                if length is not None:
                    add(idx, kind, length)
            pos += 1
    out.sort(
        key=lambda item: (
            item[0],
            _CARVE_KIND_RANK.get(item[1], 99),
            -item[2],
        )
    )
    chosen: list[tuple[int, str, int, tuple]] = []
    taken: list[tuple[int, int]] = []
    for item in out:
        offset, kind, length, extra = item
        if _region_overlaps(offset, offset + length, taken):
            continue
        chosen.append(item)
        taken.append((offset, offset + length))
    return chosen


def _carve_blob(ctx: _Ctx, blob: Blob) -> list[Blob]:
    path = blob.data_path
    try:
        total = path.stat().st_size
    except OSError as exc:
        ctx.warn(f"could not stat {blob.path or path.name!r} for carving: {exc!r}")
        return []
    if total == 0:
        return []
    if total > _CARVE_MAX_BYTES:
        ctx.warn(
            f"skipping carve scan of {blob.path or path.name!r}: "
            f"{total} bytes exceeds {_CARVE_MAX_BYTES} byte limit"
        )
        return []
    outdir = ctx.newdir()
    carved: list[Blob] = []
    try:
        with open(path, "rb") as fh:
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                view = memoryview(mm)
                try:
                    candidates = _carve_candidates(mm, view, total, [])
                    if len(candidates) > _CARVE_MAX_COUNT:
                        ctx.warn(
                            f"carve scan of {blob.path or path.name!r} hit "
                            f"{len(candidates)} candidates; keeping {_CARVE_MAX_COUNT}"
                        )
                        candidates = candidates[:_CARVE_MAX_COUNT]
                    for offset, kind, length, extra in candidates:
                        # Never re-carve the blob onto itself (that recursed until max_depth).
                        if offset == 0:
                            # Offset 0 is the blob itself, already identified by the format
                            # parsers; only a uImage's compressed payload adds anything new.
                            if blob.container == "carve" or kind != "uimage":
                                continue
                            child = blob
                        else:
                            child = None
                        rel = f"{offset:x}.{kind}"
                        safe = _safe_member_path(rel)
                        if safe is None:
                            continue
                        target = ctx.target(outdir, safe)
                        if target is None:
                            ctx.warn(f"rejected carve path {rel!r}")
                            continue
                        if child is None:
                            written = _write_path_slice(ctx, path, offset, length, target)
                            if written <= 0:
                                continue
                            child = ctx.emit(outdir, safe, written, "carve", blob.path)
                            carved.append(child)
                        if kind == "uimage" and extra:
                            ih_size, comp = extra
                            if comp in (1, 3, 6):
                                payload_off = offset + 64
                                try:
                                    with open(path, "rb") as pay_fh:
                                        pay_fh.seek(payload_off)
                                        payload = pay_fh.read(ih_size)
                                except OSError:
                                    payload = b""
                                decomp = _decompress_uimage_payload(comp, payload)
                                if decomp:
                                    pay_rel = f"{offset:x}.uimage.payload"
                                    pay_safe = _safe_member_path(pay_rel)
                                    pay_target = (
                                        ctx.target(outdir, pay_safe) if pay_safe else None
                                    )
                                    if pay_target is not None:
                                        pay_written = _write_path_bytes(
                                            ctx, pay_target, decomp
                                        )
                                        if pay_written:
                                            carved.append(
                                                ctx.emit(
                                                    outdir,
                                                    pay_safe,
                                                    pay_written,
                                                    "carve",
                                                    child.path,
                                                )
                                            )
                                elif payload:
                                    ctx.warn(
                                        f"uImage at {offset:#x} in "
                                        f"{blob.path or path.name!r}: "
                                        f"could not decompress comp={comp}"
                                    )
                finally:
                    view.release()
            finally:
                mm.close()
    except OSError as exc:
        ctx.warn(f"carve failed for {blob.path or path.name!r}: {exc!r}")
    return carved


def _recurse(ctx: _Ctx, blob: Blob, depth: int) -> None:
    if depth >= ctx.max_depth:
        return
    kind = detect(blob.data_path)
    if kind is not None:
        for child in _extract(kind, blob.data_path, blob, ctx):
            _recurse(ctx, child, depth + 1)
        return
    for child in _unwrap_vendor_layout(blob.data_path, ctx, blob):
        _recurse(ctx, child, depth + 1)
    for child in _carve_blob(ctx, blob):
        _recurse(ctx, child, depth + 1)


def _run_unblob(ctx: _Ctx, image: Path) -> list[Blob]:
    """Use unblob on the top-level image and collect its output files."""
    outdir = ctx.workdir / "unblob"
    try:
        outdir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        ctx.warn(f"could not create unblob output directory: {exc!r}")
        return []
    try:
        proc = subprocess.run(
            ["unblob", "-e", str(outdir), str(image)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=600,
            check=False,
        )
    except subprocess.TimeoutExpired:
        ctx.warn("unblob timed out after 600 seconds")
        return []
    except Exception as exc:
        ctx.warn(f"unblob could not be run: {exc!r}")
        return []
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or b"").decode("utf-8", "replace").strip()
        ctx.warn(f"unblob exited with status {proc.returncode}: {detail[:500]}")

    out: list[Blob] = []
    for candidate in sorted(outdir.rglob("*")):
        if candidate.is_symlink() or not candidate.is_file():
            ctx.warn(f"skipping unblob output {candidate.name!r}: not a regular file")
            continue
        rel = _safe_member_path(candidate.relative_to(outdir).as_posix())
        if rel is None:
            ctx.warn(f"rejected unsafe unblob output {candidate.name!r}")
            continue
        try:
            size = candidate.stat().st_size
        except OSError:
            continue
        ctx.written += size
        if ctx.written > ctx.max_total_bytes:
            ctx.warn(f"unblob output exceeded the size limit of {ctx.max_total_bytes} bytes")
        blob = Blob(
            path=f"unblob/{rel}",
            data_path=candidate,
            size=size,
            container="unblob",
            parent="",
        )
        ctx.blobs.append(blob)
        out.append(blob)
    return out


def unpack(
    image: Path,
    workdir: Path,
    max_depth: int = 4,
    max_total_bytes: int = 2 * 1024**3,
) -> tuple[list[Blob], list[str]]:
    """Recursively unpack *image* into *workdir*.

    The input file is never copied: it is the first returned Blob with an
    empty ``path``.  Returns ``(blobs, warnings)``; corrupt or hostile data is
    reported through ``warnings`` instead of raising.
    """
    image = Path(image)
    workdir = Path(workdir)
    ctx = _Ctx(workdir, max_depth, max_total_bytes)
    try:
        workdir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        ctx.warn(f"could not create work directory {workdir!s}: {exc!r}")
    try:
        size = image.stat().st_size
    except OSError as exc:
        size = 0
        ctx.warn(f"could not stat image {image!s}: {exc!r}")
    top = Blob(path="", data_path=image, size=size, container="", parent="")
    ctx.blobs.append(top)

    if shutil.which("unblob"):
        # unblob handles the whole tree itself; only descend into anything it
        # left behind as an unextracted container.
        for child in _run_unblob(ctx, image):
            _recurse(ctx, child, 1)
    else:
        _recurse(ctx, top, 0)
    if ctx.carve_validation_failures:
        _log.debug(
            "%d carve candidates failed validation",
            ctx.carve_validation_failures,
        )
    return ctx.blobs, ctx.warnings
