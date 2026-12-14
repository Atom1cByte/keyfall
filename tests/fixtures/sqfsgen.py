"""Build a minimal SquashFS 4.0 little-endian image (gzip, no fragments).

Enough for PySquashfsImage to mount: one root directory and regular files.
Ported from the layout in go-filesystems/squashfs write.go.
"""
from __future__ import annotations

import struct
import time
import zlib
from typing import Iterable

MAGIC = 0x73717368
SUPERBLOCK_SIZE = 96
META_BLOCK_MAX = 8192
META_HEADER_COMPRESSED_BIT = 1 << 15
DATA_UNCOMPRESSED_BIT = 1 << 24
INODE_BASIC_FILE = 2
INODE_BASIC_DIR = 1
INVALID_FRAG = 0xFFFFFFFF
FLAG_NO_XATTRS = 0x0200
FLAG_NO_FRAGMENTS = 0x0010
COMP_GZIP = 1
S_IFDIR = 0x4000
S_IFREG = 0x8000
BYTES_USED_NO_TABLE = 0xFFFFFFFFFFFFFFFF
IMAGE_PAD = 4096

DEFAULT_BLOCK_SIZE = 4096


class _MetaWriter:
    def __init__(self, iw: "_ImageWriter") -> None:
        self._iw = iw
        self._out = bytearray()
        self._buf = bytearray()

    def ref(self) -> int:
        return (len(self._out) << 16) | len(self._buf)

    def write(self, data: bytes) -> None:
        self._buf.extend(data)
        while len(self._buf) >= META_BLOCK_MAX:
            self._emit(bytes(self._buf[:META_BLOCK_MAX]))
            self._buf = self._buf[META_BLOCK_MAX:]

    def finish(self) -> None:
        if self._buf:
            self._emit(bytes(self._buf))
            self._buf.clear()

    def _emit(self, payload: bytes) -> None:
        stored, compressed = self._iw._compress(payload, force_raw=False)
        hdr = len(stored)
        if not compressed:
            hdr |= META_HEADER_COMPRESSED_BIT
        self._out.extend(struct.pack("<H", hdr))
        self._out.extend(stored)


class _Node:
    __slots__ = ("name", "mode", "mtime", "data", "children", "inode_ref", "inode_num")

    def __init__(self, name: str, mode: int, mtime: int, data: bytes = b"") -> None:
        self.name = name
        self.mode = mode
        self.mtime = mtime
        self.data = data
        self.children: list[_Node] = []
        self.inode_ref = 0
        self.inode_num = 0


class _ImageWriter:
    def __init__(self, block_size: int = DEFAULT_BLOCK_SIZE) -> None:
        self.block_size = block_size
        self._data = bytearray(SUPERBLOCK_SIZE)
        self.inodes = _MetaWriter(self)
        self.dirs = _MetaWriter(self)
        self.inode_num = 0
        self.mod_time = int(time.time())
        self._root: _Node | None = None

    def _compress(self, payload: bytes, *, force_raw: bool) -> tuple[bytes, bool]:
        if force_raw or not payload:
            return payload, False
        out = zlib.compress(payload, 9)
        if len(out) >= len(payload):
            return payload, False
        return out, True

    def _write_data_block(self, block: bytes) -> int:
        stored, compressed = self._compress(block, force_raw=False)
        self._data.extend(stored)
        sz = len(stored)
        if not compressed:
            sz |= DATA_UNCOMPRESSED_BIT
        return sz

    def _next_inode(self) -> int:
        self.inode_num += 1
        return self.inode_num

    def _emit_file(self, node: _Node) -> None:
        blocks_start = len(self._data)
        block_sizes: list[int] = []
        if node.data:
            block_sizes.append(self._write_data_block(node.data))
        node.inode_num = self._next_inode()
        node.inode_ref = self.inodes.ref()
        hdr = bytearray(32)
        struct.pack_into("<H", hdr, 0, INODE_BASIC_FILE)
        struct.pack_into("<H", hdr, 2, node.mode & 0o7777)
        struct.pack_into("<I", hdr, 8, node.mtime)
        struct.pack_into("<I", hdr, 12, node.inode_num)
        struct.pack_into("<I", hdr, 16, blocks_start)
        struct.pack_into("<I", hdr, 20, INVALID_FRAG)
        struct.pack_into("<I", hdr, 24, 0)
        struct.pack_into("<I", hdr, 28, len(node.data))
        body = bytes(hdr)
        for sz in block_sizes:
            body += struct.pack("<I", sz)
        self.inodes.write(body)

    def _dir_entry_type(self, mode: int) -> int:
        if mode & 0xF000 == S_IFDIR:
            return INODE_BASIC_DIR
        return INODE_BASIC_FILE

    def _build_dir_listing(self, node: _Node) -> bytes:
        out = bytearray()
        children = sorted(node.children, key=lambda c: c.name)
        i = 0
        while i < len(children):
            base_block = children[i].inode_ref >> 16
            base_inode = children[i].inode_num
            j = i
            while j < len(children) and j - i < 256 and (children[j].inode_ref >> 16) == base_block:
                j += 1
            out.extend(struct.pack("<III", j - i - 1, base_block, base_inode))
            for child in children[i:j]:
                delta = child.inode_num - base_inode
                out.extend(
                    struct.pack(
                        "<HHHH",
                        child.inode_ref & 0xFFFF,
                        delta & 0xFFFF,
                        self._dir_entry_type(child.mode),
                        len(child.name) - 1,
                    )
                )
                out.extend(child.name.encode("utf-8"))
            i = j
        return bytes(out)

    def _emit_dir(self, node: _Node) -> None:
        for child in node.children:
            if child.mode & 0xF000 == S_IFDIR:
                self._emit_dir(child)
            else:
                self._emit_file(child)
        listing = self._build_dir_listing(node)
        dir_start = self.dirs.ref()
        self.dirs.write(listing)
        node.inode_num = self._next_inode()
        node.inode_ref = self.inodes.ref()
        body = bytearray(32)
        struct.pack_into("<H", body, 0, INODE_BASIC_DIR)
        struct.pack_into("<H", body, 2, node.mode & 0o7777)
        struct.pack_into("<I", body, 8, node.mtime)
        struct.pack_into("<I", body, 12, node.inode_num)
        struct.pack_into("<I", body, 16, dir_start >> 16)
        struct.pack_into("<I", body, 20, len(node.children) + 2)
        struct.pack_into("<H", body, 24, len(listing) + 3)
        struct.pack_into("<H", body, 26, dir_start & 0xFFFF)
        struct.pack_into("<I", body, 28, 1)
        self.inodes.write(bytes(body))

    def build(self, root: _Node) -> bytes:
        self._root = root
        self.mod_time = root.mtime
        self._emit_dir(root)
        root_ref = root.inode_ref
        inode_count = self.inode_num
        self.inodes.finish()
        self.dirs.finish()
        inode_table_start = len(self._data)
        self._data.extend(self.inodes._out)
        dir_table_start = len(self._data)
        self._data.extend(self.dirs._out)
        id_values_at = len(self._data)
        self._write_meta_block(struct.pack("<I", 0))
        id_table_start = len(self._data)
        self._data.extend(struct.pack("<Q", id_values_at))
        bytes_used = len(self._data)
        sb = self._superblock(root_ref, inode_count, inode_table_start, dir_table_start, id_table_start, bytes_used)
        self._data[:SUPERBLOCK_SIZE] = sb
        if len(self._data) % IMAGE_PAD:
            self._data.extend(b"\x00" * (IMAGE_PAD - len(self._data) % IMAGE_PAD))
        return bytes(self._data)

    def _write_meta_block(self, payload: bytes) -> None:
        stored, compressed = self._compress(payload, force_raw=False)
        hdr = len(stored)
        if not compressed:
            hdr |= META_HEADER_COMPRESSED_BIT
        self._data.extend(struct.pack("<H", hdr))
        self._data.extend(stored)

    def _block_log(self) -> int:
        v, log = self.block_size, 0
        while v > 1:
            v >>= 1
            log += 1
        return log

    def _superblock(
        self,
        root_ref: int,
        inode_count: int,
        inode_start: int,
        dir_start: int,
        id_start: int,
        bytes_used: int,
    ) -> bytes:
        b = bytearray(SUPERBLOCK_SIZE)
        struct.pack_into("<I", b, 0, MAGIC)
        struct.pack_into("<I", b, 4, inode_count)
        struct.pack_into("<I", b, 8, self.mod_time)
        struct.pack_into("<I", b, 12, self.block_size)
        struct.pack_into("<I", b, 16, 0)
        struct.pack_into("<H", b, 20, COMP_GZIP)
        struct.pack_into("<H", b, 22, self._block_log())
        struct.pack_into("<H", b, 24, FLAG_NO_XATTRS | FLAG_NO_FRAGMENTS)
        struct.pack_into("<H", b, 26, 1)
        struct.pack_into("<H", b, 28, 4)
        struct.pack_into("<H", b, 30, 0)
        struct.pack_into("<Q", b, 32, root_ref)
        struct.pack_into("<Q", b, 40, bytes_used)
        struct.pack_into("<Q", b, 48, id_start)
        struct.pack_into("<Q", b, 56, BYTES_USED_NO_TABLE)
        struct.pack_into("<Q", b, 64, inode_start)
        struct.pack_into("<Q", b, 72, dir_start)
        struct.pack_into("<Q", b, 80, BYTES_USED_NO_TABLE)
        struct.pack_into("<Q", b, 88, BYTES_USED_NO_TABLE)
        return bytes(b)


def build_squashfs(files: Iterable[tuple[str, bytes]], mtime: int | None = None) -> bytes:
    """Return SquashFS bytes with *files* as paths under ``/`` (one level)."""
    now = int(mtime if mtime is not None else time.time())
    root = _Node("", S_IFDIR | 0o755, now)
    for path, data in files:
        path = path.lstrip("/")
        if "/" in path:
            raise ValueError("only single-level paths supported")
        root.children.append(_Node(path, S_IFREG | 0o644, now, data))
    return _ImageWriter().build(root)


def self_test() -> None:
    from PySquashfsImage import SquashFsImage  # type: ignore

    img = build_squashfs([("hello.txt", b"squashfs fixture")])
    with SquashFsImage.from_bytes(img) as fs:
        names = [e.path for e in fs.root.riter() if not e.is_dir]
        assert "/hello.txt" in names


if __name__ == "__main__":
    self_test()
    print("ok")