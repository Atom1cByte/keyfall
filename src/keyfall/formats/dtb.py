"""Flattened Device Tree (FDT) parser — pure Python, no libfdt."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9

_HEADER_SIZE = 36  # through boot_cpuid_phys (v16)
_HEADER_SIZE_V17 = 40  # adds size_dt_strings + size_dt_struct (v17)


def _align4(n: int) -> int:
    return (n + 3) & ~3


def _u32be(data: bytes, off: int) -> int:
    return struct.unpack_from(">I", data, off)[0]


@dataclass
class Node:
    name: str
    props: dict[str, bytes] = field(default_factory=dict)
    children: list[Node] = field(default_factory=list)

    def get(self, path: str) -> Node | None:
        if not path or path == "/":
            return self
        parts = [p for p in path.split("/") if p]
        node = self
        for part in parts:
            child = next((c for c in node.children if c.name == part), None)
            if child is None:
                return None
            node = child
        return node

    def prop_str(self, name: str, default: str = "") -> str:
        raw = self.props.get(name)
        if raw is None:
            return default
        return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")

    def prop_u32(self, name: str, default: int = 0) -> int:
        raw = self.props.get(name)
        if raw is None or len(raw) < 4:
            return default
        return struct.unpack(">I", raw[:4])[0]

    def child_names(self) -> list[str]:
        return [c.name for c in self.children]


def _validate_header(data: bytes, offset: int) -> tuple[int, int, int, int, int, int]:
    """Return totalsize, off_struct, off_strings, size_strings, size_struct, version."""
    if len(data) < offset + _HEADER_SIZE:
        raise ValueError("truncated FDT header")
    magic = _u32be(data, offset)
    if magic != FDT_MAGIC:
        raise ValueError(f"bad FDT magic 0x{magic:08x}")
    totalsize = _u32be(data, offset + 4)
    off_struct = _u32be(data, offset + 8)
    off_strings = _u32be(data, offset + 12)
    off_mem_rsv = _u32be(data, offset + 16)
    version = _u32be(data, offset + 20)
    if version not in (16, 17):
        raise ValueError(f"unsupported FDT version {version}")
    if totalsize > len(data) - offset:
        raise ValueError("totalsize exceeds buffer")
    if off_mem_rsv >= totalsize:
        raise ValueError("off_mem_rsvmap out of range")
    if off_struct >= totalsize or off_strings >= totalsize:
        raise ValueError("structure/strings offsets out of range")
    size_strings = 0
    size_struct = 0
    if version >= 17:
        if len(data) < offset + _HEADER_SIZE_V17:
            raise ValueError("truncated FDT v17 header")
        size_strings = _u32be(data, offset + 32)
        size_struct = _u32be(data, offset + 36)
        if off_strings + size_strings > totalsize:
            raise ValueError("strings block out of range")
        if off_struct + size_struct > totalsize:
            raise ValueError("structure block out of range")
    blob = data[offset : offset + totalsize]
    end_data = off_strings + size_strings if version >= 17 else totalsize
    if off_struct < off_mem_rsv:
        raise ValueError("misordered FDT blocks")
    return totalsize, off_struct, off_strings, size_strings, size_struct, version


def _read_cstring(strings: bytes, nameoff: int) -> str:
    end = strings.find(b"\x00", nameoff)
    if end < 0:
        end = len(strings)
    return strings[nameoff:end].decode("utf-8", errors="replace")


def _parse_struct(blob: bytes, off_struct: int, off_strings: int, size_struct: int, version: int) -> Node:
    strings = blob[off_strings:]
    pos = off_struct
    end = off_struct + size_struct if version >= 17 else len(blob)

    def read_tokens() -> Node:
        nonlocal pos
        if _u32be(blob, pos) != FDT_BEGIN_NODE:
            raise ValueError("expected FDT_BEGIN_NODE")
        pos += 4
        name_start = pos
        while pos < len(blob) and blob[pos] != 0:
            pos += 1
        name = blob[name_start:pos].decode("utf-8", errors="replace")
        pos += 1
        pos = _align4(pos - off_struct) + off_struct

        props: dict[str, bytes] = {}
        children: list[Node] = []

        while pos < end:
            tag = _u32be(blob, pos)
            if tag == FDT_PROP:
                pos += 4
                plen = _u32be(blob, pos)
                pos += 4
                nameoff = _u32be(blob, pos)
                pos += 4
                pname = _read_cstring(strings, nameoff)
                pdata = bytes(blob[pos : pos + plen])
                pos += _align4(plen)
                props[pname] = pdata
            elif tag == FDT_BEGIN_NODE:
                children.append(read_tokens())
            elif tag == FDT_END_NODE:
                pos += 4
                break
            elif tag == FDT_NOP:
                pos += 4
            elif tag == FDT_END:
                raise ValueError("unexpected FDT_END inside node")
            else:
                raise ValueError(f"unknown FDT tag 0x{tag:08x}")
        return Node(name=name, props=props, children=children)

    root = read_tokens()
    return root


def parse_fdt(data: bytes, offset: int = 0) -> Node:
    """Parse one flattened device tree blob."""
    totalsize, off_struct, off_strings, size_strings, size_struct, version = _validate_header(data, offset)
    blob = data[offset : offset + totalsize]
    return _parse_struct(blob, off_struct, off_strings, size_struct, version)


def _plausible_fdt_at(data: bytes, offset: int) -> bool:
    if offset + _HEADER_SIZE > len(data):
        return False
    try:
        magic = _u32be(data, offset)
        if magic != FDT_MAGIC:
            return False
        totalsize = _u32be(data, offset + 4)
        if totalsize < _HEADER_SIZE or totalsize > len(data) - offset:
            return False
        version = _u32be(data, offset + 20)
        if version not in (16, 17):
            return False
        off_struct = _u32be(data, offset + 8)
        off_strings = _u32be(data, offset + 12)
        if off_struct >= totalsize or off_strings >= totalsize:
            return False
        parse_fdt(data, offset)
        return True
    except ValueError:
        return False


def find_fdts(data: bytes) -> list[int]:
    """Return offsets of plausible embedded FDT blobs."""
    out: list[int] = []
    limit = max(0, len(data) - _HEADER_SIZE)
    for off in range(0, limit + 1):
        if _plausible_fdt_at(data, off):
            out.append(off)
    return out