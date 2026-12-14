"""Legacy U-Boot uImage header."""
from __future__ import annotations

import struct

from ..model import Anchor, ImageInfo

NAME = "uimage"
_UIMAGE_MAGIC = 0x27051956


def identify(data: bytes, path: str = "") -> ImageInfo | None:
    if len(data) < 64:
        return None
    try:
        # image_header_t: magic, hcrc, time, size, load, ep, dcrc (7 x u32 BE), then os/arch/type/comp, name[32]
        magic, hdr_crc, time_stamp, size, load, ep, data_crc = struct.unpack(">IIIIIII", data[:28])
    except struct.error:
        return None
    if magic != _UIMAGE_MAGIC:
        return None
    os_t, arch, type_, comp = struct.unpack("BBBB", data[28:32])
    name = data[32:64].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    return ImageInfo(
        format=NAME,
        path=path,
        version="",
        signed=False,
        details={
            "name": name,
            "type": type_,
            "arch": arch,
            "os": os_t,
            "comp": comp,
            "timestamp": time_stamp,
            "data_size": size,
            "header_crc": hdr_crc,
            "data_crc": data_crc,
            "load": load,
            "entry": ep,
        },
    )


def anchors(data: bytes, info: ImageInfo) -> list[Anchor]:
    return []