"""Firmware format parsers.

Contract for every format module in this package:

    NAME: str                                   # matches ImageInfo.format
    def identify(data: bytes, path: str) -> ImageInfo | None
        Return ImageInfo if `data` is this format, else None. Must be fast and
        never raise on malformed input (catch and return None).
    def anchors(data: bytes, info: ImageInfo) -> list[Anchor]
        Trust anchors carried by this image (embedded public keys). Images that
        only carry signatures (no keys) return [] and report sig_algs in info.

Register modules in FORMATS below. `identify_all` tries each in order.
"""
from __future__ import annotations

from ..model import Anchor, ImageInfo

FORMATS: list = []  # populated by _register()


def _register() -> None:
    import importlib

    for name in ("fit", "ubootkeys", "mcuboot", "espidf", "uimage", "fwtool"):
        try:
            FORMATS.append(importlib.import_module(f"{__name__}.{name}"))
        except ImportError:
            pass


def identify_all(data: bytes, path: str = "") -> list[tuple[object, ImageInfo]]:
    out = []
    for mod in FORMATS:
        try:
            info = mod.identify(data, path)
        except Exception:  # parsers must not take down the run
            info = None
        if info is not None:
            out.append((mod, info))
    return out


def anchors_all(data: bytes, path: str = "") -> tuple[list[ImageInfo], list[Anchor]]:
    infos, anchors = [], []
    for mod, info in identify_all(data, path):
        infos.append(info)
        try:
            anchors.extend(mod.anchors(data, info))
        except Exception as e:
            info.details["anchor_error"] = repr(e)
    return infos, anchors


_register()
