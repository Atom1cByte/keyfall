"""`keyfall firmware <image>`: unpack, identify, find anchors, classify."""
from __future__ import annotations

import hashlib
import re
import tempfile
from pathlib import Path

from . import formats
from .anchors.fs import scan_tree
from .anchors.rawpoints import find_ec_points
from .classify import classify
from .model import Anchor, FirmwareReport
from .unpack import unpack

MAX_BLOB = 256 * 1024**2
MAX_RAW_SCAN = 32 * 1024**2


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _looks_text(data: bytes) -> bool:
    head = data[:4096]
    return b"\x00" not in head and sum(32 <= b < 127 or b in (9, 10, 13) for b in head) > 0.95 * max(1, len(head))


def analyze(image: Path, raw_scan: bool = True, workdir: Path | None = None) -> FirmwareReport:
    image = Path(image)
    report = FirmwareReport(image_sha256=_sha256_file(image), image_name=image.name)
    with tempfile.TemporaryDirectory(prefix="keyfall-") as tmp:
        wd = Path(workdir) if workdir else Path(tmp)
        blobs, warnings = unpack(image, wd)
        report.warnings.extend(warnings)
        anchors: list[Anchor] = []
        # Containers (tar, gzip, squashfs...) were unpacked; their members are scanned instead.
        containers = {b.parent for b in blobs if b.path}
        for blob in blobs:
            if blob.size > MAX_BLOB:
                report.warnings.append(f"skipped {blob.path or image.name}: {blob.size} bytes")
                continue
            data = blob.data_path.read_bytes()
            label = blob.path or image.name
            infos, found = formats.anchors_all(data, blob.path)
            for info in infos:
                info.path = blob.path
            for a in found:
                a.location = f"{label}:{a.location}" if a.location else label
            report.images.extend(infos)
            anchors.extend(found)
            if raw_scan and not infos and blob.path not in containers and blob.size <= MAX_RAW_SCAN and not _looks_text(data):
                anchors.extend(find_ec_points(data, location_prefix=f"{label}:"))
        if blobs and any(b.container for b in blobs):
            anchors.extend(a for a in scan_tree(wd) if a.location not in containers)
    # dedupe: same key at the same place found by two detectors
    seen, unique = set(), []
    for a in anchors:
        k = (a.key_sha256 or a.location, a.purpose, a.source)
        if k not in seen:
            seen.add(k)
            unique.append(a)
    # raw-point hits that duplicate a key already identified with a purpose add nothing
    known = {a.key_sha256 for a in unique if a.source not in ("raw-ec-point", "der-spki") and a.key_sha256}
    report.anchors = [a for a in unique if not (a.source in ("raw-ec-point", "der-spki") and a.key_sha256 in known)]
    # Unpacked members live under numbered work directories ("2/etc/x"); report them as in-image paths ("/etc/x").
    for a in report.anchors:
        a.location = _display_path(a.location)
    for i in report.images:
        i.path = _display_path(i.path)
    return classify(report)


_WORKDIR_PREFIX = re.compile(r"^\d+/")


def _display_path(path: str | None) -> str | None:
    return _WORKDIR_PREFIX.sub("/", path) if path else path
