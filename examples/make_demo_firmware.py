"""Build demo firmware images signed with the vendors' own tools (esptool/espsecure, imgtool).

    python examples/make_demo_firmware.py out/demo

Needs the dev extras: pip install -e ".[dev]"
"""
from __future__ import annotations

import base64
import io
import os
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from esptool.bin_image import ESP32C2FirmwareImage, ESP32C6FirmwareImage, ESP32S3FirmwareImage, ImageSegment

PY = sys.executable


def app_desc(version: str, project: str) -> bytes:
    b = bytearray(256)
    struct.pack_into("<I", b, 0, 0xABCD5432)
    b[8:8 + len(version) + 1] = version.encode() + b"\0"
    b[40:40 + len(project) + 1] = project.encode() + b"\0"
    return bytes(b)


def esp_image(cls, version: str, project: str) -> bytes:
    img = cls(append_digest=False)
    img.flash_mode, img.flash_size_freq, img.entrypoint = 2, 0x1F, 0x40380000
    seg = ImageSegment(0x3C000020, app_desc(version, project) + os.urandom(512))
    seg.name = ".flash.rodata"  # some esptool image classes read segment.name when saving
    img.segments = [seg]
    return img.save(None)


def esp_sign(out: Path, name: str, raw: bytes, scheme: str) -> Path:
    src, key, signed = out / f"{name}.unsigned.bin", out / f"{name}.key.pem", out / f"{name}.bin"
    src.write_bytes(raw)
    subprocess.run([PY, "-m", "espsecure", "generate-signing-key", "--version", "2", "--scheme", scheme, str(key)],
                   check=True, capture_output=True)
    subprocess.run([PY, "-m", "espsecure", "sign-data", "-v", "2", "-k", str(key), "-o", str(signed), str(src)],
                   check=True, capture_output=True)
    src.unlink()
    key.unlink()  # demo keys are thrown away
    return signed


def openwrt_like(out: Path) -> Path:
    """A rootfs tarball shaped like an OpenWrt sysupgrade: usign feed key, SSH host key, web TLS cert."""
    usign_pub = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    usign = b"untrusted comment: demo feed signing key\n" + base64.b64encode(b"Ed" + os.urandom(8) + usign_pub) + b"\n"
    ssh = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) + b" root@demo-router\n"
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    import datetime as dt
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "demo-router")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=3650)).sign(k, hashes.SHA256()))
    files = {
        "etc/opkg/keys/4f6a2b1c9d8e7f60": usign,
        "etc/dropbear/dropbear_ed25519_host_key.pub": ssh,
        "etc/uhttpd.crt": cert.public_bytes(serialization.Encoding.PEM),
        "etc/openwrt_release": b"DISTRIB_ID='DemoWrt'\nDISTRIB_RELEASE='24.10.1'\n",
    }
    path = out / "demowrt-24.10.1-sysupgrade.tar.gz"
    with tarfile.open(path, "w:gz") as tf:
        for n, data in files.items():
            ti = tarfile.TarInfo(n)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return path


def main() -> None:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "out/demo")
    out.mkdir(parents=True, exist_ok=True)
    made = [
        esp_sign(out, "smartplug-esp32c2-v3.1.0", esp_image(ESP32C2FirmwareImage, "3.1.0", "smartplug"), "ecdsa256"),
        esp_sign(out, "thermostat-esp32c6-v2.4.0", esp_image(ESP32C6FirmwareImage, "2.4.0", "thermostat"), "ecdsa256"),
        esp_sign(out, "camera-esp32s3-v1.9.2", esp_image(ESP32S3FirmwareImage, "1.9.2", "camera"), "rsa3072"),
        openwrt_like(out),
    ]
    for p in made:
        print(p)


if __name__ == "__main__":
    main()
