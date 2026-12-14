"""FIT, control DTB, FDT helpers, and uImage tests."""
from __future__ import annotations

import struct

from keyfall import keys
from keyfall.formats import dtb, fit, ubootkeys, uimage
from tests.fixtures import fdtgen


def test_fdt_round_trip():
    blob = fdtgen.build_unsigned_fit()
    root = dtb.parse_fdt(blob)
    assert root.get("/images") is not None
    assert root.get("/configurations/conf-1") is not None
    k = root.get("/images/kernel")
    assert k is not None
    assert k.prop_str("type") == "kernel"
    assert k.prop_str("arch") == "arm"


def test_identify_signed_fit():
    blob = fdtgen.build_signed_fit()
    info = fit.identify(blob, "test.fit")
    assert info is not None
    assert info.format == "u-boot-fit"
    assert info.signed is True
    assert "rsa-2048" in info.sig_algs
    cfgs = info.details["configurations"]
    assert any(c["name"] == "conf-1" and c["signed"] for c in cfgs)
    assert any(c["default_signed"] for c in cfgs)


def test_identify_unsigned_fit():
    blob = fdtgen.build_unsigned_fit()
    info = fit.identify(blob)
    assert info is not None
    assert info.signed is False
    assert info.sig_algs == []


def test_sig_alg_mapping():
    assert fit.sig_alg_from_algo("sha256,rsa2048") == "rsa-2048"
    assert fit.sig_alg_from_algo("sha256,rsa4096") == "rsa-4096"
    assert fit.sig_alg_from_algo("sha256,ecdsa256") == "ecdsa-p256"
    assert fit.sig_alg_from_algo("sha384,ecdsa384") == "ecdsa-p384"


def test_control_dtb_anchors():
    blob, rsa_priv, ec_priv = fdtgen.build_control_dtb()
    info = ubootkeys.identify(blob)
    assert info is not None
    assert info.format == "u-boot-control-dtb"
    assert info.details["dtb_offset"] == 0

    anchors = ubootkeys.anchors(blob, info)
    assert len(anchors) == 2
    by_subj = {a.subject: a for a in anchors}
    assert by_subj["dev"].alg == "rsa-2048"
    assert by_subj["ec"].alg == "ecdsa-p256"
    rsa_pub = rsa_priv.public_key()
    ec_pub = ec_priv.public_key()
    assert by_subj["dev"].key_sha256 == keys.spki_sha256(rsa_pub)
    assert by_subj["ec"].key_sha256 == keys.spki_sha256(ec_pub)
    assert any("required=" in n for n in by_subj["dev"].notes)


def test_embedded_control_dtb():
    blob, rsa_priv, ec_priv, off = fdtgen.build_embedded_control_blob()
    offs = dtb.find_fdts(blob)
    assert off in offs
    info = ubootkeys.identify(blob)
    assert info is not None
    assert info.details["dtb_offset"] == off


def test_malformed_identify_none():
    blob = fdtgen.build_unsigned_fit()
    assert fit.identify(blob[:20]) is None
    assert fit.identify(b"\xd0\x0d\xfe\xed" + b"\x00" * 60) is None
    bad = bytearray(blob)
    struct.pack_into(">I", bad, 4, len(bad) + 0x1000)
    assert fit.identify(bytes(bad)) is None
    assert fit.identify(b"\x00" * 64) is None


def test_uimage_header():
    payload = b"x" * 128
    header = bytearray(64)
    struct.pack_into(">IIIIIII", header, 0, 0x27051956, 0, 12345, len(payload), 0x8000, 0x8000, 0)
    struct.pack_into("BBBB", header, 28, 1, 2, 3, 4)
    struct.pack_into("32s", header, 32, b"kernel.img")
    data = bytes(header) + payload

    info = uimage.identify(data)
    assert info is not None
    assert info.format == "uimage"
    assert info.signed is False
    assert info.details["name"] == "kernel.img"
    assert info.details["arch"] == 2
    assert uimage.anchors(data, info) == []


def test_fit_anchors_empty():
    blob = fdtgen.build_signed_fit()
    info = fit.identify(blob)
    assert fit.anchors(blob, info) == []

def test_uimage_header_layout_matches_real_openwrt_header():
    """Regression: name was read from offset 28 (dcrc skipped), giving '\x05\x05\x02\x03MIPS OpenWrt...'."""
    import struct
    import zlib
    from keyfall.formats import uimage
    hdr = bytearray(struct.pack(">IIIIIII", 0x27051956, 0, 1760891865, 4, 0x80060000, 0x80060000, 0)
                    + bytes([5, 5, 2, 3]) + b"MIPS OpenWrt Linux-6.6.110".ljust(32, b"\0"))
    struct.pack_into(">I", hdr, 4, zlib.crc32(bytes(hdr)))
    info = uimage.identify(bytes(hdr) + b"\0" * 4)
    assert info.details["name"] == "MIPS OpenWrt Linux-6.6.110"
    assert (info.details["os"], info.details["arch"], info.details["type"], info.details["comp"]) == (5, 5, 2, 3)
