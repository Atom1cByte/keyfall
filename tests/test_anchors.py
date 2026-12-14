"""Filesystem and raw-binary anchor detector tests."""
from __future__ import annotations

import base64
import os
import time
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from keyfall import keys
from keyfall.anchors import fs, rawpoints
from keyfall.model import validate_anchor


def _cert(key, cn: str) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )


def _write(path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def test_scan_tree_finds_all_key_types(tmp_path):
    root = tmp_path / "image"

    # Self-signed server certificate.
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server = _cert(rsa_key, "server.local")
    _write(root / "etc/ssl/server.pem", server.public_bytes(serialization.Encoding.PEM))

    # 25-certificate CA bundle -> one collapsed anchor.
    bundle = b"".join(
        _cert(ec.generate_private_key(ec.SECP256R1()), f"ca-{i}").public_bytes(
            serialization.Encoding.PEM
        )
        for i in range(25)
    )
    _write(root / "etc/ssl/certs/ca-certificates.crt", bundle)

    # OpenSSH host key.
    host_pub = ed25519.Ed25519PrivateKey.generate().public_key()
    ssh_line = host_pub.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    _write(root / "etc/ssh/ssh_host_ed25519_key.pub", ssh_line + b" root@device\n")

    # OpenWrt usign key: comment + base64(b"Ed" + 8 bytes + raw Ed25519 key).
    usign_pub = ed25519.Ed25519PrivateKey.generate().public_key()
    raw = usign_pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    blob = b"Ed" + os.urandom(8) + raw
    assert len(blob) == 42
    _write(
        root / "etc/opkg/keys/b5043e70f9a75cde",
        b"untrusted comment: firmware signing key\n" + base64.b64encode(blob) + b"\n",
    )

    # Private key: must be reported but never parsed.
    private_pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    _write(root / "etc/ipsec.d/private/key.pem", private_pem)

    # Junk binary: nothing should be found here.
    _write(root / "bin/junk.bin", bytes(range(256)) * 16)

    # DER certificate in firmware.
    der_cert = _cert(ec.generate_private_key(ec.SECP256R1()), "firmware")
    _write(root / "firmware/update.der", der_cert.public_bytes(serialization.Encoding.DER))

    anchors = fs.scan_tree(root)
    assert all(validate_anchor(a) == [] for a in anchors)

    def at(location: str):
        return [a for a in anchors if a.location == location]

    server_hits = at("etc/ssl/server.pem")
    assert len(server_hits) == 1
    s = server_hits[0]
    assert s.purpose == "tls-server"
    assert s.alg == "rsa-2048"
    assert s.source == "pem-cert"
    assert s.key_sha256 == keys.spki_sha256(rsa_key.public_key())
    assert "self-signed" in s.notes
    assert any(n.startswith("expires ") for n in s.notes)

    bundle_hits = at("etc/ssl/certs/ca-certificates.crt")
    assert len(bundle_hits) == 1
    b = bundle_hits[0]
    assert b.purpose == "ca-bundle"
    assert b.source == "pem-cert"
    assert b.subject == "25 certificates"
    assert b.alg == "ecdsa-p256"
    assert b.notes == ["ecdsa-p256: 25", "contains 25 root(s) on NSA-flagged curves"]

    ssh_hits = at("etc/ssh/ssh_host_ed25519_key.pub")
    assert len(ssh_hits) == 1
    assert ssh_hits[0].purpose == "admin-login"
    assert ssh_hits[0].alg == "ed25519"
    assert ssh_hits[0].source == "ssh-pubkey"
    assert ssh_hits[0].subject == "root@device"
    assert ssh_hits[0].key_sha256 == keys.spki_sha256(host_pub)

    usign_hits = at("etc/opkg/keys/b5043e70f9a75cde")
    assert len(usign_hits) == 1
    u = usign_hits[0]
    assert u.purpose == "package-signing"
    assert u.alg == "ed25519"
    assert u.source == "usign"
    assert u.subject == "firmware signing key"
    assert u.key_sha256 == keys.spki_sha256(usign_pub)

    priv_hits = at("etc/ipsec.d/private/key.pem")
    assert len(priv_hits) == 1
    p = priv_hits[0]
    assert p.purpose == "tunnel"
    assert p.alg == "unknown"
    assert p.source == "private-key-present"
    assert p.notes == ["private key material shipped in image"]
    assert p.key_sha256 == ""

    assert at("bin/junk.bin") == []

    der_hits = at("firmware/update.der")
    assert len(der_hits) == 1
    assert der_hits[0].purpose == "update"
    assert der_hits[0].source == "der-cert"
    assert der_hits[0].alg == "ecdsa-p256"
    assert der_hits[0].key_sha256 == keys.spki_sha256(der_cert.public_key())

    assert all(a.storage == "filesystem" and a.rekeyable == "yes" for a in anchors)


@pytest.mark.parametrize(
    "path,expected",
    [
        ("etc/opkg/keys/abc", "package-signing"),
        ("etc/apk/keys/abc.pub", "package-signing"),
        ("usr/share/usign/foo", "package-signing"),
        ("etc/pkg/keys/foo", "package-signing"),
        ("etc/ssh/ssh_host_rsa_key.pub", "admin-login"),
        ("root/.ssh/authorized_keys", "admin-login"),
        ("etc/ipsec.d/cert.pem", "tunnel"),
        ("etc/openvpn/keys/ca.crt", "tunnel"),
        ("etc/wireguard/public.key", "tunnel"),
        ("etc/saml/idp.pem", "sso"),
        ("firmware/update.der", "update"),
        ("etc/ssl/certs/ca-certificates.crt", "ca-bundle"),
        ("etc/ssl/server.pem", "tls-server"),
        ("etc/nginx/server.crt", "tls-server"),
        ("bin/random.bin", "unknown"),
    ],
)
def test_guess_purpose(path, expected):
    assert fs.guess_purpose(path) == expected


def test_generator_satisfies_curve_equation():
    for curve, p, b in (
        (ec.SECP256R1(), rawpoints.P256_P, rawpoints.P256_B),
        (ec.SECP384R1(), rawpoints.P384_P, rawpoints.P384_B),
    ):
        g = ec.derive_private_key(1, curve).public_key().public_numbers()
        assert rawpoints._on_curve(g.x, g.y, p, b)
        assert not rawpoints._on_curve(g.x + 1, g.y, p, b)


def test_raw_ec_points_with_offsets():
    data = bytearray(os.urandom(8192))

    k256 = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    p256 = b"\x04" + k256.x.to_bytes(32, "big") + k256.y.to_bytes(32, "big")
    data[1000 : 1000 + len(p256)] = p256

    k384 = ec.generate_private_key(ec.SECP384R1()).public_key().public_numbers()
    p384 = b"\x04" + k384.x.to_bytes(48, "big") + k384.y.to_bytes(48, "big")
    data[5000 : 5000 + len(p384)] = p384

    anchors = rawpoints.find_ec_points(bytes(data))
    assert all(validate_anchor(a) == [] for a in anchors)

    hit256 = [a for a in anchors if a.location == "offset:0x3e8"]
    assert len(hit256) == 1
    assert hit256[0].alg == "ecdsa-p256"
    assert hit256[0].source == "raw-ec-point"
    assert hit256[0].key_sha256 == keys.spki_sha256(
        ec.EllipticCurvePublicNumbers(k256.x, k256.y, ec.SECP256R1()).public_key()
    )
    assert hit256[0].notes == ["raw point found in binary; purpose unknown"]

    hit384 = [a for a in anchors if a.location == "offset:0x1388"]
    assert len(hit384) == 1
    assert hit384[0].alg == "ecdsa-p384"
    assert hit384[0].key_sha256 == keys.spki_sha256(
        ec.EllipticCurvePublicNumbers(k384.x, k384.y, ec.SECP384R1()).public_key()
    )


def test_generator_and_double_are_skipped():
    data = bytearray(os.urandom(4096))
    for offset, scalar in ((64, 1), (200, 2)):
        g = (
            ec.derive_private_key(scalar, ec.SECP256R1())
            .public_key()
            .public_numbers()
        )
        point = b"\x04" + g.x.to_bytes(32, "big") + g.y.to_bytes(32, "big")
        data[offset : offset + len(point)] = point

    anchors = rawpoints.find_ec_points(bytes(data))
    assert not any(a.location in ("offset:0x40", "offset:0xc8") for a in anchors)


def test_der_spki_rsa_found():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    data = bytearray(os.urandom(1024))
    data[300 : 300 + len(der)] = der

    anchors = rawpoints.find_ec_points(bytes(data), "fw-")
    hits = [a for a in anchors if a.source == "der-spki"]
    assert len(hits) == 1
    assert hits[0].location == "fw-offset:0x12c"
    assert hits[0].alg == "rsa-2048"
    assert hits[0].key_sha256 == keys.spki_sha256(key.public_key())


def test_4mib_random_bytes_fast_and_clean():
    data = os.urandom(4 * 1024 * 1024)
    start = time.perf_counter()
    anchors = rawpoints.find_ec_points(data)
    elapsed = time.perf_counter() - start
    assert anchors == []
    assert elapsed < 5.0


def test_bare_private_key_marker_in_library_is_not_a_finding(tmp_path):
    from keyfall.anchors.fs import scan_tree
    lib = tmp_path / "usr" / "lib" / "libcrypto.so.3"
    lib.parent.mkdir(parents=True)
    lib.write_bytes(b"\x7fELF\x00\x00-----BEGIN PRIVATE KEY-----\x00-----END PRIVATE KEY-----\x00%s\x00")
    assert [a for a in scan_tree(tmp_path) if a.source == "private-key-present"] == []


def test_purpose_rules_are_not_loose():
    from keyfall.anchors.fs import guess_purpose
    assert guess_purpose("etc/quota.pem") != "update"
    assert guess_purpose("lib/ota/key.pem") == "update"
    assert guess_purpose("etc/vpn/server.crt") == "tunnel"


def test_directory_of_der_root_cas_collapses_to_one_bundle(tmp_path):
    """Regression (MikroTik /nova/etc/ca/*.der): 100+ root CAs were reported as unknown-purpose anchors."""
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from keyfall.anchors.fs import scan_tree
    d = tmp_path / "nova" / "etc" / "trust"
    d.mkdir(parents=True)
    now = dt.datetime.now(dt.timezone.utc)
    for i in range(25):
        k = ec.generate_private_key(ec.SECP384R1())
        n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Root {i}")])
        cert = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(i + 1)
                .not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(k, hashes.SHA256()))
        (d / f"root{i}.der").write_bytes(cert.public_bytes(serialization.Encoding.DER))
    anchors = scan_tree(tmp_path)
    assert len(anchors) == 1
    assert anchors[0].purpose == "ca-bundle" and anchors[0].subject == "25 certificates"


def _p256_point_bytes():
    from cryptography.hazmat.primitives.asymmetric import ec
    n = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    return b"\x04" + n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")


def test_point_tables_and_crypto_libs_are_not_keys():
    """Regression (corpus: libmbedcrypto.so had 12 'P-256 anchors' = precomputed comb table)."""
    import os
    from keyfall.anchors.rawpoints import find_ec_points
    table = b"".join(_p256_point_bytes() + os.urandom(16) for _ in range(8))
    blob = os.urandom(5000) + table + os.urandom(5000)
    assert find_ec_points(blob, "usr/lib/libfoo.so:") == []
    single = os.urandom(5000) + _p256_point_bytes() + os.urandom(5000)
    assert len(find_ec_points(single, "usr/bin/updater:")) == 1
    assert find_ec_points(single, "usr/lib/libmbedcrypto.so.3.6.7:") == []


def test_packed_pem_markers_in_tool_binary_are_not_a_private_key(tmp_path):
    """Regression (corpus: Ubiquiti airMAX /bin/dropbearconvert)."""
    from keyfall.anchors.fs import scan_tree
    b = tmp_path / "bin" / "dropbearconvert"
    b.parent.mkdir()
    b.write_bytes(b"\x7fELF\0-----BEGIN RSA PRIVATE KEY-----\n\0\0\0\0-----BEGIN DSA PRIVATE KEY-----\n\0"
                  b"-----BEGIN EC PRIVATE KEY-----\n\0-----BEGIN OPENSSH PRIVATE KEY-----\n\0Proc-Type\0ENCRYPTED\n"
                  b"DES-EDE3-CBC,\0%2x\0Error: %s\nNegative ASN.1 length\0-----END RSA PRIVATE KEY-----\0")
    assert [a for a in scan_tree(tmp_path) if a.source == "private-key-present"] == []
