"""Find public keys and certificates in an unpacked filesystem tree.

Only public material is loaded.  Private keys are reported as a finding, never
parsed or copied into an Anchor.
"""
from __future__ import annotations

import base64
import warnings
import os
import pathlib
import re
from collections import Counter

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from .. import keys
from ..model import WEAK_CURVES, Anchor

MAX_FILE_SIZE = 64 * 1024 * 1024
MAX_TEXT_SIZE = 1024 * 1024
BUNDLE_THRESHOLD = 20
DER_SUFFIXES = (".der", ".crt", ".cer")

SSH_PREFIXES = (
    "ssh-ed25519 ",
    "ssh-rsa ",
    "ecdsa-sha2-nistp256 ",
    "ecdsa-sha2-nistp384 ",
    "ecdsa-sha2-nistp521 ",
)

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", re.DOTALL
)


_B64_RE = re.compile(r"[^A-Za-z0-9+/=]")
_OTA_RE = re.compile(r"(^|[/_.-])ota([/_.-]|$)")


def guess_purpose(relpath: str) -> str:
    """Guess what a key is for from its path (lowercase substring rules)."""
    s = "/" + relpath.lower().lstrip("/")
    if "opkg/keys" in s or "usign" in s or "apk/keys" in s or ("/keys/" in s and "pkg" in s):
        return "package-signing"
    if any(k in s for k in ("ssh_host", "authorized_keys", "dropbear", "_host_key")):
        return "admin-login"
    if any(k in s for k in ("ipsec", "strongswan", "openvpn", "wireguard", "/vpn")):
        return "tunnel"
    if any(k in s for k in ("saml", "sso", "oauth", "idp")):
        return "sso"
    if any(k in s for k in ("update", "upgrade", "firmware", "fwupd")) or _OTA_RE.search(s):
        return "update"
    if any(k in s for k in ("ca-certificates", "ca-bundle", "cacert", "/certs/ca")):
        return "ca-bundle"
    if any(
        k in s
        for k in ("ssl", "https", "nginx", "lighttpd", "uhttpd", "server.pem", "server.crt")
    ):
        return "tls-server"
    return "unknown"


def _key_anchor(
    pub,
    relpath: str,
    source: str,
    subject: str = "",
    purpose: str | None = None,
) -> Anchor:
    return Anchor(
        purpose=purpose if purpose is not None else guess_purpose(relpath),
        alg=keys.alg_of(pub),
        key_sha256=keys.spki_sha256(pub),
        location=relpath,
        source=source,
        subject=subject,
        storage="filesystem",
        rekeyable="yes",
    )


def _pem_body_is_der(body: str) -> bool:
    """True only for a real PEM body: strict base64 lines decoding to a DER SEQUENCE of >= 64 bytes.

    Binaries such as dropbearconvert/openssl contain several PEM markers packed together as
    format strings; their letters must not pass as key material.
    """
    lines = [ln.strip() for ln in body.splitlines() if ln.strip() and ":" not in ln]
    if not lines or any(not re.fullmatch(r"[A-Za-z0-9+/=]+", ln) for ln in lines):
        return False
    try:
        der = base64.b64decode("".join(lines), validate=True)
    except Exception:
        return False
    return len(der) >= 64 and der[0] == 0x30


def _is_ca(cert) -> bool:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except Exception:
        return False


def _cert_anchor(cert, relpath: str, source: str) -> Anchor:
    notes: list[str] = []
    if cert.issuer == cert.subject:
        notes.append("self-signed")
    notes.append(f"expires {cert.not_valid_after_utc.date()}")
    pub = cert.public_key()
    purpose = guess_purpose(relpath)
    if purpose in ("unknown", "tls-server") and cert.issuer == cert.subject and _is_ca(cert):
        purpose = "ca-bundle"  # a self-signed CA certificate is a trust-store entry
    return Anchor(
        purpose=purpose,
        alg=keys.alg_of(pub),
        key_sha256=keys.spki_sha256(pub),
        location=relpath,
        source=source,
        subject=cert.subject.rfc4514_string(),
        storage="filesystem",
        rekeyable="yes",
        notes=notes,
    )


def _bundle_anchor(cert_anchors: list[Anchor], relpath: str) -> Anchor:
    counts = Counter(a.alg for a in cert_anchors)
    return Anchor(
        purpose="ca-bundle",
        alg=counts.most_common(1)[0][0],
        key_sha256="",
        location=relpath,
        source="pem-cert",
        subject=f"{len(cert_anchors)} certificates",
        storage="filesystem",
        rekeyable="yes",
        notes=[f"{alg}: {count}" for alg, count in sorted(counts.items())]
        + ([f"contains {flagged} root(s) on NSA-flagged curves"] if (flagged := sum(
            n for alg, n in counts.items() if alg in WEAK_CURVES)) else []),
    )


def _scan_file(data: bytes, relpath: str) -> list[Anchor]:
    out: list[Anchor] = []

    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")
    low = relpath.lower()

    # (e) Private key material: report it, never load or store the key itself.
    # Require a complete PEM block with a real body: crypto libraries contain the bare
    # "-----BEGIN PRIVATE KEY-----" marker as a format string, which must not count.
    if b"PRIVATE KEY-----" in data:
        for m in _PEM_BLOCK_RE.finditer(text):
            if m.group(1).endswith("PRIVATE KEY") and _pem_body_is_der(m.group(2)):
                out.append(
                    Anchor(
                        purpose=guess_purpose(relpath),
                        alg="unknown",
                        location=relpath,
                        source="private-key-present",
                        storage="filesystem",
                        rekeyable="yes",
                        notes=["private key material shipped in image"],
                    )
                )
                break

    # (a) PEM blocks.
    saw_pem_cert = False
    cert_anchors: list[Anchor] = []
    for match in _PEM_BLOCK_RE.finditer(text):
        label, body = match.group(1), match.group(2)
        block = match.group(0).encode("utf-8")
        if label == "CERTIFICATE":
            try:
                with warnings.catch_warnings():  # vendor certs are often non-RFC5280; we only read keys
                    warnings.simplefilter("ignore")
                    cert = x509.load_pem_x509_certificate(block)
            except Exception:
                continue
            saw_pem_cert = True
            cert_anchors.append(_cert_anchor(cert, relpath, "pem-cert"))
        elif label in ("PUBLIC KEY", "RSA PUBLIC KEY"):
            try:
                pub = serialization.load_pem_public_key(block)
            except Exception:
                continue
            out.append(_key_anchor(pub, relpath, "pem-pubkey"))

    if len(cert_anchors) > BUNDLE_THRESHOLD:
        out.append(_bundle_anchor(cert_anchors, relpath))
    else:
        out.extend(cert_anchors)

    # (b) DER certificates: only for certificate-looking suffixes with no PEM cert.
    if not saw_pem_cert and low.endswith(DER_SUFFIXES):
        try:
            cert = x509.load_der_x509_certificate(data)
        except Exception:
            pass
        else:
            out.append(_cert_anchor(cert, relpath, "der-cert"))

    # (c) OpenSSH public keys (small text files only).
    if len(data) <= MAX_TEXT_SIZE:
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith(SSH_PREFIXES):
                continue
            try:
                pub = serialization.load_ssh_public_key(line.encode("utf-8"))
            except Exception:
                continue
            parts = line.split(None, 2)
            comment = parts[2] if len(parts) > 2 else ""
            out.append(_key_anchor(pub, relpath, "ssh-pubkey", comment))

    # (d) OpenWrt usign / OpenBSD signify public keys.
    lines = text[:4096].splitlines()
    if len(lines) >= 2 and lines[0].startswith("untrusted comment:"):
        try:
            blob = base64.b64decode(lines[1].strip(), validate=True)
            if len(blob) == 42 and blob[:2] == b"Ed":
                pub = ed25519.Ed25519PublicKey.from_public_bytes(blob[10:42])
                subject = lines[0][len("untrusted comment:") :].strip()
                out.append(_key_anchor(pub, relpath, "usign", subject, "package-signing"))
        except Exception:
            pass

    return out


def scan_tree(root: pathlib.Path) -> list[Anchor]:
    """Walk *root* and collect anchors for all keys/certificates found there."""
    root = pathlib.Path(root)
    out: list[Anchor] = []
    for dirpath, dirnames, filenames in os.walk(root):
        # os.walk does not follow directory symlinks by default; be explicit.
        dirnames[:] = [
            d for d in dirnames if not (pathlib.Path(dirpath) / d).is_symlink()
        ]
        for name in filenames:
            path = pathlib.Path(dirpath) / name
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                if path.stat().st_size > MAX_FILE_SIZE:
                    continue
                relpath = path.relative_to(root).as_posix()
                out.extend(_scan_file(path.read_bytes(), relpath))
            except Exception:
                continue
    return _collapse_ca_dirs(out)


def _collapse_ca_dirs(anchors: list[Anchor]) -> list[Anchor]:
    """A directory of >BUNDLE_THRESHOLD individual CA certificates is one trust store, not N anchors."""
    by_dir: dict[str, list[Anchor]] = {}
    for a in anchors:
        if a.purpose == "ca-bundle" and a.source in ("pem-cert", "der-cert") and a.key_sha256:
            by_dir.setdefault(a.location.rsplit("/", 1)[0], []).append(a)
    collapse = {d for d, group in by_dir.items() if len(group) > BUNDLE_THRESHOLD}
    if not collapse:
        return anchors
    out = [a for a in anchors if not (a.key_sha256 and a.purpose == "ca-bundle"
                                      and a.location.rsplit("/", 1)[0] in collapse)]
    for d in sorted(collapse):
        out.append(_bundle_anchor(by_dir[d], d + "/"))
    return out
