"""Thin, unauthenticated device fingerprinting.

Only read-only probes are performed: an SSH banner read (nothing is ever sent),
a TLS certificate handshake, and one ``GET /`` per HTTP(S) port. Every network
step has a timeout and all errors are swallowed into the result, so a probe
against a dead port never raises. No credentials, no POSTs, no other ports.
"""
from __future__ import annotations

import hashlib
import html
import http.client
import ipaddress
import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from cryptography import x509

DEFAULT_PORTS: dict[str, list[int]] = {
    "ssh": [22],
    "http": [80],
    "https": [443, 8443],
}

_USER_AGENT = "keyfall/0.1 (+fingerprint)"
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title\s*>", re.IGNORECASE | re.DOTALL)
_MAX_BODY = 256 * 1024


def _unverified_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _ssh_banner(host: str, port: int, timeout: float) -> str | None:
    """Read the first line (max 255 bytes) of a banner, without sending data."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            data = bytearray()
            while len(data) < 255:
                chunk = sock.recv(255 - len(data))
                if not chunk:
                    break
                data.extend(chunk)
                if b"\n" in chunk:
                    break
            line = bytes(data).split(b"\n", 1)[0].rstrip(b"\r\n")
            return line.decode("ascii", errors="replace") or None
    except Exception:  # network errors must not abort the probe
        return None


def _tls_cert(host: str, port: int, timeout: float) -> dict | None:
    """Fetch and parse the peer certificate; return None on any failure."""
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        with _unverified_context().wrap_socket(raw, server_hostname=host) as sock:
            sock.settimeout(timeout)
            der = sock.getpeercert(binary_form=True)
        if not der:
            return None
        cert = x509.load_der_x509_certificate(der)
        try:
            san = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            san = []
        return {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "san": list(san),
            "sha256": hashlib.sha256(der).hexdigest(),
        }
    except Exception:
        return None


def _title(body: str) -> str | None:
    m = _TITLE_RE.search(body)
    if not m:
        return None
    text = html.unescape(re.sub(r"<[^>]+>", "", m.group(1)))
    text = " ".join(text.split())[:200]
    return text or None


def _http_get(
    host: str,
    port: int,
    tls: bool = False,
    timeout: float = 3.0,
    path: str = "/",
) -> dict:
    """One ``GET /`` (plus at most 2 same-host redirects), returning a result dict.

    Redirects are followed only to the same host and only on the already
    probed port/scheme; a redirect elsewhere is recorded in ``location`` and
    not followed. ``favicon_mmh3`` is reserved for a future favicon probe and
    is always None for now.
    """
    result: dict = {
        "status": None,
        "server": None,
        "title": None,
        "favicon_mmh3": None,
        "location": None,
    }
    last_location = None
    for _ in range(3):  # initial request + at most two redirects
        conn = None
        try:
            if tls:
                conn = http.client.HTTPSConnection(
                    host, port, timeout=timeout, context=_unverified_context()
                )
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.request("GET", path, headers={"User-Agent": _USER_AGENT})
            resp = conn.getresponse()
            result["status"] = resp.status
            result["server"] = resp.getheader("Server")
            charset = resp.headers.get_content_charset() or "utf-8"
            result["title"] = _title(resp.read(_MAX_BODY).decode(charset, errors="replace"))
            location = resp.getheader("Location")
            if location:
                last_location = location
            if resp.status in (301, 302, 303, 307, 308) and location:
                target = urlsplit(location)
                if target.netloc and (target.hostname or "").lower() != host.lower():
                    break  # never follow a redirect to another host
                path = target.path or "/"
                if target.query:
                    path += "?" + target.query
                continue
            break
        except Exception:  # timeouts, TLS errors, bad headers, ...
            break
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    result["location"] = last_location
    return result


def probe(
    host: str,
    timeout: float = 3.0,
    ports: dict[str, list[int]] | None = None,
) -> dict:
    """Fingerprint one host. Port groups may be overridden for local tests."""
    groups = ports if ports is not None else DEFAULT_PORTS
    result: dict = {"host": host, "ssh_banner": None, "tls": {}, "http": {}}

    for port in groups.get("ssh", []):
        banner = _ssh_banner(host, int(port), timeout)
        if banner:
            result["ssh_banner"] = banner
            break

    for port in groups.get("https", []):
        port = int(port)
        cert = _tls_cert(host, port, timeout)
        if cert is not None:
            result["tls"][port] = cert
        result["http"][port] = _http_get(host, port, tls=True, timeout=timeout)

    for port in groups.get("http", []):
        port = int(port)
        result["http"][port] = _http_get(host, port, tls=False, timeout=timeout)

    return result


def probe_many(
    hosts,
    concurrency: int = 32,
    *,
    timeout: float = 3.0,
    ports: dict[str, list[int]] | None = None,
) -> list[dict]:
    """Probe hosts in parallel; results keep the order of the input iterable."""
    hosts = list(hosts)
    if not hosts:
        return []
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        return list(
            pool.map(lambda h: probe(h, timeout=timeout, ports=ports), hosts)
        )


def _private_ok(address: ipaddress._BaseAddress, allow_public: bool) -> bool:
    if allow_public or address.is_private:
        return True
    raise PermissionError("public targets need --allow-public")


def expand_targets(spec: str, allow_public: bool) -> list[str]:
    """Expand an IP, hostname or CIDR into target strings.

    CIDRs larger than /16 are refused. A hostname is resolved via getaddrinfo
    and expanded to its unique addresses. Unless ``allow_public`` is set, every
    resulting address must be private (``ipaddress.is_private``), otherwise a
    PermissionError is raised.
    """
    spec = spec.strip()
    try:
        address = ipaddress.ip_address(spec)
        _private_ok(address, allow_public)
        return [str(address)]
    except ValueError:
        pass

    try:
        net = ipaddress.ip_network(spec, strict=False)
    except ValueError:
        net = None
    if net is not None:
        if net.num_addresses > 65536:  # /16 for IPv4; also stops IPv6 /64 (2**64 hosts)
            raise ValueError(f"CIDR {spec} has more than 65536 addresses; refusing to expand")
        addresses = list(net.hosts())
        if not addresses:  # /32 or /128 with no hosts()
            addresses = [net.network_address]
        for address in addresses:
            _private_ok(address, allow_public)
        return [str(a) for a in addresses]

    try:
        infos = socket.getaddrinfo(spec, None)
    except socket.gaierror as exc:
        raise ValueError(f"cannot resolve target {spec!r}") from exc
    targets: list[str] = []
    for info in infos:
        address = ipaddress.ip_address(info[4][0])
        _private_ok(address, allow_public)
        value = str(address)
        if value not in targets:
            targets.append(value)
    if not targets:
        raise ValueError(f"cannot resolve target {spec!r}")
    return targets
