"""Tests for the thin scan: rules, target expansion, local probes, CBOM import."""
from __future__ import annotations

import http.server
import ipaddress
import json
import socket
import threading

import pytest

from keyfall.scan.cbom_import import load_wire
from keyfall.scan.fingerprint import _http_get, expand_targets, probe, probe_many
from keyfall.scan.rules import load_rules, match


def _result(banner=None, title=None, server=None, subject=None, issuer=None) -> dict:
    http, tls = {}, {}
    if title is not None or server is not None:
        http[80] = {
            "status": 200,
            "server": server,
            "title": title,
            "favicon_mmh3": None,
            "location": None,
        }
    if subject is not None or issuer is not None:
        tls[443] = {"subject": subject, "issuer": issuer, "san": [], "sha256": "0" * 64}
    return {"host": "127.0.0.1", "ssh_banner": banner, "http": http, "tls": tls}


# One positive and one negative sample for every seed rule id.
SAMPLES = [
    ("openwrt-luci", {"title": "LuCI - OpenWrt"}, {"title": "Dashboard"}),
    ("dropbear-ssh", {"banner": "SSH-2.0-dropbear_2022.83"}, {"banner": "SSH-2.0-OpenSSH_9.6"}),
    ("mikrotik-routeros-http",
     {"title": "RouterOS router configuration page"}, {"title": "LuCI - OpenWrt"}),
    ("mikrotik-routeros-ssh", {"banner": "ROSSSH"}, {"banner": "SSH-2.0-dropbear_2022.83"}),
    ("ubiquiti-unifi", {"title": "UniFi Network"}, {"title": "Synology DSM"}),
    ("fortinet-fortigate-subject",
     {"subject": "CN=FortiGate, O=Fortinet"}, {"subject": "CN=router.local"}),
    ("fortinet-fortigate-issuer",
     {"issuer": "CN=Fortinet CA"}, {"issuer": "CN=Let's Encrypt"}),
    ("citrix-netscaler", {"title": "Citrix Gateway"}, {"title": "GlobalProtect Portal"}),
    ("ivanti-connect-secure",
     {"title": "Pulse Connect Secure"}, {"title": "Citrix Gateway"}),
    ("paloalto-globalprotect",
     {"title": "GlobalProtect Portal"}, {"title": "UniFi Network"}),
    ("synology-dsm", {"title": "Synology DSM"}, {"title": "TP-LINK TL-WR841N"}),
    ("hikvision-server", {"server": "App-webs/1.0"}, {"server": "nginx"}),
    ("hikvision-title", {"title": "Hikvision Web Client"}, {"title": "Dashboard"}),
    ("tplink", {"title": "TP-LINK TL-WR841N"}, {"title": "OpenWrt LuCI"}),
    ("esphome-title", {"title": "living-room - ESPHome"}, {"title": "Tasmota"}),
    ("esphome-server", {"server": "ESPHome/2025.8.0"}, {"server": "lighttpd"}),
    ("tasmota", {"title": "Tasmota - Sonoff"}, {"title": "LuCI - OpenWrt"}),
]


@pytest.fixture(scope="module")
def rules():
    return load_rules()


@pytest.mark.parametrize("rule_id,positive,negative", SAMPLES)
def test_seed_rules_positive_and_negative(rule_id, positive, negative, rules):
    assert {r["id"] for r in rules} == {s[0] for s in SAMPLES}
    positive_ids = {fp["rule_id"] for fp in match(_result(**positive), rules)}
    negative_ids = {fp["rule_id"] for fp in match(_result(**negative), rules)}
    assert rule_id in positive_ids
    assert rule_id not in negative_ids


def test_dropbear_version_and_join_shape(rules):
    fps = match(_result(banner="SSH-2.0-dropbear_2022.83"), rules)
    dropbear = next(fp for fp in fps if fp["rule_id"] == "dropbear-ssh")
    assert dropbear["version"] == "2022.83"
    assert set(dropbear) == {"vendor", "product", "version", "confidence", "rule_id"}
    assert dropbear["confidence"] == "low"
    none_version = match(_result(banner="SSH-2.0-dropbear_"), rules)
    assert next(fp for fp in none_version if fp["rule_id"] == "dropbear-ssh")["version"] is None


def test_match_is_and_and_sorted_by_confidence(rules):
    custom = [{
        "id": "both-fields", "vendor": "V", "product": "p",
        "match": {"ssh_banner": "dropbear", "http_title": "LuCI"},
        "confidence": "medium",
    }]
    assert match(_result(banner="SSH-2.0-dropbear_2022.83"), custom) == []
    assert len(match(_result(banner="SSH-2.0-dropbear_1.0", title="LuCI"), custom)) == 1

    probe_result = _result(
        banner="SSH-2.0-dropbear_2022.83",
        subject="CN=FortiGate",
        title="LuCI - OpenWrt",
    )
    ranks = {"high": 2, "medium": 1, "low": 0}
    confs = [ranks[fp["confidence"]] for fp in match(probe_result, rules)]
    assert confs == sorted(confs, reverse=True)


def test_expand_targets_ip_cidr_and_hostname():
    assert expand_targets("10.0.0.5", False) == ["10.0.0.5"]
    assert expand_targets("192.168.1.0/30", False) == ["192.168.1.1", "192.168.1.2"]
    assert expand_targets("192.168.1.0/16", False)[0] == "192.168.0.1"
    targets = expand_targets("localhost", False)
    assert targets
    assert all(ipaddress.ip_address(t).is_private for t in targets)


def test_expand_targets_refuses_large_and_public():
    with pytest.raises(ValueError):
        expand_targets("10.0.0.0/15", False)  # larger than /16
    with pytest.raises(PermissionError, match="public targets need --allow-public"):
        expand_targets("8.8.8.8", False)
    with pytest.raises(PermissionError, match="public targets need --allow-public"):
        expand_targets("8.8.8.8/24", False)
    assert expand_targets("8.8.8.8", True) == ["8.8.8.8"]


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><head><title>LuCI - OpenWrt</title></head><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "keyfall-test")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def http_port():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.fixture
def ssh_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(4)
    sock.settimeout(5)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
            except OSError:
                break
            with conn:
                conn.settimeout(2)
                conn.sendall(b"SSH-2.0-dropbear_2022.83\r\n")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield sock.getsockname()[1]
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2)


def test_http_get_against_local_server(http_port):
    out = _http_get("127.0.0.1", http_port, tls=False, timeout=3.0)
    assert out["status"] == 200
    assert "keyfall-test" in out["server"]
    assert out["title"] == "LuCI - OpenWrt"
    assert out["favicon_mmh3"] is None
    assert out["location"] is None


def test_probe_against_local_servers(http_port, ssh_port, rules):
    result = probe(
        "127.0.0.1",
        ports={"ssh": [ssh_port], "http": [http_port], "https": []},
    )
    assert result["host"] == "127.0.0.1"
    assert result["ssh_banner"] == "SSH-2.0-dropbear_2022.83"
    assert result["http"][http_port]["title"] == "LuCI - OpenWrt"
    assert result["tls"] == {}

    ids = {fp["rule_id"] for fp in match(result, rules)}
    assert "openwrt-luci" in ids
    assert "dropbear-ssh" in ids


def test_probe_many(http_port, ssh_port):
    ports = {"ssh": [ssh_port], "http": [http_port], "https": []}
    results = probe_many(["127.0.0.1", "127.0.0.1"], concurrency=2, ports=ports)
    assert [r["host"] for r in results] == ["127.0.0.1", "127.0.0.1"]
    assert all(r["ssh_banner"] == "SSH-2.0-dropbear_2022.83" for r in results)
    assert all(r["http"][http_port]["title"] == "LuCI - OpenWrt" for r in results)


class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/away"):
            self.send_response(302)
            self.send_header("Location", "http://example.com/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/":
            self.send_response(302)
            self.send_header("Location", "/final")
        else:
            self.send_response(200)
        body = b"<title>Final Page</title>" if self.path == "/final" else b""
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_http_get_redirects_same_host_only():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        same = _http_get("127.0.0.1", port, timeout=3.0)
        assert same["status"] == 200
        assert same["title"] == "Final Page"
        assert same["location"] == "/final"

        away = _http_get("127.0.0.1", port, timeout=3.0, path="/away")
        assert away["status"] == 302  # cross-host redirect not followed
        assert away["location"] == "http://example.com/elsewhere"
        assert away["title"] is None
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_probe_swallows_network_errors():
    probe_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe_socket.bind(("127.0.0.1", 0))
    dead_port = probe_socket.getsockname()[1]
    probe_socket.close()
    result = probe(
        "127.0.0.1",
        timeout=0.2,
        ports={"ssh": [dead_port], "http": [dead_port], "https": []},
    )
    assert result["ssh_banner"] is None
    assert result["http"][dead_port]["status"] is None
    assert result["http"][dead_port]["title"] is None


def _sample_cbom() -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "cryptographic-asset", "bom-ref": "proto:tls-a",
                "name": "TLS 1.3 for https://192.168.1.10:443",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"protocol": "TLS"},
                },
                "properties": [
                    {"name": "pqc-doctor:target", "value": "https://192.168.1.10:443"},
                ],
            },
            {
                "type": "cryptographic-asset", "bom-ref": "proto:ssh-a",
                "name": "SSH for 192.168.1.10:22",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"protocol": "SSH"},
                },
                "properties": [
                    {"name": "pqc-doctor:target", "value": "192.168.1.10:22"},
                ],
            },
            {
                "type": "cryptographic-asset", "bom-ref": "proto:tls-b",
                "name": "TLS for 192.168.1.20:443",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"protocol": "TLS"},
                },
                "properties": [
                    {"name": "pqc-doctor:target", "value": "192.168.1.20:443"},
                    {"name": "pqc-doctor:kex", "value": "MLKEM768"},
                ],
            },
            {
                "type": "cryptographic-asset", "bom-ref": "alg:mlkem768",
                "name": "ML-KEM-768",
                "cryptoProperties": {"assetType": "algorithm"},
            },
            {
                "type": "cryptographic-asset", "bom-ref": "alg:x25519",
                "name": "X25519",
                "cryptoProperties": {"assetType": "algorithm"},
            },
        ],
        "dependencies": [
            {"ref": "proto:tls-a", "dependsOn": ["alg:mlkem768"]},
            {"ref": "proto:tls-b", "dependsOn": ["alg:mlkem768", "alg:x25519"]},
        ],
    }


def test_load_wire(tmp_path):
    path = tmp_path / "cbom.json"
    path.write_text(json.dumps(_sample_cbom()), encoding="utf-8")
    wire = load_wire(path)

    assert set(wire) == {"192.168.1.10", "192.168.1.20"}
    # One classical SSH protocol makes the whole host non-PQ.
    assert wire["192.168.1.10"]["pq_kex"] is False
    assert wire["192.168.1.10"]["protocols"] == ["TLS", "SSH"]
    assert wire["192.168.1.20"]["pq_kex"] is True
    assert wire["192.168.1.20"]["protocols"] == ["TLS"]
    assert all(entry["source"] == "pqc-doctor" for entry in wire.values())


def test_ipv6_wide_prefix_refused_quickly():
    import pytest
    from keyfall.scan.fingerprint import expand_targets
    with pytest.raises(ValueError):
        expand_targets("fd00::/64", allow_public=False)
