"""Slow integration tests for U-Boot anchor-substitution twin (requires WSL)."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from keyfall.prove import uboot
from keyfall.prove.uboot import DEFAULT_UBOOT_TAG, prove_uboot, read_policy, win_to_wsl

pytestmark = pytest.mark.skipif(
    not uboot.wsl_available() or os.environ.get("KEYFALL_SLOW") != "1",
    reason="needs wsl kali-linux and KEYFALL_SLOW=1",
)

REPO = Path(__file__).resolve().parents[1]
MAKE_VENDOR = REPO / "twins" / "uboot" / "make_vendor_dtb.sh"
BUILD_SH = REPO / "twins" / "uboot" / "build.sh"


def _wsl(script: str, timeout: int = 7200) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["wsl", "-d", uboot.WSL_DISTRO, "-u", "root", "--", "bash", "-lc", script],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


@pytest.fixture(scope="module")
def uboot_tag() -> str:
    build = win_to_wsl(BUILD_SH)
    r = _wsl(f"bash '{build}' '{DEFAULT_UBOOT_TAG}'")
    assert r.returncode == 0, r.stderr + r.stdout
    return DEFAULT_UBOOT_TAG


def _vendor_dtb(policy: dict, tag: str, name: str) -> Path:
    import base64

    wsl_policy = f"/tmp/keyfall-test-{name}.policy.json"
    wsl_out = f"/tmp/keyfall-test-{name}.dtb"
    payload = base64.b64encode(json.dumps(policy).encode()).decode()
    script = (
        f"python3 -c \"import json,base64; "
        f"json.dump(json.loads(base64.b64decode('{payload}')), open('{wsl_policy}','w'))\" && "
        f"sed -i 's/\\r$//' '{win_to_wsl(MAKE_VENDOR)}' && "
        f"bash '{win_to_wsl(MAKE_VENDOR)}' '{tag}' '{wsl_policy}' '{wsl_out}'"
    )
    r = _wsl(script)
    assert r.returncode == 0, r.stderr + r.stdout
    local = REPO / "tests" / ".prove_tmp" / f"{name}.dtb"
    local.parent.mkdir(parents=True, exist_ok=True)
    cat = subprocess.run(
        ["wsl", "-d", uboot.WSL_DISTRO, "-u", "root", "--", "bash", "-lc", f"cat '{wsl_out}'"],
        capture_output=True,
        timeout=120,
    )
    assert cat.returncode == 0
    local.write_bytes(cat.stdout)
    return local


def _verdict_map(verdicts, test: str) -> dict[str, str]:
    return {v.twin_scope: v.result for v in verdicts if v.test == test}


@pytest.fixture(scope="module")
def build_time(uboot_tag) -> float:
    import time

    t0 = time.perf_counter()
    _wsl(f"bash '{win_to_wsl(BUILD_SH)}' '{uboot_tag}'")
    return time.perf_counter() - t0


def test_acceptance_strings_documented():
    assert uboot.BOOT_SUCCESS_CONTINUE == "sandbox: continuing, as we cannot run"
    assert uboot.BOOT_FAIL_MARKERS == uboot.SIG_VERIFY_FAILURE_MARKERS
    assert "Bad Data Hash" in uboot.SIG_VERIFY_FAILURE_MARKERS
    assert uboot.FIT_CHECK_FAIL == "Failed to verify required signature"
    assert "Signature check OK" in uboot.VERIFIER_SUCCESS_MARKERS


def test_rsa2048_required_conf_rejects_unsigned(uboot_tag, tmp_path):
    policy = {
        "required_mode": None,
        "keys": [{"name": "key-dev", "hint": "dev", "algo": "sha256,rsa2048", "required": "conf"}],
    }
    vendor = _vendor_dtb(policy, uboot_tag, "rsa-req-conf")
    assert read_policy(vendor.read_bytes())["keys"][0]["required"] == "conf"
    verdicts = prove_uboot(vendor, uboot_tag, tmp_path / "evidence")
    unsigned = _verdict_map(verdicts, "unsigned")
    assert unsigned["bootloader"] == "rejects"
    assert unsigned["verifier-only"] == "rejects"
    for v in verdicts:
        if v.test == "unsigned":
            assert "log:" in v.detail
    forged = _verdict_map(verdicts, "forged-classical")
    assert forged["bootloader"] == "rejects"
    assert "substituted-key accepted=yes" in next(v.detail for v in verdicts if v.test == "forged-classical")
    fallback_boot = next(v for v in verdicts if v.test == "fallback" and v.twin_scope == "bootloader")
    assert fallback_boot.result == "rejects"
    assert any(m in fallback_boot.detail for m in uboot.SIG_VERIFY_FAILURE_MARKERS)


def test_optional_key_unsigned_forgeable(uboot_tag, tmp_path):
    policy = {
        "required_mode": None,
        "keys": [{"name": "key-dev", "hint": "dev", "algo": "sha256,rsa2048", "required": None}],
    }
    vendor = _vendor_dtb(policy, uboot_tag, "rsa-optional")
    verdicts = prove_uboot(vendor, uboot_tag, tmp_path / "evidence")
    unsigned = _verdict_map(verdicts, "unsigned")
    assert unsigned["bootloader"] == "forgeable"


def test_hybrid_downgrade_any_vs_all(uboot_tag, tmp_path):
    base_keys = [
        {"name": "key-dev", "hint": "dev", "algo": "sha256,rsa2048", "required": "conf"},
        {"name": "key-prod", "hint": "prod", "algo": "sha256,rsa2048", "required": "conf"},
    ]
    vendor_any = _vendor_dtb(
        {"required_mode": "any", "keys": base_keys},
        uboot_tag,
        "dual-any",
    )
    v_any = prove_uboot(vendor_any, uboot_tag, tmp_path / "evidence-any")
    hybrid_any = _verdict_map(v_any, "hybrid-downgrade")
    assert hybrid_any["bootloader"] == "forgeable"

    vendor_all = _vendor_dtb(
        {"required_mode": "all", "keys": base_keys},
        uboot_tag,
        "dual-all",
    )
    v_all = prove_uboot(vendor_all, uboot_tag, tmp_path / "evidence-all")
    hybrid_all = _verdict_map(v_all, "hybrid-downgrade")
    assert hybrid_all["bootloader"] == "rejects"


def test_fallback_required_image_vs_conf(uboot_tag, tmp_path):
    """unsigned conf-2 + signed images: forgeable with required=image, rejects with required=conf."""
    img_policy = {
        "required_mode": None,
        "keys": [{"name": "key-dev", "hint": "dev", "algo": "sha256,rsa2048", "required": "image"}],
    }
    vendor_img = _vendor_dtb(img_policy, uboot_tag, "rsa-req-image")
    v_img = prove_uboot(vendor_img, uboot_tag, tmp_path / "evidence-image")
    fb_img = next(v for v in v_img if v.test == "fallback" and v.twin_scope == "bootloader")
    assert fb_img.result == "forgeable", fb_img.detail

    conf_policy = {
        "required_mode": None,
        "keys": [{"name": "key-dev", "hint": "dev", "algo": "sha256,rsa2048", "required": "conf"}],
    }
    vendor_conf = _vendor_dtb(conf_policy, uboot_tag, "rsa-req-conf-fb")
    v_conf = prove_uboot(vendor_conf, uboot_tag, tmp_path / "evidence-conf")
    fb_conf = next(v for v in v_conf if v.test == "fallback" and v.twin_scope == "bootloader")
    assert fb_conf.result == "rejects", fb_conf.detail
    assert any(m in fb_conf.detail for m in uboot.SIG_VERIFY_FAILURE_MARKERS)