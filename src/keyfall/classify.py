"""Turn raw anchors into a fixability verdict using the chip table.

Two separate questions, answered separately:
  fixability  can this device's trust move off the NSA-flagged curves (P-256/X25519/Ed25519 and smaller)?
  pq_path     can this silicon ever do post-quantum secure boot?
"""
from __future__ import annotations

from functools import lru_cache
from importlib import resources

import yaml

from .model import Anchor, FirmwareReport, alg_risk

SILICON = {"efuse", "otp", "rom"}
BOOT_PURPOSES = {"secure-boot", "update", "recovery"}


@lru_cache(maxsize=1)
def chip_table() -> dict:
    text = resources.files("keyfall.data").joinpath("chips.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(text) or {}


def _apply_chip(a: Anchor, chip: dict | None) -> None:
    if a.storage not in SILICON or chip is None:
        return
    slots, revocable = chip.get("key_slots"), chip.get("revocable")
    if slots is None or revocable is None:
        a.rekeyable = "unknown"
    elif slots > 1 and revocable:
        a.rekeyable = "limited"
        a.spare_slots = slots - 1  # assume one slot in use; real count needs the device's eFuse dump
    else:
        a.rekeyable = "no"
    if a.alg not in chip.get("rom_algs", []) and a.alg != "unknown":
        a.notes.append(f"alg {a.alg} not in documented ROM algs {chip.get('rom_algs')}: check parser or chip table")


def classify(report: FirmwareReport) -> FirmwareReport:
    chips = {i.chip_family for i in report.images if i.chip_family}
    if len(chips) > 1:
        report.warnings.append(f"multiple chip families in one image: {sorted(chips)}")
    report.chip_family = sorted(chips)[0] if chips else ""
    chip = chip_table().get(report.chip_family) if report.chip_family else None
    if report.chip_family and chip is None:
        report.warnings.append(f"chip family {report.chip_family!r} not in chip table")
    if chip is not None and not chip.get("verified", False):
        report.warnings.append(f"chip table entry {report.chip_family} not yet verified against {chip.get('source')}")

    for a in report.anchors:
        _apply_chip(a, chip)

    reasons: list[str] = []
    silicon_weak = [a for a in report.anchors if a.storage in SILICON and alg_risk(a.alg) == "weak-curve"]
    boot_weak = [a for a in report.anchors if a.storage not in SILICON and alg_risk(a.alg) == "weak-curve"
                 and a.purpose in BOOT_PURPOSES | {"package-signing"}]
    unknown_weak = [a for a in report.anchors if alg_risk(a.alg) == "weak-curve" and a.purpose == "unknown"]

    # --- fixability (move off flagged curves) ---
    if silicon_weak:
        safe_rom = [x for x in (chip or {}).get("rom_algs", []) if alg_risk(x) not in ("weak-curve", "unknown")]
        if chip and chip.get("revocable") and (chip.get("key_slots") or 0) > 1 and safe_rom:
            fix = "fixable-limited"
            reasons.append(f"boot root is {silicon_weak[0].alg} in {silicon_weak[0].storage}; "
                           f"{report.chip_family} can revoke it and switch to {', '.join(safe_rom)} using a spare slot (one-way, limited)")
        elif chip:
            fix = "unfixable-in-silicon"
            reasons.append(f"boot root is {silicon_weak[0].alg} in {silicon_weak[0].storage} on {report.chip_family}: "
                           f"no spare revocable slot with a non-flagged algorithm — hardware replacement needed")
        else:
            fix = "unknown"
            reasons.append(f"boot root is {silicon_weak[0].alg} in {silicon_weak[0].storage}, but chip family is unknown")
    elif boot_weak:
        fix = "fixable-by-update"
        reasons.append(f"{len(boot_weak)} firmware-level anchor(s) on flagged curves "
                       f"({', '.join(sorted({a.purpose + ':' + a.alg for a in boot_weak}))}); replaceable by a vendor update")
    elif unknown_weak:
        fix = "unknown"
        reasons.append(f"{len(unknown_weak)} flagged-curve key(s) of unknown purpose found in binaries")
    elif report.anchors:
        fix = "not-affected"
        reasons.append("no trust anchors on NSA-flagged curves found")
    else:
        fix = "unknown"
        reasons.append("no trust anchors found (image may be encrypted, unsigned, or in an unsupported format)")
    report.fixability = fix

    # --- pq_path (post-quantum secure boot possible on this silicon?) ---
    if chip is None:
        report.pq_path = "unknown"
    elif chip.get("pq_rom"):
        report.pq_path = "yes"
        reasons.append(f"{report.chip_family} boot ROM supports post-quantum signatures")
    else:
        report.pq_path = "no"
        reasons.append(f"{report.chip_family} boot ROM verifies only {', '.join(chip.get('rom_algs', []))}: "
                       "post-quantum secure boot is impossible on this silicon")

    unsigned = [i for i in report.images if i.signed is False and i.format not in ("dtb", "filesystem", "unknown")]
    if unsigned:
        reasons.append(f"{len(unsigned)} boot image(s) carry no signature ({', '.join(sorted({i.format for i in unsigned}))}): "
                       "integrity rests on whatever the bootloader enforces")
    report.reasons = reasons + report.reasons
    return report
