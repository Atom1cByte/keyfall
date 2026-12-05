# keyfall public firmware corpus — first run

Date: 2026-12-05 · keyfall 0.1.0 (commit after "strict base64 PEM body") · manifest: [`corpus/manifest.yaml`](../../corpus/manifest.yaml) · runner: `python scripts/corpus.py`

39 publicly downloadable images, all analyzed (0 failures): OpenWrt 24.10.4 (24 images, 15 targets), MikroTik RouterOS 7.19.1 (4), Ubiquiti airMAX/airCube/airFiber (4), Tasmota ESP32 (4), WLED ESP32 (3).

**This is a small, convenience sample.** It is not representative of any vendor's fleet or of the market. Numbers below describe these 39 files only.

## Headline numbers

| Finding | Images |
|---|---|
| Contain at least one trust anchor on an NSA-flagged curve (P-256 / Ed25519 / X25519 and smaller) | **24 / 39** |
| …of which the flagged key controls software updates or package installs | **20** |
| OpenWrt images whose sysupgrade trailer is signed with Ed25519 (fwtool/usign) | **18 / 24** |
| Ship a private key (verified to parse as a key) | **1** — an RSA-1024 TLS server key (vendor, model and path withheld pending coordinated disclosure) |
| Target silicon whose boot ROM cannot verify any post-quantum signature (ESP32-C3/C6/S3/P4) | **7 / 7** ESP32 images |
| Silicon that can do post-quantum secure boot | **0** |

Fixability: 20 `fixable-by-update`, 3 `not-affected`, 16 `unknown`. No image in this sample was classified `unfixable-in-silicon` — none of the ESP32 builds enable secure boot (all 7 app images are unsigned), so there is no fused root to judge; the demo images in `examples/` show that verdict.

## What the flagged keys are

- **OpenWrt package feeds (19 images) and Ubiquiti airCube (1):** `/etc/opkg/keys/*` usign Ed25519 keys decide which packages the device will install. Replaceable by an update; a post-quantum feed signature would need a new signing scheme (usign is Ed25519-only).
- **OpenWrt sysupgrade trailers (18 images):** images carry an Ed25519 signature trailer (fwtool). It is verified only where the device enforces it.
- **MikroTik RouterOS (4/4):** an Ed25519 public key embedded in `/nova/bin/cloud` (purpose not determined — keyfall reports it as `unknown`, which keeps fixability `unknown`), and a trust store with P-256 roots.

## Limits seen in this run

- **No anchors extracted (5 images):** 8dev Rambutan (UBI/NAND), Netgear R8000P and ASUS GT-AC5300 (bcm4908), D-Link DIR-885L (bcm53xx), Raspberry Pi 4B (ext4 + squashfs disk image). Their root filesystems were not reached; `unknown` here means "not analyzed", not "no keys". Full UBI reassembly and ext4 reading are open work.
- **"Unsigned" boot images** (uImage, FIT, ESP-IDF app) describe the file only. Whether a device enforces signatures depends on its bootloader and fuses, which an image file cannot show.
- **ESP32 `PQ boot: no`** is inferred from the chip ID in the app image header, using the vendor-documented chip table ([check](chip-table-check.md)).
- **The private key:** keyfall cannot tell from the image whether devices regenerate this key on first boot. Details are withheld until the vendor has been notified and has had time to respond.

## Bugs this corpus found in keyfall (all fixed, with regression tests)

1. uImage header parsed 4 bytes off (data-CRC field skipped); compression codes mis-mapped.
2. gzip with trailing data (OpenWrt `.img.gz`) failed; fwtool trailers now parsed.
3. LZMA SquashFS (Ubiquiti) unsupported; Realtek gzip carve offset wrong.
4. SquashFS validator required the wrong table order and silently dropped real OpenWrt root filesystems (false negatives).
5. Crypto-library point tables reported as keys (mbedTLS); root CAs labelled TLS-server keys; packed PEM markers in `dropbearconvert` reported as a private key.
6. Corpus runner reused stale analyses; caching is now opt-in (`--resume`).
