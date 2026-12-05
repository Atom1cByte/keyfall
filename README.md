<div align="center">

# keyfall

**What does your firmware trust, and can it ever go post-quantum?**

An offline tool that reads a firmware image and tells you which keys the device trusts. For each one it reports whether the key is on an NSA-flagged curve, whether it can ever be replaced, and whether the silicon can *ever* verify a post-quantum signature.

[![CI](https://github.com/Atom1cByte/keyfall/actions/workflows/ci.yml/badge.svg)](https://github.com/Atom1cByte/keyfall/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)

[Quick start](#quick-start) · [What it finds](#what-it-finds) · [Commands](#commands) · [First results](#first-results-39-public-firmware-images) · [Limits](#what-keyfall-does-not-claim) · [Contributing](#contributing)

</div>

---

## Why

On **2026-12-01** the NSA told national-security system owners to inventory every use of 256-bit elliptic curves (P-256, X25519, Ed25519) and to plan moves to ML-KEM / ML-DSA. CISA, NSA and ONCD also said there is *no immediate and widespread threat*. Either way, the first step is the same: **find out what you actually run.**

Yes, Claude rewrote the README.md. Thought I'd might as well write it myself but fuck it we ball

Tools for the network side already exist: [pqc-doctor](https://github.com/cyberqtw/pqc-doctor), sslyze, ssh-audit, and the PQC fields in Censys and Shodan. They see the TLS handshake. They cannot see the keys burned into your devices:

- Which key signs this router's updates? This camera's bootloader?
- Is that key in a file, in flash, or **fused into the silicon**?
- If the chip's boot ROM only knows ECDSA P-256, can this device *ever* do post-quantum secure boot?
- Does the "hybrid" bootloader really reject a classical-only image, or does nobody know?

keyfall answers those questions from a firmware file. It works offline and needs no hardware.

```console
$ keyfall firmware smartplug-esp32c2-v3.1.0.bin
keyfall · smartplug-esp32c2-v3.1.0.bin sha256 12be492025a6fbae…
  chip      esp32-c2
  image     esp-idf-app v3.1.0 signed ecdsa-p256

  trust anchors
    ecdsa-p256       secure-boot     efuse      fused             smartplug-esp32c2-v3.1.0.bin:sigblock:0

  verdict   UNFIXABLE IN SILICON
  PQ boot   NO — this silicon can never verify a post-quantum signature
    · boot root is ecdsa-p256 in efuse on esp32-c2: no spare revocable slot with a non-flagged algorithm — hardware replacement needed
    · esp32-c2 boot ROM verifies only ecdsa-p192, ecdsa-p256: post-quantum secure boot is impossible on this silicon
```

## Quick start

```bash
git clone https://github.com/Atom1cByte/keyfall && cd keyfall
pip install ".[dev]"                               # Python 3.11+, Windows / macOS / Linux (not on PyPI yet)

python examples/make_demo_firmware.py out/demo     # four demo images, signed with Espressif's own espsecure
keyfall firmware "out/demo/*"
```

The demo set covers each verdict on purpose:

| Demo image | Boot root | Verdict | PQ boot |
|---|---|---|---|
| `smartplug-esp32c2` | ECDSA P-256 fused in eFuse, no spare slot | **unfixable in silicon** | no |
| `thermostat-esp32c6` | ECDSA P-256 in eFuse, 2 spare slots | **fixable (limited, one-way)**: can revoke and move to RSA-3072 once | no |
| `camera-esp32s3` | RSA-3072 | not affected | no |
| `demowrt-24.10.1` (OpenWrt-style) | Ed25519 package-feed key, P-256 TLS cert | **fixable by vendor update** | unknown |

To analyze your own firmware, point keyfall at the vendor image, e.g. `keyfall firmware openwrt-24.10.4-*-sysupgrade.bin`. Add `--json` for machine output or `--cbom out.json` for a CycloneDX 1.6 cryptographic bill of materials.

## Two questions, kept separate

| | Question | Values |
|---|---|---|
| **fixability** | Can this device's trust move off the NSA-flagged curves? | `not-affected` · `fixable-by-update` · `fixable-limited` (spare fuse slot, one-way) · `unfixable-in-silicon` · `unknown` |
| **PQ boot** | Can this silicon *ever* verify a post-quantum signature? | `yes` · `no` · `unknown` |

**A spare eFuse slot is not a migration path.** If the boot ROM only verifies RSA and ECDSA, no key you burn will make it post-quantum. An ESP32-C6 with a P-256 root can revoke it and move to RSA-3072 once, and it still can never boot a PQ-signed image. keyfall reports both facts.

## What it finds

keyfall unpacks the image safely: it never follows links, never writes outside its work directory, and enforces a decompression-bomb budget. It then identifies boot and update formats and classifies every trust anchor.

| Finds | How |
|---|---|
| U-Boot verified-boot keys and policy (`required`, `required-mode`) | control DTB, also when appended to `u-boot.bin` |
| U-Boot FIT signatures | per configuration and image |
| ESP-IDF Secure Boot v2 keys (RSA-3072, ECDSA P-192/P-256/P-384) | signature blocks; digest computed exactly as burned into eFuse |
| MCUboot image signatures and key hashes | TLV area |
| OpenWrt sysupgrade signatures | fwtool / usign trailers |
| Certificates, public keys, SSH host keys, OpenWrt `usign` feed keys | anywhere in the filesystem |
| **Private keys shipped in the image** | reported, never loaded |
| Raw EC public keys inside binaries | on-curve check; generator points and crypto-library tables excluded |

Containers: uImage, FIT, SquashFS (incl. LZMA), gzip, xz, tar, zip, UBI/SEAMA wrappers. [`unblob`](https://github.com/onekey-sec/unblob) is used automatically if it is installed.

Each anchor gets a **purpose** (secure-boot, update-signing, package-signing, tls-server, admin-login, …), a **storage** location (efuse, otp, flash, filesystem) and **rekeyability**, all checked against a [chip table](src/keyfall/data/chips.yaml) that has been verified field by field against vendor documentation ([report](docs/research/chip-table-check.md)).

## Commands

### `keyfall firmware <image>...`

Runs the analysis above. Outputs to the terminal, `--json` or `--cbom out.json`. **Exit code 3** if anything is unfixable in silicon, so you can fail a CI pipeline or a procurement check on it.

### `keyfall prove <u-boot.bin | control.dtb>`: anchor substitution

Breaking the vendor's key is what an attacker would need, and keyfall doesn't try. It asks a different question: *if someone held the trusted key, or no key at all, what would this bootloader accept?*

1. It builds a **twin** of the bootloader from upstream U-Boot, matched to the vendor's version.
2. It copies the vendor's verification **policy** from their control DTB.
3. It **swaps every trusted key** for one that keyfall holds.
4. It attacks the twin with real U-Boot verification code:

| Test | Question |
|---|---|
| `unsigned` | Is an image with no signature accepted? |
| `forged-classical` | Is an image signed by an untrusted key accepted? |
| `fallback` | Can an unsigned alternate configuration boot next to a signed default? |
| `hybrid-downgrade` | Under a two-key policy, does one classical signature suffice (`required-mode = "any"`)? |
| `rollback` | Is an older signed image accepted? |

Each test runs in two scopes: `verifier-only` (`fit_check_sign`) and `bootloader` (sandbox U-Boot `bootm`). Every run includes controls (a valid image must boot, a corrupted one must not). A verdict counts as `rejects` only when U-Boot prints a signature or hash failure, and as `forgeable` only on positive acceptance. Anything else is `unknown`, and each verdict quotes the log line that decided it. The inputs, logs and throwaway keys are exported as an evidence tarball. Exit code 3 if any path is forgeable.

Hybrid boot is where this matters. Public hybrid secure-boot write-ups for NXP i.MX95 list *"enforced rejection of invalid or classical-only images: untested."* This is that test.

Requires Linux or WSL (it builds U-Boot's sandbox target).

### `keyfall scan <cidr>`

Identifies devices on your network from an SSH banner, the TLS certificate and one unauthenticated `GET /`, joins them to the atlas, and prints one action per device: **replace** › **gateway** › **patch** › **unknown** › **ok**. Use `--import-cbom` to merge wire-level results from pqc-doctor. It scans private ranges only unless you pass `--allow-public`.

### `keyfall atlas add | build | verify | keygen`

The atlas is a community database of firmware trust, keyed by hardware model (silicon anchors) and firmware version (firmware anchors). Bundles are signed with **ML-DSA-65**, because a post-quantum tool should not ship its data under the signature it warns about.

## First results: 39 public firmware images

`python scripts/corpus.py` downloads and analyzes a [manifest](corpus/manifest.yaml) of public images: OpenWrt 24.10.4 (24), MikroTik RouterOS (4), Ubiquiti (4), Tasmota (4), WLED (3).

| Finding | Images |
|---|---|
| Trust anchor on an NSA-flagged curve | **24 / 39** |
| …where that key controls software updates or package installs | **20** |
| OpenWrt sysupgrade images signed with Ed25519 | **18 / 24** |
| ESP32 builds on silicon that can never verify a PQ signature | **7 / 7** |
| Silicon able to do post-quantum secure boot | **0** |
| Ship a private key | **1** (details withheld pending vendor disclosure) |

This is a small convenience sample and does not represent any vendor's fleet. The full table, its caveats and the keyfall bugs the corpus exposed are in [docs/research/corpus-results.md](docs/research/corpus-results.md).

## How it works

```mermaid
flowchart LR
    A[vendor image] --> B[safe unpack<br/>uImage · FIT · SquashFS · UBI · tar · gzip]
    B --> C[format parsers<br/>U-Boot · ESP-IDF · MCUboot · fwtool]
    B --> D[filesystem scan<br/>certs · keys · usign · SSH]
    B --> E[raw EC point scan]
    C & D & E --> F[classify<br/>chip table: storage, slots, ROM algorithms]
    F --> G[fixability + PQ boot<br/>terminal · JSON · CycloneDX CBOM]
    C -- control DTB policy --> H[prove: U-Boot twin<br/>with substituted keys]
    G & H --> I[(signed atlas<br/>ML-DSA-65)]
    I --> J[scan: devices on your network]
```

Design notes: [docs/design.md](docs/design.md). Prior art and how keyfall differs: [docs/research/prior-art.md](docs/research/prior-art.md).

## What keyfall does not claim

- **A twin is not the device.** It proves a path exists in upstream code under the vendor's policy. Vendor patches can differ, so the scope is printed on every verdict.
- **"No forgeable path found" is not proof of absence.**
- **Key substitution says nothing about key strength.** It shows what a key holder could do, not how hard the real key is to break.
- **"Unsigned" describes the file.** Whether a device enforces signatures depends on its bootloader and fuses, which an image cannot show.
- **`unknown` means not determined, never "safe".**

## Roadmap

- [ ] MCUboot and ESP-IDF bootloader twins for `prove`
- [ ] Enable U-Boot `FIT_ROLLBACK_CHECK` in the twin (rollback is `n/a` today)
- [ ] Full UBI reassembly and ext4 reading (5 corpus images not yet reached)
- [ ] Seed atlas records and a signed bundle shipped with the package
- [ ] HTML report and a shareable per-device scorecard
- [ ] PyPI release

## Contributing

Chip facts with citations, new format parsers, atlas records and false-positive reports are the most valuable contributions. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Responsible use

Analyze firmware you are licensed to analyze, and scan only networks you own or are authorized to test. The atlas stores hashes and findings, never vendor firmware or private keys. If keyfall finds a flaw in someone's product, **tell the vendor first**. See [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
