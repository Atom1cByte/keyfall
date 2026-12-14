# keyfall — design

Status: draft v2 for approval · 2026-12-05 (v1 pivoted after prior-art search, see docs/research/prior-art.md)

## Intent

Post-quantum migration (accelerated by NSA advisory PP-26-4956, 2026-12-01, which flags P-256, X25519 and Ed25519) is blocked by one question: *what crypto do my devices actually trust?* Network handshakes are now well covered (pqc-doctor, sslyze, ssh-audit, Censys and Shodan PQC fields). **Firmware and silicon trust is not**: which key signs a router's updates, whether a camera's boot key is burned into eFuse, and whether a "PQ-ready" bootloader still accepts a classical-only image. That is the part of the video's "do we even use it?" problem nobody can answer, and the part that decides whether a device can be fixed at all.

keyfall answers, for any firmware image or device:

1. **What it trusts**: every trust anchor (boot, update, recovery, admin, tunnel), its algorithm, and where it is stored.
2. **Whether it can ever be fixed**: rekeyable, limited (spare fuse slots) or fused forever.
3. **What a key holder can do**: proven by anchor substitution in an emulated twin, including PQ-hybrid downgrade, unsigned, rollback and fallback paths.

Deliverables: an open-source tool, a public signed atlas ("the Unfixable List"), and a measurement write-up.

## Goals

- `keyfall firmware <image>`: drop in any firmware file and get its trust anchors and a fixability verdict in under a minute, offline.
- `keyfall prove`: a downgrade test kit for open bootloaders. It answers the question Embetrix's 2026-11 i.MX95 lab left "Untested": does a hybrid verifier reject a classical-only image?
- Atlas: per hardware model and firmware version, signed with ML-DSA, built by the tool from public firmware, accepting community PRs.
- `keyfall scan`: identify devices on your network and join them to the atlas. It imports wire results from existing tools (CycloneDX CBOM from pqc-doctor) instead of re-probing.
- Launch: analyze public firmware from major edge vendors and publish counts.

## Non-goals

- Re-implementing TLS/SSH/IKE PQC probing (pqc-doctor and others do it).
- Breaking keys, or sending forged images to real devices. All substitution happens in emulated twins of software we have.
- Host software/library CBOMs.
- SaaS or telemetry.

## Anti-goals

- Calling a device fixable or safe without evidence. Every verdict is `forgeable` / `rejects` / `unknown`, with a scope, and unknown counts as at-risk.
- Redistributing vendor firmware. The atlas holds hashes, findings and evidence logs only.
- A "first" claim before the prior-art notes are updated with a patent/literature check.

## Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| v1: own network census + atlas + lab | Census duplicates pqc-doctor and the Censys/Shodan PQC fields | Dropped census; import their output instead |
| Lab only (per-device emulation) | Novel, but nobody runs it on their own network | Kept as `prove`; results feed the atlas |
| **Firmware analyzer + lab + atlas, thin network join** | Novel core (atlas and lab have no found equivalent); needs real firmware corpus work | **Chosen** |

## Architecture (Python ≥ 3.11, one package)

```
firmware image ─▶ unpack ─▶ identify (chip family, bootloader, format)
                         ─▶ find anchors (certs, DTB keys, eFuse refs, raw points, verifier symbols)
                         ─▶ classify (purpose, algorithm, storage, rekeyable) ─▶ record
twin (docker) ◀── prove: build verifier with substituted anchor, run test inputs ─▶ verdicts + evidence
records ─▶ atlas (JSON, ML-DSA signed bundle) ─▶ scan/join (fingerprints + imported CBOM) ─▶ report
```

### 1. `keyfall firmware <image>`

- **Unpack**: unblob (Linux/Docker), with a pure-Python fallback for common containers (FIT/DTB, ESP-IDF app/bootloader images, MCUboot images, uImage, SquashFS via library) so Windows/macOS users get a result too.
- **Identify**: magic and header parsers — ESP-IDF image (0xE9), MCUboot header (0x96f3b83d), U-Boot FIT (DTB with `/images` + `/configurations`), legacy uImage, i.MX container/AHAB, UEFI capsule. Detect chip family where the format says so.
- **Find anchors**:
  - X.509/PEM/DER certificates and keys anywhere in the filesystem (purpose guessed from path and usage: CA bundles, update keys, opkg/usign keys, SSH host keys, VPN certs).
  - U-Boot control DTB `/signature/key-*` nodes (algo, required, key data).
  - MCUboot image TLVs (key hash, signature type: ECDSA-P256, Ed25519, RSA) and the bootloader's embedded key.
  - ESP secure boot v2 signature blocks (RSA-3072 or ECDSA P-256/P-192) and the eFuse key digest model.
  - Raw public keys: uncompressed P-256/P-384 points validated on-curve (very low false-positive rate). Ed25519 candidates are reported only near known verifier code or key-file paths.
- **Classify** each anchor: `purpose` (secure-boot, update, recovery, admin-login, sso, tunnel, tls-server, package-signing), `alg`, `storage` (rom, efuse/otp, flash, filesystem, unknown), `rekeyable` (yes / limited / no / unknown). Storage comes from a **chip table** built from public vendor documentation (e.g. ESP32 eFuse digest slots with revocation → limited; NXP HAB/AHAB SRK hash in OTP → limited by revocation bits; boot ROM keys → no). Each table row cites its doc.
- **Fixability verdict** per image: `fixable-by-update`, `fixable-limited` (spare slots), `unfixable-in-silicon`, `unknown`, with the reasons.
- Output: terminal summary, JSON record (atlas schema), CycloneDX 1.6 CBOM.

### 2. `keyfall prove` — anchor substitution

For open verifiers we can build ourselves. MVP twins, run in Docker:

1. **U-Boot sandbox** (U-Boot built for the host, as its own verified-boot tests do): control DTB with our key substituted, FIT images signed by our key.
2. **MCUboot simulator** (the project's host-run bootloader simulator): our key compiled in.
3. Third target is the builder's choice (ESP-IDF bootloader verify routine built for host is the likely one).

Test inputs per twin, each run with controls (valid image accepted, corrupted image rejected; otherwise the run is void):

| Test | Question |
|---|---|
| forged-classical | Our classical key signs an image: accepted? (authority of that anchor) |
| unsigned | Image without signature: accepted? |
| hybrid-downgrade | Valid classical signature plus invalid or missing PQ signature: accepted? (only for verifiers with hybrid support; otherwise `n/a`) |
| rollback | Older signed version: accepted? |
| fallback | Alternate config/slot/recovery path signed only classically: accepted? |

Every verdict records `twin_scope`: `verifier-only`, `bootloader` (full bootloader emulated), or `device` (real hardware, contributed). The output is evidence bundles (inputs, logs, hashes) plus atlas verdicts.

`keyfall prove` also works as a **CI gate for vendors**: point it at your own bootloader config and images before release.

### 3. Atlas

- Git repo, two record levels:
  - **Hardware model** (`vendor/model.json`): silicon anchors (ROM, eFuse), chip family, rekeyability.
  - **Firmware version** (`vendor/model/1.2.3.json`): firmware anchors, image SHA-256, `versions` range, verdicts.
- Join policy: model match needs a fingerprint hit at confidence ≥ medium. Version anchors need a detected version in range. If the version is unknown, the worst verdict across versions is used and listed. No match means `unknown`.
- Bundle signed with **ML-DSA-65**; the CLI embeds a snapshot and verifies updates. CI validates the schema and evidence hashes.

### 4. `keyfall scan` (thin)

- Fingerprint only: SSH banner, TLS certificate subject/issuer, one unauthenticated `GET /` on 80/443/8443 (title, headers, favicon hash). YAML rules, community-contributed.
- `--import cbom.json` merges wire findings from pqc-doctor (or any CycloneDX CBOM) per host.
- Private ranges by default; public targets need `--allow-public` and print a warning.
- Report per device; the headline action is the most severe (Replace > Gateway > Patch > Unknown > OK), with all reasons listed. HTML report plus a scorecard with counts only (no IPs or hostnames).

## Launch measurement

"The Unfixable List": run `keyfall firmware` over publicly downloadable firmware (OpenWrt targets, MikroTik, Ubiquiti, TP-Link, Netgear, Zephyr/MCUboot boards, ESP-based products) and publish:
- the share of images whose update or boot trust rests on P-256/X25519/Ed25519;
- the share whose root is in silicon and cannot be rekeyed;
- `prove` results for the open bootloaders.

All downloads are public and analysis is local. No internet scanning.

## Constraints

- Python ≥ 3.11; runs on Windows, macOS and Linux. Twins and unblob need Docker or Linux.
- ML-DSA via pyca/cryptography if the installed version supports it, otherwise a vetted pure-Python ML-DSA package (builder verifies).
- Tests use fixture images we build ourselves (FIT, MCUboot, ESP images signed with test keys), never vendor firmware in the repo.
- License Apache-2.0. Use only on firmware and networks you are authorized to analyze.

## Left to the builder

Fingerprint rule details, report styling, the third twin target, exact unpacker fallbacks.

## Milestones

1. M1 `firmware`: identify + anchor finding for FIT/DTB, MCUboot, ESP images and filesystem certs/keys; JSON record; fixtures.
2. M2 Chip table + classification + fixability verdict + CBOM output.
3. M3 `prove` with the U-Boot sandbox twin, then the MCUboot sim twin.
4. M4 Atlas schema, ML-DSA signing, embedded snapshot.
5. M5 `scan` fingerprints + CBOM import + HTML report/scorecard.
6. M6 Public firmware corpus run, seed atlas, write-up.
