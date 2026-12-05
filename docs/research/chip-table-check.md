# Chip table fact-check: `src/keyfall/data/chips.yaml`

Scope: every chip entry in `chips.yaml`; fields `rom_algs`, `anchor_storage`, `key_slots`, `revocable`, `pq_rom`.
Method: opened the `source` URL for each entry, plus official vendor docs (per-chip ESP-IDF Secure Boot v2 pages and versioned ESP-IDF source, Espressif esptool docs, Raspberry Pi usbboot/repository docs, NXP AN4581, NXP i.MX 95 RM / UG10158, NXP SPSDK docs). Quotes below are short verbatim excerpts from the linked pages. `NOT FOUND` is used only where documentation could not be opened or the claim could not be supported.

## Notes on source availability

- `imx8m`'s `source` (https://www.nxp.com/docs/en/application-note/AN4581.pdf) returns **404 GET**. The same AN4581 Rev. 4 (June 2020) text was read via a full page transcription at [AN4581 transcript]; older Rev. 2 PDF is at [AN4581-2018]. NXP/CST and U-Boot mirror docs were used as additional primary-vendor sources.
- `imx95`'s `source` (Embetrix blog) was opened successfully; it is a secondary source, so NXP/SPSDK sources were added for every field.
- ESP32-C2's `source` ("latest" ESP-IDF page) currently documents only ECDSA-256; P-192 is documented in ESP-IDF v5.5 / the versioned Sphinx source and in esptool. Both are cited below. No RSA path exists for C2.
- "ROM" nuance preserved where relevant: on ESP32 the ROM verifies an AES-based bootloader digest under Secure Boot V1 (ECDSA P-256 verification is in the second-stage bootloader), and on i.MX 95 AHAB/PQC verification is performed by the EdgeLock Enclave (ELE), which is part of the immutable boot root of trust, not by the Cortex-M33 ROM core alone.

## Verification table

| chip | field | YAML value | documented value | status | exact quote (short) | URL |
|---|---|---|---|---|---|---|
| esp32 | rom_algs | `[rsa-3072]` | RSA-3072 / RSA-PSS only, on chip rev v3.0+ | CONFIRMED | "Secure Boot v2 uses RSA-PSS based app and Second Stage Bootloader verification." + "A digest of the RSA-3072 public key is stored in the eFuse." | [ESP32-SBV2] |
| esp32 | anchor_storage | `efuse` | SHA-256 digest of public key in eFuse BLK2 | CONFIRMED | "BLK2 - Stores the SHA-256 digest of the public key." | [ESP32-SBV2] |
| esp32 | key_slots | `1` | One digest/signature block on rev v3.0 | CONFIRMED | "Only one public key can be generated and stored in the chip during manufacturing." | [ESP32-SBV2] |
| esp32 | revocable | `false` | No per-key revocation documented; single slot | CONFIRMED | "Only one signature block can be appended to the bootloader or application image in ESP32 chip revision v3.0." | [ESP32-SBV2] |
| esp32 | pq_rom | `false` | Only RSA-PSS (classical) | CONFIRMED | "An RSA-based Secure Boot verification scheme, i.e., Secure Boot v2, is implemented on ESP32 (v3.0 onwards)." | [ESP32-SBV2] |
| esp32-s2 | rom_algs | `[rsa-3072]` | RSA-3072 / RSA-PSS | CONFIRMED | "Secure Boot v2 uses RSA-PSS based app and Second Stage Bootloader verification." | [S2] |
| esp32-s2 | anchor_storage | `efuse` | Digest in eFuse key block (BLOCK_KEYX / KEY_PURPOSE_X) | CONFIRMED | "stores the SHA-256 digest of the public key" | [S2] |
| esp32-s2 | key_slots | `3` | Up to three digests | CONFIRMED | "Up to three public keys can be generated and stored in the chip during manufacturing." | [S2] |
| esp32-s2 | revocable | `true` | KEY_REVOKEX fuses, conservative or aggressive revocation | CONFIRMED | "ESP32-S2 provides the facility to permanently revoke individual public keys." | [S2] |
| esp32-s2 | pq_rom | `false` | Only RSA-PSS | CONFIRMED | "Secure Boot v2 uses RSA-PSS based app and Second Stage Bootloader verification." | [S2] |
| esp32-s3 | rom_algs | `[rsa-3072]` | RSA-3072 / RSA-PSS | CONFIRMED | "Secure Boot v2 uses RSA-PSS based app and Second Stage Bootloader verification." | [S3] |
| esp32-s3 | anchor_storage | `efuse` | Digest in eFuse key block | CONFIRMED | "stores the SHA-256 digest of the public key" | [S3] |
| esp32-s3 | key_slots | `3` | Up to three digests | CONFIRMED | "Up to three public keys can be generated and stored in the chip during manufacturing." | [S3] |
| esp32-s3 | revocable | `true` | KEY_REVOKEX fuses | CONFIRMED | "ESP32-S3 provides the facility to permanently revoke individual public keys." | [S3] |
| esp32-s3 | pq_rom | `false` | Only RSA-PSS | CONFIRMED | "Secure Boot v2 uses RSA-PSS based app and Second Stage Bootloader verification." | [S3] |
| esp32-c3 | rom_algs | `[rsa-3072]` | RSA-3072 / RSA-PSS, chip rev v0.3+ | CONFIRMED | "Secure Boot v2 is available for ESP32-C3 from chip revision v0.3 (ECO3) onwards." | [C3] |
| esp32-c3 | anchor_storage | `efuse` | Digest in eFuse key block | CONFIRMED | "stores the SHA-256 digest of the public key" | [C3] |
| esp32-c3 | key_slots | `3` | Up to three digests | CONFIRMED | "Up to three public keys can be generated and stored in the chip during manufacturing." | [C3] |
| esp32-c3 | revocable | `true` | KEY_REVOKEX fuses | CONFIRMED | "ESP32-C3 provides the facility to permanently revoke individual public keys." | [C3] |
| esp32-c3 | pq_rom | `false` | Only RSA-PSS | CONFIRMED | "Secure Boot v2 uses RSA-PSS based app and Second Stage Bootloader verification." | [C3] |
| esp32-c2 | rom_algs | `[ecdsa-p192, ecdsa-p256]` | ECDSA only: NIST P-192 and P-256; no RSA | CONFIRMED | "Each signature block contains a signature of the preceding image as well as the corresponding ECDSA-256 or ECDSA-192 public key." + "Curve ID. 1 for NIST192p curve. 2 for NIST256p curve." | [C2-v55], [IDF-RST] |
| esp32-c2 | rom_algs (RSA?) | not listed | No RSA support on C2 | CONFIRMED | "An ECC-based Secure Boot verification scheme i.e., Secure Boot v2, has been introduced on ESP32-C2." | [C2] |
| esp32-c2 | anchor_storage | `efuse` | Digest of P-192/P-256 public key in eFuse | CONFIRMED | "A digest of the ECDSA-256 or ECDSA-192 public key is stored in the eFuse." | [C2-v55] |
| esp32-c2 | key_slots | `1` | One digest/signature block | CONFIRMED | "Only one public key can be generated and stored in the chip during manufacturing." | [C2] |
| esp32-c2 | revocable | `false` | No revocation; single eFuse key block shared with flash encryption | CONFIRMED | "Only one signature block can be appended to the bootloader or application image in ESP32-C2" | [C2] |
| esp32-c2 | pq_rom | `false` | Only ECDSA P-192/P-256 | CONFIRMED | "Secure Boot v2 uses ECDSA based app and Second Stage Bootloader verification." | [C2] |
| esp32-c6 | rom_algs | `[rsa-3072, ecdsa-p256]` | RSA-3072 or ECDSA P-256 (one scheme per device) | CONFIRMED | "ESP32-C6 has provision to choose a RSA-PSS or ECDSA based Secure Boot verification scheme." | [C6] |
| esp32-c6 | anchor_storage | `efuse` | Digest in eFuse key block | CONFIRMED | "stores the SHA-256 digest of the public key" | [C6] |
| esp32-c6 | key_slots | `3` | Up to three digests | CONFIRMED | "Up to three public keys can be generated and stored in the chip during manufacturing." | [C6] |
| esp32-c6 | revocable | `true` | KEY_REVOKEX fuses | CONFIRMED | "ESP32-C6 provides the facility to permanently revoke individual public keys." | [C6] |
| esp32-c6 | pq_rom | `false` | Only RSA-3072 or ECDSA-P256 | CONFIRMED | "Only one scheme can be used per device." | [C6] |
| esp32-h2 | rom_algs | `[rsa-3072, ecdsa-p256]` | RSA-3072 or ECDSA P-256; P-384 not documented | CONFIRMED | "Each signature block contains a signature of the preceding image as well as the corresponding RSA-3072, ECDSA-256 public key." | [H2] |
| esp32-h2 | anchor_storage | `efuse` | Digest in eFuse key block | CONFIRMED | "stores the SHA-256 digest of the public key" | [H2] |
| esp32-h2 | key_slots | `3` | Up to three digests | CONFIRMED | "Up to three public keys can be generated and stored in the chip during manufacturing." | [H2] |
| esp32-h2 | revocable | `true` | KEY_REVOKEX fuses | CONFIRMED | "ESP32-H2 provides the facility to permanently revoke individual public keys." | [H2] |
| esp32-h2 | pq_rom | `false` | Only classical RSA/ECDSA | CONFIRMED | "the ECDSA based Secure Boot V2 scheme is not functional for certain input vectors and is therefore not recommended" | [H2] |
| esp32-c5 | rom_algs | `[rsa-3072, ecdsa-p256, ecdsa-p384]` | RSA-3072, ECDSA P-256, ECDSA P-384 | CONFIRMED | "ESP32-C5 also supports Secure Boot v2 with the ECDSA signature scheme using the P-384 curve." + "Curve ID. 3 for NIST384p curve" | [C5] |
| esp32-c5 | anchor_storage | `efuse` | Digest in eFuse key block | CONFIRMED | "stores the SHA-256 digest of the public key" | [C5] |
| esp32-c5 | key_slots | `3` | Up to three digests | CONFIRMED | "Up to three public keys can be generated and stored in the chip during manufacturing." | [C5] |
| esp32-c5 | revocable | `true` | KEY_REVOKEX fuses | CONFIRMED | "ESP32-C5 provides the facility to permanently revoke individual public keys." | [C5] |
| esp32-c5 | pq_rom | `false` | Only classical RSA/ECDSA | CONFIRMED | "ESP32-C5 has provision to choose a RSA-PSS or ECDSA based Secure Boot verification scheme." | [C5] |
| esp32-p4 | rom_algs | `[rsa-3072, ecdsa-p256, ecdsa-p384]` | RSA-3072, ECDSA P-256, ECDSA P-384 | CONFIRMED | "ESP32-P4 also supports Secure Boot v2 with the ECDSA signature scheme using the P-384 curve." + "Curve ID. 3 for NIST384p curve" | [P4] |
| esp32-p4 | anchor_storage | `efuse` | Digest in eFuse key block | CONFIRMED | "stores the SHA-256 digest of the public key" | [P4] |
| esp32-p4 | key_slots | `3` | Up to three digests | CONFIRMED | "Up to three public keys can be generated and stored in the chip during manufacturing." | [P4] |
| esp32-p4 | revocable | `true` | KEY_REVOKEX fuses | CONFIRMED | "ESP32-P4 provides the facility to permanently revoke individual public keys." | [P4] |
| esp32-p4 | pq_rom | `false` | Only classical RSA/ECDSA | CONFIRMED | "ESP32-P4 has provision to choose a RSA-PSS or ECDSA based Secure Boot verification scheme." | [P4] |
| raspberrypi-4 | rom_algs | `[rsa-2048]` | RSA-2048 PKCS#1 v1.5, SHA-256 | CONFIRMED | "Secure boot requires a 2048-bit RSA asymmetric keypair and the Python pycryptodome module to sign the bootloader EEPROM config and boot image." | [PI-SEC] |
| raspberrypi-4 | anchor_storage | `otp` | Hash of customer public key in SoC OTP | CONFIRMED | "Secure boot is implemented by programming the hash of the customer public key into the SoC OTP memory." | [PI4] |
| raspberrypi-4 | key_slots | `1` | One customer key hash | CONFIRMED | "the key hash cannot be changed" | [PI4] |
| raspberrypi-4 | revocable | `false` | Cannot be disabled or replaced (devkey revoke / ARB are not customer-key revocation) | CONFIRMED | "This operation cannot be undone and the key hash cannot be changed." | [PI4] |
| raspberrypi-4 | pq_rom | `false` | Only RSA-2048 | CONFIRMED | "Secure-boot requires that the SPI flash configuration and boot.img file is signed with the customer's RSA private key." | [PI-SEC] |
| raspberrypi-5 | rom_algs | `[rsa-2048]` | RSA-2048; on BCM2712 the ROM also counter-signs-checks the second stage | CONFIRMED | "The boot ROM reads a hash of your RSA 2048-bit public key stored in One-Time Programmable (OTP) memory." | [PI-ARCH] |
| raspberrypi-5 | anchor_storage | `otp` | Hash of customer public key in BCM2712 OTP | CONFIRMED | "This writes the hash of the customer public key to \"one time programmable\" (OTP) bits." | [PI5] |
| raspberrypi-5 | key_slots | `1` | One customer key hash | CONFIRMED | "The boot ROM reads a hash of your RSA 2048-bit public key stored in One-Time Programmable (OTP) memory." | [PI-ARCH] |
| raspberrypi-5 | revocable | `false` | Cannot be disabled or replaced after programming | CONFIRMED | "Once secure-boot has been enabled by programming the one-time programmable (OTP) fuses, it cannot be disabled and a different key cannot be programmed." | [PI-SEC] |
| raspberrypi-5 | pq_rom | `false` | Only RSA-2048 | CONFIRMED | "Secure boot requires a 2048-bit RSA asymmetric keypair" | [PI-SEC] |
| imx8m | rom_algs | `[rsa-2048, rsa-3072, rsa-4096]` | HABv4: RSA **1024**, 2048, 3072, 4096 | **WRONG** (missing `rsa-1024`) | "1024, 2048, 3072, and 4096 bits RSA keys length support." | [AN4581], [CST-UG] |
| imx8m | rom_algs (ECDSA?) | not listed | ECDSA P-256/384/521 only on i.MX8MP A1 (HAB 4.5+); not generic i.MX8M | CONFIRMED (generic 8M entry) | "ECDSA support is available in i.MX8MP A1 silicon rev. Application Processor." | [AN4581] |
| imx8m | anchor_storage | `efuse` | SRK table hash fused into OTP eFuses (SRK_HASH[255:0]) | CONFIRMED | "OTP hardware includes masked ROM, and electrically programmable fuses (eFuses)." | [AN4581] |
| imx8m | key_slots | `4` | SRK table holds up to four root keys | CONFIRMED | "The SRK table generated by the srktool of the CST may contain up to four separate public keys." | [AN4581] |
| imx8m | revocable | `true` | SRK_REVOKE[3:0] fuses (on i.MX6/7/RT10xx only first three) | CONFIRMED | "There are up to four SRK revoke fuse bits that map to the SRK table indexes." | [AN4581] |
| imx8m | pq_rom | `false` | HABv4 has no PQ signature support | CONFIRMED | "An RSA key pair which forms the start of the boot-time authentication chain." | [AN4581] |
| imx95 | rom_algs | `[ecdsa-p256, ecdsa-p384, ecdsa-p521, rsa-2048, rsa-3072, rsa-4096, ml-dsa-65, ml-dsa-87]` | AHAB v2: ECDSA P-256/384/521, RSA 2048/3072/4096, ML-DSA-65/87 (+Dilithium); PQC/hybrid on B0 | CONFIRMED | "Besides classic keys, the CST also supports Post-Quantum Cryptography (PQC) or hybrid keys, which are supported on i.MX 95, i.MX 952, and i.MX 937." + "p384_mldsa65, p521_dilithium5, p521_mldsa87" | [UG10158], [IMX95-RM] |
| imx95 | anchor_storage | `efuse` | SRKH and PQC_SRKH fused in OTP eFuses | CONFIRMED | "Programming the table hashes into OTP fuses establishes the device's OEM trust anchors." | [EMBETRIX], [SPSDK-AHAB] |
| imx95 | key_slots | `4` | Four keys per SRK table (plus a second 4-key PQC table in hybrid mode) | CONFIRMED | "Each Super Root Key, or SRK, table holds four public keys." | [EMBETRIX], [SPSDK-AHAB] |
| imx95 | revocable | `true` | SRK revoke mask / SRK_REVOKE fuses; all 4 revocable under AHAB | CONFIRMED | "Bit-mask to indicate which SRKs to revoke. Bit set to 1 means revoke key." | [SPSDK-AHAB], [FOUNDRIES] |
| imx95 | pq_rom | `true` | AHAB v2 hybrid ML-DSA supported from B0 silicon; A1 lacks PQC | CONFIRMED (B0 only) | "The i.MX95 B0 needs a new boot image format in order to support additional feature PQC not present in A1 even if not using PQC signature." | [IMX95-B0], [EMBETRIX] |
| esp32-c61 (not in YAML) | rom_algs | `(no entry)` | ECDSA-256 only; **no P-384**, no RSA | NOT FOUND in YAML (documented: ECDSA-256) | "Each signature block contains a signature of the preceding image as well as the corresponding ECDSA-256 public key." | [C61] |
| esp32-c61 (not in YAML) | anchor_storage | `(no entry)` | eFuse digest | NOT FOUND in YAML (documented: efuse) | "stores the SHA-256 digest of the public key" | [C61] |
| esp32-c61 (not in YAML) | key_slots | `(no entry)` | 3 digests | NOT FOUND in YAML (documented: 3) | "Up to three public keys can be generated and stored in the chip during manufacturing." | [C61] |
| esp32-c61 (not in YAML) | revocable | `(no entry)` | Revocable | NOT FOUND in YAML (documented: true) | "ESP32-C61 provides the facility to permanently revoke individual public keys." | [C61] |
| esp32-c61 (not in YAML) | pq_rom | `(no entry)` | No PQ | NOT FOUND in YAML (documented: false) | "On ESP32-C61, the ECDSA based Secure Boot V2 scheme is vulnerable for certain input vectors and is therefore not recommended for production." | [C61] |

## Findings and caveats

1. **ESP32 (original)**: Secure Boot V2 is only on chip rev v3.0+, RSA-PSS/RSA-3072, exactly one public-key digest in BLK2, and no key revocation. The YAML note is correct: on older revs Secure Boot V1 uses a 256-bit AES key in eFuse block 2 for the ROM's bootloader digest check, while the app is signed with deterministic ECDSA on NIST256p (P-256) whose public key is compiled into the second-stage bootloader: "The secure bootloader key is a 256-bit AES key that is stored in eFuse block 2." and "Curve is NIST256p." ([ESP32-SBV1]). Note that V1's ROM does **not** verify an ECDSA signature itself — it verifies a hardware digest.
2. **ESP32-C2**: ECDSA only (P-192 and P-256), one digest, not revocable. The "latest" page lists only ECDSA-256, but ESP-IDF v5.5 and the v5.5.2 Sphinx source explicitly list ECDSA-192 and `--scheme ecdsa192`; newer IDs may require enabling a locked P-192 curve mode before secure boot. No RSA on C2.
3. **ESP32-S2/S3/C3/C6/H2/C5/P4**: all use up to three digests with per-key revocation fuses. P-384 is supported on **C5 and P4 only** among those checked; **H2 and C61 have no P-384** (ECDSA-256 only), and C6 has no P-384 (ECDSA-256 only). On C5, H2, P4, and C61 the ECDSA path is documented as broken/vulnerable for certain input vectors, with RSA recommended on the chips that offer it.
4. **Raspberry Pi 4 / 5**: RSA-2048, single customer key hash in SoC OTP, irreversible; Pi 5's boot ROM additionally counter-sign-checks the second stage. All YAML values confirmed.
5. **i.MX 8M (HABv4)**: the only discrepancy found — HABv4 also supports 1024-bit RSA keys. ECDSA is not generic 8M support (i.MX8MP A1 only, HAB 4.5+), so the YAML's omission of ECDSA for generic `imx8m` is defensible. SRK table = 4 keys, SRK_REVOKE[3:0] fuses, no PQ.
6. **i.MX 95 (AHAB v2)**: all YAML values confirmed, with two qualifications: (a) PQC/hybrid requires **B0** silicon (NXP support: PQC "not present in A1"); (b) signature verification is done by the EdgeLock Enclave as immutable RoT ("ELE-AP as an immutable RoT is in charge of enforcing secure boot" — [IMX95-RM]), not solely by the boot ROM core. In hybrid mode there are two 4-key SRK tables and two root hashes (SRKH + PQC_SRKH), which is why `key_slots: 4` refers to keys per table.

## Corrections to apply

Only one WRONG field was found:

```yaml
imx8m:
  rom_algs: [rsa-1024, rsa-2048, rsa-3072, rsa-4096]
```

## Link targets

[ESP32-SBV2]: https://docs.espressif.com/projects/esp-idf/en/latest/esp32/security/secure-boot-v2.html
[ESP32-SBV1]: https://docs.espressif.com/projects/esp-idf/en/latest/esp32/security/secure-boot-v1.html
[S2]: https://docs.espressif.com/projects/esp-idf/en/latest/esp32s2/security/secure-boot-v2.html
[S3]: https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/security/secure-boot-v2.html
[C3]: https://docs.espressif.com/projects/esp-idf/en/latest/esp32c3/security/secure-boot-v2.html
[C2]: https://docs.espressif.com/projects/esp-idf/en/latest/esp32c2/security/secure-boot-v2.html
[C2-v55]: https://documentation.espressif.com/projects/esp-idf/en/v5.5/esp32c2/security/secure-boot-v2.html
[IDF-RST]: https://github.com/espressif/esp-idf/blob/v5.5.2/docs/en/security/secure-boot-v2.rst
[C6]: https://docs.espressif.com/projects/esp-idf/en/latest/esp32c6/security/secure-boot-v2.html
[H2]: https://docs.espressif.com/projects/esp-idf/en/latest/esp32h2/security/secure-boot-v2.html
[C5]: https://docs.espressif.com/projects/esp-idf/en/latest/esp32c5/security/secure-boot-v2.html
[P4]: https://docs.espressif.com/projects/esp-idf/en/latest/esp32p4/security/secure-boot-v2.html
[C61]: https://docs.espressif.com/projects/esp-idf/en/latest/esp32c61/security/secure-boot-v2.html
[PI4]: https://github.com/raspberrypi/usbboot/blob/master/secure-boot-recovery/README.md
[PI5]: https://github.com/raspberrypi/usbboot/blob/master/secure-boot-recovery5/README.md
[PI-SEC]: https://github.com/raspberrypi/usbboot/blob/master/docs/secure-boot.md
[PI-ARCH]: https://www.raspberrypi.com/documentation/security/security-architecture.html
[AN4581]: https://www.readkong.com/page/an4581-i-mx-secure-boot-on-habv4-supported-devices-2622907
[AN4581-2018]: https://community.nxp.com/pwmxy87654/attachments/pwmxy87654/imx-processors/194321/1/AN4581_2018.pdf
[CST-UG]: https://community.nxp.com/pwmxy87654/attachments/pwmxy87654/imx-processors/202591/1/CST_UG.pdf
[IMX8M-UBOOT]: https://github.com/nxp-imx/uboot-imx/blob/lf_v2026.04/doc/imx/habv4/guides/mx8m_secure_boot.txt
[UG10158]: https://docs.nxp.com/bundle/UG10158/page/topics/verifying_images_with_ahab.html
[IMX95-RM]: https://www.nxp.com/docs/en/reference-manual/IMX95RM.pdf
[IMX95-B0]: https://community.nxp.com/t5/i-MX-Processors/NXP-iMX95-new-silicon-revision-and-Yocto-Walnascar-Linux-6-12-20/td-p/2123962
[SPSDK-AHAB]: https://spsdk.readthedocs.io/en/latest/examples/ahab/imx95/imx95_ahab_sign.html
[EMBETRIX]: https://embetrix.com/2026/11/01/sec-boot-pqc
[FOUNDRIES]: https://docs.foundries.io/95/reference-manual/security/revoke-imx-keys.html
