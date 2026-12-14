from keyfall.classify import chip_table, classify
from keyfall.model import FIXABILITY, PQ_PATH, Anchor, FirmwareReport, ImageInfo, validate_anchor


def rep(chip, *anchors, signed=True):
    return FirmwareReport("a" * 64, "img.bin",
                          images=[ImageInfo("esp-idf-app", chip_family=chip, signed=signed)] if chip else [],
                          anchors=list(anchors))


def test_chip_table_entries_are_well_formed():
    for name, row in chip_table().items():
        for f in ("rom_algs", "anchor_storage", "key_slots", "revocable", "pq_rom", "verified", "source"):
            assert f in row, (name, f)
        for alg in row["rom_algs"]:
            assert not validate_anchor(Anchor("secure-boot", alg)), (name, alg)


def test_single_slot_p256_root_is_unfixable_and_has_no_pq_path():
    r = classify(rep("esp32-c2", Anchor("secure-boot", "ecdsa-p256", storage="efuse")))
    assert r.fixability == "unfixable-in-silicon"
    assert r.pq_path == "no"
    assert r.anchors[0].rekeyable == "no"


def test_spare_revocable_slot_with_rsa_rom_is_limited():
    r = classify(rep("esp32-c6", Anchor("secure-boot", "ecdsa-p256", storage="efuse")))
    assert r.fixability == "fixable-limited"
    assert r.anchors[0].rekeyable == "limited" and r.anchors[0].spare_slots == 2
    assert "rsa-3072" in r.reasons[0]


def test_rsa_root_not_affected_but_still_no_pq_path():
    r = classify(rep("esp32-s3", Anchor("secure-boot", "rsa-3072", storage="efuse")))
    assert r.fixability == "not-affected"
    assert r.pq_path == "no"


def test_pq_capable_rom():
    r = classify(rep("imx95", Anchor("secure-boot", "ecdsa-p384", storage="efuse")))
    assert r.pq_path == "yes"


def test_filesystem_update_key_on_ed25519_is_fixable_by_update():
    r = classify(rep(None, Anchor("package-signing", "ed25519", storage="filesystem", rekeyable="yes")))
    assert r.fixability == "fixable-by-update"
    assert r.pq_path == "unknown"


def test_unknown_chip_with_weak_silicon_anchor_is_unknown():
    r = classify(rep("mystery-soc", Anchor("secure-boot", "ecdsa-p256", storage="efuse")))
    assert r.fixability == "unknown"
    assert any("not in chip table" in w for w in r.warnings)


def test_no_anchors_is_unknown_not_safe():
    r = classify(rep(None))
    assert r.fixability == "unknown"


def test_values_stay_in_enums():
    for chip in ("esp32-c2", "esp32-c6", "imx95", None):
        r = classify(rep(chip, Anchor("secure-boot", "ecdsa-p256", storage="efuse")))
        assert r.fixability in FIXABILITY and r.pq_path in PQ_PATH
