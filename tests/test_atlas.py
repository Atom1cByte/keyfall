"""Tests for the atlas schema, bundle, and join layers."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from keyfall.atlas.bundle import (
    BundleError,
    build_bundle,
    generate_keypair,
    load_dir,
    sign_bundle,
    verify_bundle,
)
from keyfall.atlas.join import JoinResult, device_action, join
from keyfall.atlas.schema import validate, version_in_range


def _anchor(**kwargs) -> dict:
    base = {
        "purpose": "update",
        "alg": "ecdsa-p256",
        "storage": "flash",
        "rekeyable": "yes",
        "location": "keys/update.pem",
        "source": "pem",
        "key_sha256": "a" * 64,
        "subject": "test",
        "notes": [],
    }
    base.update(kwargs)
    return base


def _report(**kwargs) -> dict:
    base = {
        "image_sha256": "b" * 64,
        "image_name": "firmware.bin",
        "images": [],
        "anchors": [_anchor()],
        "verdicts": [],
        "fixability": "fixable-by-update",
        "reasons": [],
        "warnings": [],
    }
    base.update(kwargs)
    return base


def _model_record(**kwargs) -> dict:
    base = {
        "kind": "model",
        "id": "acme/router-x",
        "vendor": "acme",
        "model": "router-x",
        "chip_family": "esp32",
        "fingerprints": ["ssh-banner-acme"],
        "anchors": [_anchor(purpose="secure-boot", rekeyable="no", alg="ecdsa-p256")],
        "sources": ["https://example.com/docs"],
        "contributor": "tester",
        "date": "2026-12-05",
    }
    base.update(kwargs)
    return base


def _firmware_record(**kwargs) -> dict:
    base = {
        "kind": "firmware",
        "id": "acme/router-x/v9.2",
        "model_id": "acme/router-x",
        "versions": ">=9.1,<9.3",
        "image_sha256": ["c" * 64],
        "report": _report(),
        "contributor": "tester",
        "date": "2026-12-05T12:00:00Z",
    }
    base.update(kwargs)
    return base


class TestSchemaValidate:
    def test_good_model_and_firmware(self):
        assert validate(_model_record()) == []
        assert validate(_firmware_record()) == []

    def test_bad_kind_and_missing_fields(self):
        errs = validate({"kind": "widget"})
        assert any("unknown kind" in e for e in errs)

        errs = validate({"kind": "model", "id": "x/y"})
        assert any("missing" in e for e in errs)

    def test_bad_id_vendor_model_mismatch(self):
        rec = _model_record(id="wrong/id")
        assert any("must equal vendor/model" in e for e in validate(rec))

    def test_bad_anchor_and_report(self):
        rec = _model_record(anchors=[{"purpose": "nope", "alg": "ed25519"}])
        assert any("bad purpose" in e for e in validate(rec))

        fw = _firmware_record(report=_report(fixability="broken"))
        assert any("bad fixability" in e for e in validate(fw))

    def test_bad_sha256_and_date(self):
        fw = _firmware_record(image_sha256=["not-hex"])
        assert any("invalid sha256" in e for e in validate(fw))

        rec = _model_record(date="2026/12/05")
        assert any("invalid ISO date" in e for e in validate(rec))

    def test_bad_firmware_id_prefix(self):
        fw = _firmware_record(id="other/model/v1")
        assert any("must start with model_id" in e for e in validate(fw))


class TestVersionRange:
    @pytest.mark.parametrize(
        ("version", "spec", "expected"),
        [
            ("9.2", ">=9.1,<9.3", True),
            ("9.0", ">=9.1,<9.3", False),
            ("9.10", ">=9.9", True),
            ("9.9", ">=9.10", False),
            ("1.2.3", "==1.2.3", True),
            ("1.2.4", "==1.2.3", False),
            ("anything", "*", True),
            ("0.1-rc1", ">=0.1-rc1", True),
        ],
    )
    def test_version_in_range(self, version, spec, expected):
        assert version_in_range(version, spec) is expected


class TestBundle:
    def test_round_trip_sign_verify(self, tmp_path: Path):
        records = [_model_record(), _firmware_record()]
        bundle_path = tmp_path / "atlas.json"
        build_bundle(records, bundle_path)
        priv_path, pub_path = generate_keypair(tmp_path / "keys")
        sign_bundle(bundle_path, priv_path)
        pub = pub_path.read_bytes()
        got = verify_bundle(bundle_path, pub)
        assert len(got) == 2
        assert got[0]["kind"] == "model"

    def test_tamper_rejects(self, tmp_path: Path):
        bundle_path = tmp_path / "atlas.json"
        build_bundle([_model_record()], bundle_path)
        priv_path, pub_path = generate_keypair(tmp_path / "keys")
        sign_bundle(bundle_path, priv_path)
        data = bytearray(bundle_path.read_bytes())
        data[-2] ^= 0x01
        bundle_path.write_bytes(bytes(data))
        with pytest.raises(BundleError, match="verification failed"):
            verify_bundle(bundle_path, pub_path.read_bytes())

    def test_wrong_key_rejects(self, tmp_path: Path):
        bundle_path = tmp_path / "atlas.json"
        build_bundle([_model_record()], bundle_path)
        priv_path, _ = generate_keypair(tmp_path / "keys1")
        _, other_pub = generate_keypair(tmp_path / "keys2")
        sign_bundle(bundle_path, priv_path)
        with pytest.raises(BundleError, match="key_id"):
            verify_bundle(bundle_path, other_pub.read_bytes())

    def test_load_dir_validates(self, tmp_path: Path):
        d = tmp_path / "atlas_tree"
        d.mkdir()
        (d / "good.json").write_text(json.dumps(_model_record()), encoding="utf-8")
        sub = d / "vendor"
        sub.mkdir()
        (sub / "fw.json").write_text(json.dumps(_firmware_record()), encoding="utf-8")
        loaded = load_dir(d)
        assert len(loaded) == 2

        (d / "bad.json").write_text('{"kind":"model"}', encoding="utf-8")
        with pytest.raises(ValueError, match="bad.json"):
            load_dir(d)


class TestJoin:
    def _records(self):
        return [
            _model_record(),
            _firmware_record(versions=">=9.0,<10.0"),
            _firmware_record(
                id="acme/router-x/v10.0",
                versions=">=10.0",
                report=_report(fixability="unfixable-in-silicon"),
            ),
        ]

    def test_join_version_known(self):
        fp = {
            "vendor": "acme",
            "product": "router-x",
            "version": "9.2",
            "confidence": "high",
            "rule_id": "ssh-banner-acme",
        }
        result = join(fp, self._records())
        assert result.model_record is not None
        assert result.version_known
        assert len(result.firmware_records) == 1
        assert result.firmware_records[0]["id"] == "acme/router-x/v9.2"

    def test_join_version_unknown_lists_all(self):
        fp = {
            "vendor": "acme",
            "product": "router-x",
            "version": None,
            "confidence": "medium",
            "rule_id": "ssh-banner-acme",
        }
        result = join(fp, self._records())
        assert len(result.firmware_records) == 2
        assert any("version unknown" in n for n in result.notes)

    def test_join_low_confidence_no_model(self):
        fp = {
            "vendor": "acme",
            "product": "router-x",
            "version": "9.2",
            "confidence": "low",
            "rule_id": "ssh-banner-acme",
        }
        result = join(fp, self._records())
        assert result.model_record is None

    def test_join_vendor_product_match_without_rule(self):
        fp = {
            "vendor": "ACME",
            "product": "Router-X",
            "version": "9.2",
            "confidence": "medium",
            "rule_id": "other",
        }
        result = join(fp, self._records())
        assert result.model_record is not None

    def test_join_no_match(self):
        fp = {
            "vendor": "nobody",
            "product": "device",
            "version": "1.0",
            "confidence": "high",
            "rule_id": "x",
        }
        result = join(fp, self._records())
        assert result.model_record is None
        assert result.firmware_records == []


class TestDeviceAction:
    def test_severity_replace_beats_gateway_and_patch(self):
        model = _model_record(
            anchors=[
                _anchor(
                    purpose="secure-boot",
                    alg="ecdsa-p256",
                    rekeyable="no",
                )
            ]
        )
        fw = _firmware_record(
            report=_report(
                anchors=[
                    _anchor(purpose="update", alg="ecdsa-p256", rekeyable="limited")
                ]
            )
        )
        jr = JoinResult(model_record=model, firmware_records=[fw], version_known=True)
        out = device_action(jr, wire={"pq_kex": False})
        assert out["action"] == "replace"
        assert any("not rekeyable" in r for r in out["reasons"])
        assert any("PQ key exchange" in r for r in out["reasons"])
        assert any("rekeyable limited" in r for r in out["reasons"])

    def test_gateway_when_no_replace(self):
        model = _model_record(anchors=[_anchor(purpose="tls-server", alg="ml-dsa-65")])
        jr = JoinResult(model_record=model, firmware_records=[], version_known=False)
        out = device_action(jr, wire={"pq_kex": False})
        assert out["action"] == "gateway"

    def test_unknown_no_model(self):
        jr = JoinResult(model_record=None, firmware_records=[], version_known=False)
        out = device_action(jr)
        assert out["action"] == "unknown"

    def test_ok_clean_device(self):
        model = _model_record(anchors=[_anchor(purpose="tls-server", alg="ml-dsa-65")])
        fw = _firmware_record(report=_report(anchors=[_anchor(alg="ml-dsa-65")]))
        jr = JoinResult(model_record=model, firmware_records=[fw], version_known=True)
        out = device_action(jr, wire={"pq_kex": True})
        assert out["action"] == "ok"
        assert out["reasons"] == []

def test_fused_rsa_does_not_force_replace_but_reports_no_pq_path():
    model = _model_record(anchors=[_anchor(purpose="secure-boot", alg="rsa-3072", rekeyable="no")])
    jr = JoinResult(model_record=model, firmware_records=[], version_known=True)
    out = device_action(jr, wire={"pq_kex": True})
    assert out["action"] == "ok"
    assert any("no post-quantum path" in r for r in out["reasons"])


def test_forgeable_twin_verdict_escalates_to_patch():
    rep = _report(anchors=[])
    rep["verdicts"] = [{"test": "unsigned", "result": "forgeable", "twin": "u-boot-sandbox@v2024.10",
                        "twin_scope": "bootloader", "evidence_sha256": "", "detail": ""}]
    jr = JoinResult(model_record=_model_record(anchors=[]), firmware_records=[_firmware_record(report=rep)], version_known=True)
    out = device_action(jr, wire=None)
    assert out["action"] == "patch"
    assert any("unsigned accepted" in r for r in out["reasons"])
