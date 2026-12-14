"""Atlas record schema validation and firmware version range matching."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from keyfall.model import (
    FIXABILITY,
    TWIN_SCOPES,
    VERDICTS,
    Anchor,
    validate_anchor,
)

_KINDS = ("model", "firmware")
_CONFIDENCE = ("low", "medium", "high")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ISO_DATE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?)?$"
)


def _require_str(record: dict, key: str, errors: list[str]) -> str | None:
    if key not in record:
        errors.append(f"missing {key!r}")
        return None
    val = record[key]
    if not isinstance(val, str):
        errors.append(f"{key!r} must be a string")
        return None
    return val


def _require_list(record: dict, key: str, errors: list[str]) -> list | None:
    if key not in record:
        errors.append(f"missing {key!r}")
        return None
    val = record[key]
    if not isinstance(val, list):
        errors.append(f"{key!r} must be a list")
        return None
    return val


def _check_sha256(value: str, field: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        errors.append(f"{field}: invalid sha256 hex {value!r}")


def _check_iso_date(value: str, field: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not _ISO_DATE_RE.match(value):
        errors.append(f"{field}: invalid ISO date {value!r}")
        return
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        errors.append(f"{field}: invalid ISO date {value!r}")


def _validate_anchor_dict(a: Any, prefix: str) -> list[str]:
    errs: list[str] = []
    if not isinstance(a, dict):
        return [f"{prefix}: anchor must be an object"]
    try:
        anchor = Anchor(
            purpose=a.get("purpose", ""),
            alg=a.get("alg", ""),
            storage=a.get("storage", "unknown"),
            rekeyable=a.get("rekeyable", "unknown"),
            location=a.get("location", ""),
            source=a.get("source", ""),
            key_sha256=a.get("key_sha256", ""),
            subject=a.get("subject", ""),
            notes=a.get("notes", []) if isinstance(a.get("notes"), list) else [],
            spare_slots=a.get("spare_slots"),
        )
    except TypeError as exc:
        return [f"{prefix}: {exc}"]
    for msg in validate_anchor(anchor):
        errs.append(f"{prefix}: {msg}")
    return errs


def _validate_verdict(v: Any, prefix: str) -> list[str]:
    errs: list[str] = []
    if not isinstance(v, dict):
        return [f"{prefix}: verdict must be an object"]
    for key in ("test", "result", "twin", "twin_scope"):
        if key not in v:
            errs.append(f"{prefix}: missing verdict {key!r}")
    if "result" in v and v["result"] not in VERDICTS:
        errs.append(f"{prefix}: bad verdict result {v['result']!r}")
    if "twin_scope" in v and v["twin_scope"] not in TWIN_SCOPES:
        errs.append(f"{prefix}: bad twin_scope {v['twin_scope']!r}")
    if "evidence_sha256" in v and v["evidence_sha256"]:
        _check_sha256(v["evidence_sha256"], f"{prefix}.evidence_sha256", errs)
    return errs


def _validate_image_info(img: Any, prefix: str) -> list[str]:
    errs: list[str] = []
    if not isinstance(img, dict):
        return [f"{prefix}: image info must be an object"]
    if "format" not in img or not isinstance(img["format"], str):
        errs.append(f"{prefix}: missing or invalid format")
    if "sig_algs" in img:
        if not isinstance(img["sig_algs"], list):
            errs.append(f"{prefix}: sig_algs must be a list")
        else:
            from keyfall.model import ALGS

            for alg in img["sig_algs"]:
                if alg not in ALGS:
                    errs.append(f"{prefix}: bad sig_alg {alg!r}")
    return errs


def _validate_firmware_report(report: Any, prefix: str = "report") -> list[str]:
    errs: list[str] = []
    if not isinstance(report, dict):
        return [f"{prefix} must be an object"]
    for key in ("image_sha256", "image_name"):
        if key not in report:
            errs.append(f"{prefix}: missing {key!r}")
    if "image_sha256" in report:
        _check_sha256(report["image_sha256"], f"{prefix}.image_sha256", errs)
    if "fixability" in report and report["fixability"] not in FIXABILITY:
        errs.append(f"{prefix}: bad fixability {report['fixability']!r}")
    if "anchors" in report:
        if not isinstance(report["anchors"], list):
            errs.append(f"{prefix}: anchors must be a list")
        else:
            for i, a in enumerate(report["anchors"]):
                errs.extend(_validate_anchor_dict(a, f"{prefix}.anchors[{i}]"))
    if "verdicts" in report:
        if not isinstance(report["verdicts"], list):
            errs.append(f"{prefix}: verdicts must be a list")
        else:
            for i, v in enumerate(report["verdicts"]):
                errs.extend(_validate_verdict(v, f"{prefix}.verdicts[{i}]"))
    if "images" in report:
        if not isinstance(report["images"], list):
            errs.append(f"{prefix}: images must be a list")
        else:
            for i, img in enumerate(report["images"]):
                errs.extend(_validate_image_info(img, f"{prefix}.images[{i}]"))
    for list_key in ("reasons", "warnings"):
        if list_key in report and not isinstance(report[list_key], list):
            errs.append(f"{prefix}: {list_key} must be a list")
    return errs


def _validate_model_record(record: dict) -> list[str]:
    errs: list[str] = []
    kind = _require_str(record, "kind", errs)
    if kind is not None and kind != "model":
        errs.append(f"kind must be 'model', got {kind!r}")

    rec_id = _require_str(record, "id", errs)
    vendor = _require_str(record, "vendor", errs)
    model = _require_str(record, "model", errs)
    _require_str(record, "chip_family", errs)
    contributor = _require_str(record, "contributor", errs)
    date = _require_str(record, "date", errs)
    if date:
        _check_iso_date(date, "date", errs)

    fps = _require_list(record, "fingerprints", errs)
    if fps is not None:
        for i, fp in enumerate(fps):
            if not isinstance(fp, str):
                errs.append(f"fingerprints[{i}] must be a string")

    sources = _require_list(record, "sources", errs)
    if sources is not None:
        for i, url in enumerate(sources):
            if not isinstance(url, str):
                errs.append(f"sources[{i}] must be a string")

    anchors = _require_list(record, "anchors", errs)
    if anchors is not None:
        for i, a in enumerate(anchors):
            errs.extend(_validate_anchor_dict(a, f"anchors[{i}]"))

    if vendor and model and rec_id and rec_id != f"{vendor}/{model}":
        errs.append(f"id {rec_id!r} must equal vendor/model ({vendor}/{model})")

    if contributor is None:
        pass
    return errs


def _validate_firmware_record(record: dict) -> list[str]:
    errs: list[str] = []
    kind = _require_str(record, "kind", errs)
    if kind is not None and kind != "firmware":
        errs.append(f"kind must be 'firmware', got {kind!r}")

    rec_id = _require_str(record, "id", errs)
    model_id = _require_str(record, "model_id", errs)
    versions = _require_str(record, "versions", errs)
    _require_str(record, "contributor", errs)
    date = _require_str(record, "date", errs)
    if date:
        _check_iso_date(date, "date", errs)

    if versions:
        _validate_version_spec(versions, errs)

    hashes = _require_list(record, "image_sha256", errs)
    if hashes is not None:
        if not hashes:
            errs.append("image_sha256 must be non-empty")
        for i, h in enumerate(hashes):
            _check_sha256(h, f"image_sha256[{i}]", errs)

    if "report" not in record:
        errs.append("missing 'report'")
    else:
        errs.extend(_validate_firmware_report(record["report"]))

    if model_id and rec_id and not rec_id.startswith(f"{model_id}/"):
        errs.append(f"id {rec_id!r} must start with model_id {model_id!r} + '/'")

    return errs


def _validate_version_spec(spec: str, errors: list[str]) -> None:
    if spec.strip() == "*":
        return
    for clause in spec.split(","):
        clause = clause.strip()
        if not clause:
            errors.append(f"empty version range clause in {spec!r}")
            continue
        if clause == "*":
            continue
        for op in ("==", ">=", "<=", ">", "<"):
            if clause.startswith(op):
                ver = clause[len(op) :].strip()
                if not ver:
                    errors.append(f"empty version in clause {clause!r}")
                break
        else:
            errors.append(f"invalid version range clause {clause!r}")


def validate(record: dict) -> list[str]:
    """Return a list of validation errors for an atlas JSON record."""
    if not isinstance(record, dict):
        return ["record must be a JSON object"]
    kind = record.get("kind")
    if kind == "model":
        return _validate_model_record(record)
    if kind == "firmware":
        return _validate_firmware_record(record)
    if kind is None:
        return ["missing 'kind'"]
    return [f"unknown kind {kind!r}"]


def _version_tuple(version: str) -> tuple[tuple[int, str], ...]:
    parts: list[tuple[int, str]] = []
    for segment in version.split("."):
        idx = 0
        while idx < len(segment) and segment[idx].isdigit():
            idx += 1
        if idx == 0:
            parts.append((0, segment))
        else:
            parts.append((int(segment[:idx]), segment[idx:]))
    return tuple(parts)


def _compare_versions(left: str, right: str) -> int:
    a = _version_tuple(left)
    b = _version_tuple(right)
    max_len = max(len(a), len(b))
    for i in range(max_len):
        pa = a[i] if i < len(a) else (0, "")
        pb = b[i] if i < len(b) else (0, "")
        if pa[0] != pb[0]:
            return -1 if pa[0] < pb[0] else 1
        if pa[1] != pb[1]:
            return -1 if pa[1] < pb[1] else 1
    return 0


def version_in_range(version: str, spec: str) -> bool:
    """True if version satisfies the comma-separated range spec."""
    spec = spec.strip()
    if spec == "*":
        return True
    for clause in spec.split(","):
        clause = clause.strip()
        if clause == "*":
            continue
        for op in ("==", ">=", "<=", ">", "<"):
            if clause.startswith(op):
                bound = clause[len(op) :].strip()
                cmp = _compare_versions(version, bound)
                if op == "==" and cmp != 0:
                    return False
                if op == ">=" and cmp < 0:
                    return False
                if op == "<=" and cmp > 0:
                    return False
                if op == ">" and cmp <= 0:
                    return False
                if op == "<" and cmp >= 0:
                    return False
                break
        else:
            return False
    return True