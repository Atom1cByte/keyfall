"""Join device fingerprints to atlas records and derive actions."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from keyfall.atlas.schema import version_in_range
from keyfall.model import FIXABILITY, alg_risk

_CONF_RANK = {"low": 0, "medium": 1, "high": 2}
_FIXABILITY_WORST_ORDER = (
    "unfixable-in-silicon",
    "unknown",
    "fixable-limited",
    "fixable-by-update",
    "not-affected",
)

_REPLACE_PURPOSES = {"secure-boot", "update", "recovery"}
_PATCH_PURPOSES = _REPLACE_PURPOSES | {"package-signing"}
_SEVERITY = ("replace", "gateway", "patch", "unknown", "ok")


@dataclass
class JoinResult:
    model_record: dict | None
    firmware_records: list[dict] = field(default_factory=list)
    version_known: bool = False
    worst: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def _confidence_ok(fp: dict) -> bool:
    c = fp.get("confidence", "low")
    return _CONF_RANK.get(c, 0) >= _CONF_RANK["medium"]


def _model_matches(fp: dict, record: dict) -> bool:
    if record.get("kind") != "model":
        return False
    rule_id = fp.get("rule_id")
    fps = record.get("fingerprints") or []
    if isinstance(rule_id, str) and rule_id in fps:
        return True
    vendor = fp.get("vendor")
    product = fp.get("product")
    if isinstance(vendor, str) and isinstance(product, str):
        rv = record.get("vendor", "")
        rm = record.get("model", "")
        if rv.lower() == vendor.lower() and rm.lower() == product.lower():
            return True
    return False


def _worst_fixability(records: list[dict]) -> str:
    rank = {v: i for i, v in enumerate(_FIXABILITY_WORST_ORDER)}
    worst = "not-affected"
    worst_i = rank[worst]
    for rec in records:
        report = rec.get("report") or {}
        fix = report.get("fixability", "unknown")
        if fix not in FIXABILITY:
            fix = "unknown"
        fi = rank.get(fix, rank["unknown"])
        if fi < worst_i:
            worst_i = fi
            worst = fix
    return worst


def _summarize_worst(model: dict | None, firmware_records: list[dict]) -> dict[str, Any]:
    return {
        "fixability": _worst_fixability(firmware_records) if firmware_records else "unknown",
        "model_id": model.get("id") if model else None,
        "firmware_count": len(firmware_records),
    }


def join(fp: dict, records: list[dict]) -> JoinResult:
    """Match a device fingerprint against loaded atlas records."""
    notes: list[str] = []
    version = fp.get("version")
    version_known = isinstance(version, str) and version != ""

    model_record: dict | None = None
    if _confidence_ok(fp):
        for rec in records:
            if _model_matches(fp, rec):
                model_record = rec
                break
    elif any(_model_matches(fp, rec) for rec in records if rec.get("kind") == "model"):
        notes.append("model fingerprint hit below medium confidence; no model match")

    firmware_records: list[dict] = []
    if model_record is not None:
        model_id = model_record["id"]
        candidates = [
            r
            for r in records
            if r.get("kind") == "firmware" and r.get("model_id") == model_id
        ]
        if version_known:
            firmware_records = [
                r for r in candidates if version_in_range(version, r.get("versions", ""))
            ]
        else:
            firmware_records = list(candidates)
            if candidates:
                notes.append(
                    f"version unknown: worst case across {len(candidates)} versions"
                )

    worst = _summarize_worst(model_record, firmware_records)
    return JoinResult(
        model_record=model_record,
        firmware_records=firmware_records,
        version_known=version_known,
        worst=worst,
        notes=notes,
    )


def _iter_anchors(join_result: JoinResult) -> list[tuple[str, dict]]:
    items: list[tuple[str, dict]] = []
    if join_result.model_record:
        for a in join_result.model_record.get("anchors") or []:
            if isinstance(a, dict):
                items.append(("model", a))
    for fw in join_result.firmware_records:
        report = fw.get("report") or {}
        for a in report.get("anchors") or []:
            if isinstance(a, dict):
                items.append(("firmware", a))
    return items


def _anchor_triggers_replace(origin: str, anchor: dict) -> str | None:
    # Only NSA-flagged curves force replacement. Fused RSA is acceptable as an interim
    # (PP-26-4956 does not flag RSA); it is reported as "no PQ path" without escalating.
    risk = alg_risk(anchor.get("alg", "unknown"))
    if risk != "weak-curve":
        return None
    if anchor.get("rekeyable") != "no":
        return None
    if anchor.get("purpose") not in _REPLACE_PURPOSES:
        return None
    return f"{origin} anchor {anchor.get('purpose')}: {risk} alg, not rekeyable"


def _anchor_triggers_patch(anchor: dict) -> str | None:
    risk = alg_risk(anchor.get("alg", "unknown"))
    if risk not in ("weak-curve", "classical"):
        return None
    if anchor.get("rekeyable") not in ("yes", "limited"):
        return None
    if anchor.get("purpose") not in _PATCH_PURPOSES:
        return None
    return f"firmware anchor {anchor.get('purpose')}: {risk} alg, rekeyable {anchor.get('rekeyable')}"


def _verdict_triggers_unknown(join_result: JoinResult) -> list[str]:
    reasons: list[str] = []
    for fw in join_result.firmware_records:
        report = fw.get("report") or {}
        for v in report.get("verdicts") or []:
            if isinstance(v, dict) and v.get("result") == "unknown":
                reasons.append(f"verdict {v.get('test')}: unknown result")
    return reasons


def device_action(
    join_result: JoinResult,
    wire: dict | None = None,
) -> dict[str, Any]:
    """Headline action is the most severe; all matching reasons are listed."""
    reasons: list[str] = []
    severities: set[str] = set()

    if join_result.model_record is None:
        reasons.append("no model match in atlas")
        severities.add("unknown")

    for fw in join_result.firmware_records:
        report = fw.get("report") or {}
        if report.get("fixability") == "unfixable-in-silicon":
            reasons.append(f"firmware {fw.get('id')}: unfixable-in-silicon")
            severities.add("replace")

    for origin, anchor in _iter_anchors(join_result):
        msg = _anchor_triggers_replace(origin, anchor)
        if msg:
            reasons.append(msg)
            severities.add("replace")
    for origin, anchor in _iter_anchors(join_result):
        if origin == "firmware":
            msg = _anchor_triggers_patch(anchor)
            if msg:
                reasons.append(msg)
                severities.add("patch")

    for origin, anchor in _iter_anchors(join_result):
        risk = alg_risk(anchor.get("alg", "unknown"))
        if risk == "weak-curve" and anchor.get("rekeyable") == "unknown":
            reasons.append(f"{origin} anchor: weak-curve alg, rekeyable unknown")
            severities.add("unknown")

    for origin, anchor in _iter_anchors(join_result):
        if (alg_risk(anchor.get("alg", "unknown")) == "classical" and anchor.get("rekeyable") == "no"
                and anchor.get("purpose") in _REPLACE_PURPOSES):
            reasons.append(f"{origin} anchor {anchor.get('purpose')}: fused {anchor.get('alg')} — "
                           "acceptable for now, but no post-quantum path; plan replacement at end of life")
    for fw in join_result.firmware_records:
        for v in (fw.get("report") or {}).get("verdicts") or []:
            if isinstance(v, dict) and v.get("result") == "forgeable":
                reasons.append(f"twin proved {v.get('test')} accepted ({v.get('twin')}, {v.get('twin_scope')})")
                severities.add("patch")
    for msg in _verdict_triggers_unknown(join_result):
        reasons.append(msg)
        severities.add("unknown")

    if wire is not None and wire.get("pq_kex") is False:
        reasons.append("wire handshake has no PQ key exchange")
        severities.add("gateway")

    action = "ok"
    for sev in _SEVERITY:
        if sev in severities:
            action = sev
            break

    return {"action": action, "reasons": reasons}