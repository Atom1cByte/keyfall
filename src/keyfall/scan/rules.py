"""Match probe results against the community fingerprint rules.

Fingerprints produced here use the ``join(fp, records)`` input shape:
``{"vendor", "product", "version"|None, "confidence", "rule_id"}``.
"""
from __future__ import annotations

import re
from functools import lru_cache
from importlib import resources

import yaml

_FIELDS = ("ssh_banner", "http_title", "http_server", "tls_subject", "tls_issuer")
_CONF_RANK = {"low": 0, "medium": 1, "high": 2}


@lru_cache(maxsize=1)
def load_rules() -> list[dict]:
    """Load the packaged ``fingerprints.yaml`` rules (cached)."""
    text = resources.files("keyfall.data").joinpath("fingerprints.yaml").read_text(
        encoding="utf-8"
    )
    return yaml.safe_load(text) or []


def _order_key(item):
    port, _ = item
    try:
        return (0, int(port))
    except (TypeError, ValueError):
        return (1, str(port))


def _values(probe: dict, field: str) -> list[str]:
    """All observed values for a field, across every probed port."""
    values: list[str] = []
    if field == "ssh_banner":
        value = probe.get("ssh_banner")
        if value:
            values.append(str(value))
        return values
    if field.startswith("http_"):
        section, key = "http", field[5:]
    elif field.startswith("tls_"):
        section, key = "tls", field[4:]
    else:
        section, key = "", field
    entries = probe.get(section) or {}
    if isinstance(entries, dict):
        for _port, entry in sorted(entries.items(), key=_order_key):
            if isinstance(entry, dict) and entry.get(key):
                values.append(str(entry[key]))
    value = probe.get(field)  # tolerate a flattened result dict
    if value:
        values.append(str(value))
    return values


def _compile(pattern: str):
    try:
        return re.compile(pattern, re.IGNORECASE)
    except (re.error, TypeError):
        return None


def match(probe_result: dict, rules: list[dict] | None = None) -> list[dict]:
    """Return join()-style fingerprints, sorted by confidence high to low.

    Every field listed in a rule's ``match`` map must match (AND); at least one
    field is required. Invalid regexes or rules with no matchable fields are
    ignored. When an optional ``version`` rule is present, the version is
    extracted from its ``from`` field using the named ``(?P<version>)`` group.
    """
    if rules is None:
        rules = load_rules()
    found: list[dict] = []
    for rule in rules or []:
        checks = rule.get("match") or {}
        if not isinstance(checks, dict) or not checks:
            continue
        patterns = [
            (field, _compile(pattern))
            for field, pattern in checks.items()
            if isinstance(pattern, str)
        ]
        patterns = [(f, rx) for f, rx in patterns if rx is not None]
        if not patterns or len(patterns) != len(checks):
            continue
        if not all(
            any(rx.search(value) for value in _values(probe_result, field))
            for field, rx in patterns
        ):
            continue

        version = None
        vspec = rule.get("version") or {}
        if isinstance(vspec, dict) and vspec.get("from") and vspec.get("regex"):
            vrx = _compile(vspec["regex"])
            if vrx is not None:
                for value in _values(probe_result, str(vspec["from"])):
                    mo = vrx.search(value)
                    if mo:
                        version = mo.groupdict().get("version")
                        if version is None and mo.lastindex:
                            version = mo.group(mo.lastindex)
                        version = version.strip() if isinstance(version, str) else None
                        break
        found.append(
            {
                "vendor": rule.get("vendor"),
                "product": rule.get("product"),
                "version": version,
                "confidence": rule.get("confidence", "low"),
                "rule_id": rule.get("id"),
            }
        )

    found.sort(key=lambda fp: -_CONF_RANK.get(fp.get("confidence"), 0))
    return found
