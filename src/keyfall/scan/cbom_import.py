"""Import wire findings from a CycloneDX 1.6 CBOM produced by pqc-doctor.

Property names in third-party CBOMs are not stable, so this loader is
defensive: it looks at all property values, all cryptoProperties strings and
all referenced algorithm components of each protocol component.

Conservative aggregation choice: a host is marked ``pq_kex=True`` only when
*every* TLS/SSH protocol seen on that host offers ML-KEM. A single protocol
without ML-KEM makes the whole host ``False`` — that classical handshake is
the downgrade path, so a host is only as post-quantum as its weakest protocol.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

_MLKEM = re.compile(r"ML[-_]?KEM", re.IGNORECASE)


def _all_components(doc: dict):
    """Yield every component, including nested ones, from the CBOM."""
    def visit(items):
        for component in items or []:
            if isinstance(component, dict):
                yield component
                yield from visit(component.get("components"))

    return visit(doc.get("components"))


def _properties(component: dict) -> dict:
    out: dict = {}
    for prop in component.get("properties") or []:
        if isinstance(prop, dict) and "name" in prop:
            out[str(prop["name"])] = prop.get("value")
    return out


def _host_from(value) -> str:
    """Strip scheme, path, brackets and port from a target string."""
    text = str(value or "").strip()
    if "://" in text:
        text = urlsplit(text).hostname or ""
    elif text.startswith("["):  # bracketed IPv6, optionally with :port
        text = text[1:].split("]", 1)[0]
    elif text.count(":") == 1:  # host:port
        text = text.split(":", 1)[0]
    return text.strip().strip("/").lower()


def _protocol_name(component: dict) -> str:
    cp = component.get("cryptoProperties") or {}
    pp = cp.get("protocolProperties") or {} if isinstance(cp, dict) else {}
    if isinstance(pp, dict):
        name = pp.get("protocol") or pp.get("name")
        if isinstance(name, str) and name.strip():
            return name.strip()
    return str(component.get("name") or "protocol")


def _strings(obj):
    """Recursively yield every string key and value in a JSON-like object."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str):
                yield key
            yield from _strings(value)
    elif isinstance(obj, list):
        for value in obj:
            yield from _strings(value)


def _has_mlkem(component: dict, bomrefs: dict, doc: dict) -> bool:
    """Check this protocol and every component it references for ML-KEM."""
    pending = [component]
    seen: set[int] = set()
    strings: list[str] = []
    while pending:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        own_strings = list(_strings(item))
        strings.extend(own_strings)

        bref = item.get("bom-ref") if isinstance(item, dict) else None
        if isinstance(bref, str):
            for dep in doc.get("dependencies") or []:
                if isinstance(dep, dict) and dep.get("ref") == bref:
                    for target in dep.get("dependsOn") or []:
                        strings.append(str(target))
                        if target in bomrefs:
                            pending.append(bomrefs[target])
        for text in own_strings:
            target = bomrefs.get(text.strip())
            if target is not None:
                pending.append(target)
    return any(_MLKEM.search(text) for text in strings)


def load_wire(path) -> dict[str, dict]:
    """Load a CBOM and return ``{host: {pq_kex, source, protocols}}``.

    ``protocols`` is the list of protocol labels observed for the host; the
    per-host ``pq_kex`` is False if any one of them lacks ML-KEM.
    """
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    components = list(_all_components(doc))
    bomrefs = {
        str(c["bom-ref"]): c
        for c in components
        if isinstance(c.get("bom-ref"), str)
    }

    hosts: dict[str, dict] = {}
    for component in components:
        cp = component.get("cryptoProperties")
        if not isinstance(cp, dict) or str(cp.get("assetType", "")).lower() != "protocol":
            continue
        props = _properties(component)
        raw_target = next(
            (value for name, value in props.items() if name.lower() == "pqc-doctor:target"),
            None,
        )
        if raw_target is None:
            raw_target = component.get("name")
        host = _host_from(raw_target)
        if not host:
            continue

        pq_kex = _has_mlkem(component, bomrefs, doc)
        entry = hosts.setdefault(
            host, {"pq_kex": True, "source": "pqc-doctor", "protocols": []}
        )
        name = _protocol_name(component)
        if name not in entry["protocols"]:
            entry["protocols"].append(name)
        entry["pq_kex"] = entry["pq_kex"] and pq_kex
    return hosts
