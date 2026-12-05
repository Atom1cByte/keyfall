#!/usr/bin/env python3
"""Download a manifest of public firmware images, run `keyfall firmware` on each,
and write per-image JSON lines plus aggregate statistics.

Usage:
    python scripts/corpus.py [--manifest corpus/manifest.yaml] [--out out/corpus] [--limit N]

Only the standard library and PyYAML are used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import yaml

USER_AGENT = "keyfall-research/0.1"
DOWNLOAD_TIMEOUT = 120       # seconds, per socket operation
ANALYZE_TIMEOUT = 600        # seconds, per image
FLAGGED_CURVES = {"ecdsa-p192", "ecdsa-p256", "ecdsa-secp256k1", "ed25519", "x25519"}
FIXABILITIES = ("not-affected", "fixable-by-update", "fixable-limited", "unfixable-in-silicon", "unknown")
PQ_PATHS = ("yes", "no", "unknown")
MANIFEST_FIELDS = ("vendor", "model", "version", "url", "category")


def load_manifest(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if isinstance(data, dict):
        data = data.get("images", [])
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected a list of images")
    entries = []
    for i, item in enumerate(data):
        if not isinstance(item, dict) or "url" not in item:
            raise ValueError(f"{path}: entry {i} is not a mapping with a url")
        entries.append({k: str(item.get(k, "")) for k in MANIFEST_FIELDS})
    return entries


def keyfall_command() -> list[str]:
    """The keyfall console script lives next to the venv interpreter on Windows."""
    found = shutil.which("keyfall")
    if found:
        return [found]
    candidate = Path(sys.executable).parent / "keyfall.exe"
    if candidate.is_file():
        return [str(candidate)]
    candidate = Path(sys.executable).parent / "keyfall"
    if candidate.is_file():
        return [str(candidate)]
    return [sys.executable, "-m", "keyfall"]


def download(url: str, dest: Path) -> None:
    """Stream one URL to dest; no-op when dest already exists."""
    if dest.is_file() and dest.stat().st_size > 0:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    if part.is_file():
        part.unlink()
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=DOWNLOAD_TIMEOUT) as resp, part.open("wb") as out:
            shutil.copyfileobj(resp, out, length=1 << 20)
        if part.stat().st_size == 0:
            raise ValueError("downloaded file is empty")
        part.replace(dest)
    except BaseException:
        part.unlink(missing_ok=True)
        raise


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def analyze(path: Path) -> tuple[dict | None, str]:
    """Return (report, error). A non-zero keyfall exit code is not itself an
    error: `keyfall firmware` uses exit code 3 for 'unfixable-in-silicon'."""
    cmd = keyfall_command() + ["firmware", str(path), "--json"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=ANALYZE_TIMEOUT)
    except subprocess.TimeoutExpired:
        return None, f"keyfall timed out after {ANALYZE_TIMEOUT}s"
    except OSError as exc:
        return None, f"could not run keyfall: {exc}"
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        tail = (proc.stderr or proc.stdout or "").strip().replace("\n", " ")[-400:]
        return None, f"invalid JSON from keyfall (rc={proc.returncode}): {exc}; output: {tail}"
    if not isinstance(report, dict):
        return None, f"unexpected keyfall JSON type: {type(report).__name__}"
    return report, ""


def summarize(rows: list[dict]) -> dict:
    ok = [r for r in rows if r.get("report")]
    failed = [r for r in rows if not r.get("report")]
    fixability = {k: 0 for k in FIXABILITIES}
    pq_path = {k: 0 for k in PQ_PATHS}
    flagged_images = 0
    flagged_by_purpose: Counter[str] = Counter()
    flagged_anchors_by_purpose: Counter[str] = Counter()
    private_keys: list[dict] = []
    unsigned: list[dict] = []
    pairs: Counter[tuple[str, str]] = Counter()

    for row in ok:
        rep = row["report"]
        f, p = rep.get("fixability", "unknown"), rep.get("pq_path", "unknown")
        fixability[f] = fixability.get(f, 0) + 1
        pq_path[p] = pq_path.get(p, 0) + 1

        image_flagged = False
        image_purposes: set[str] = set()
        for anchor in rep.get("anchors", []):
            purpose, alg = anchor.get("purpose", "unknown"), anchor.get("alg", "unknown")
            pairs[(purpose, alg)] += 1
            if alg in FLAGGED_CURVES:
                image_flagged = True
                image_purposes.add(purpose)
                flagged_anchors_by_purpose[purpose] += 1
            if anchor.get("source") == "private-key-present":
                private_keys.append({
                    "vendor": row["vendor"], "model": row["model"], "version": row["version"],
                    "location": anchor.get("location", ""), "purpose": purpose, "alg": alg,
                })
        if image_flagged:
            flagged_images += 1
            for purpose in image_purposes:
                flagged_by_purpose[purpose] += 1

        for info in rep.get("images", []):
            if info.get("signed") is False:
                unsigned.append({
                    "vendor": row["vendor"], "model": row["model"], "version": row["version"],
                    "format": info.get("format", ""), "path": info.get("path", ""),
                })

    return {
        "images_total": len(rows),
        "images_analyzed": len(ok),
        "images_failed": len(failed),
        "failures": [{"vendor": r["vendor"], "model": r["model"], "version": r["version"],
                      "url": r["url"], "error": r.get("error", "")} for r in failed],
        "fixability_counts": fixability,
        "pq_path_counts": pq_path,
        "flagged_curve_algorithms": sorted(FLAGGED_CURVES),
        "images_with_flagged_anchors": flagged_images,
        "flagged_images_by_purpose": dict(sorted(flagged_by_purpose.items())),
        "flagged_anchors_by_purpose": dict(sorted(flagged_anchors_by_purpose.items())),
        "images_with_private_keys": len({(r["vendor"], r["model"], r["version"]) for r in private_keys}),
        "private_keys": private_keys,
        "images_with_unsigned_boot_images": len({(r["vendor"], r["model"], r["version"]) for r in unsigned}),
        "unsigned_boot_images": unsigned,
        "most_common_purpose_alg_pairs": [
            {"purpose": purpose, "alg": alg, "count": count}
            for (purpose, alg), count in sorted(pairs.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        ],
    }


def print_summary(summary: dict) -> None:
    print(f"images analyzed: {summary['images_analyzed']} / {summary['images_total']} "
          f"(failed: {summary['images_failed']})")
    print("fixability: " + ", ".join(f"{k}={v}" for k, v in summary["fixability_counts"].items()))
    print("pq_path:    " + ", ".join(f"{k}={v}" for k, v in summary["pq_path_counts"].items()))
    print(f"images with flagged-curve anchors: {summary['images_with_flagged_anchors']}")
    for purpose, count in summary["flagged_images_by_purpose"].items():
        print(f"  {purpose}: {count}")
    print(f"images shipping private keys: {summary['images_with_private_keys']}")
    for key in summary["private_keys"]:
        print(f"  {key['vendor']} {key['model']} {key['version']}: {key['location']}")
    print(f"images with unsigned boot images: {summary['images_with_unsigned_boot_images']}")
    print("most common (purpose, alg) pairs:")
    for pair in summary["most_common_purpose_alg_pairs"]:
        print(f"  ({pair['purpose']}, {pair['alg']}): {pair['count']}")
    if summary["failures"]:
        print("failures:")
        for f in summary["failures"]:
            print(f"  {f['url']}: {f['error']}")


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", type=Path, default=root / "corpus" / "manifest.yaml")
    ap.add_argument("--out", type=Path, default=root / "out" / "corpus")
    ap.add_argument("--limit", type=int, default=0, help="process only the first N entries (0 = all)")
    ap.add_argument("--resume", action="store_true",
                    help="reuse analyses from a previous results.jsonl (only valid if keyfall's code is unchanged)")
    args = ap.parse_args(argv)

    entries = load_manifest(args.manifest)
    if args.limit > 0:
        entries = entries[:args.limit]
    args.out.mkdir(parents=True, exist_ok=True)
    results_path = args.out / "results.jsonl"
    summary_path = args.out / "summary.json"

    # Resume support (opt-in): keep successful results from a previous run. Off by default:
    # stale analyses from older keyfall code silently produced wrong corpus numbers once.
    done: dict[tuple[str, str], dict] = {}
    if args.resume and results_path.is_file():
        with results_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                try:
                    prev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if prev.get("report"):
                    done[(prev.get("url", ""), prev.get("sha256", ""))] = prev

    rows: list[dict] = []
    with results_path.open("w", encoding="utf-8") as out:
        for i, entry in enumerate(entries, 1):
            url = entry["url"]
            name = urlsplit(url).path.rsplit("/", 1)[-1] or f"image-{i}"
            path = args.out / name
            print(f"[{i}/{len(entries)}] {entry['vendor']} {entry['model']} — {name}", flush=True)
            row = dict(entry)
            row["file"] = name
            try:
                download(url, path)
                digest = sha256_file(path)
                row["sha256"] = digest
            except (urllib.error.URLError, OSError, ValueError) as exc:
                row["sha256"] = ""
                row["error"] = f"download failed: {exc}"
                print(f"    download failed: {exc}", flush=True)
                rows.append(row)
                out.write(json.dumps(row, ensure_ascii=False) + "\n")
                out.flush()
                continue

            cached = done.get((url, digest))
            if cached is not None:
                row["report"] = cached["report"]
                print("    cached analysis", flush=True)
            else:
                report, error = analyze(path)
                if report is not None:
                    row["report"] = report
                else:
                    row["error"] = error
                    print(f"    analysis failed: {error}", flush=True)
            rows.append(row)
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
            out.flush()

    summary = summarize(rows)
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print()
    print_summary(summary)
    print(f"\nwrote {results_path} and {summary_path}")
    return 0 if summary["images_failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
