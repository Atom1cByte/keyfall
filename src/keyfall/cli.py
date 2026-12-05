"""keyfall command line."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .model import alg_risk

_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
_C = {"red": "31", "yellow": "33", "green": "32", "dim": "2", "bold": "1", "cyan": "36"}


def c(text: str, color: str) -> str:
    return f"\x1b[{_C[color]}m{text}\x1b[0m" if _COLOR else text


FIX_STYLE = {
    "unfixable-in-silicon": ("red", "UNFIXABLE IN SILICON"),
    "fixable-limited": ("yellow", "FIXABLE (LIMITED, ONE-WAY)"),
    "fixable-by-update": ("yellow", "FIXABLE BY VENDOR UPDATE"),
    "not-affected": ("green", "NOT AFFECTED"),
    "unknown": ("dim", "UNKNOWN (treat as at risk)"),
}
RISK_STYLE = {"weak-curve": "red", "classical": "yellow", "pq": "green", "unknown": "dim"}


def print_firmware(rep) -> None:
    color, label = FIX_STYLE.get(rep.fixability, ("dim", rep.fixability))
    print(c(f"keyfall · {rep.image_name}", "bold"), c(f"sha256 {rep.image_sha256[:16]}…", "dim"))
    if rep.chip_family:
        print(f"  chip      {rep.chip_family}")
    for i in rep.images:
        sig = "signed " + ",".join(i.sig_algs) if i.signed else ("unsigned" if i.signed is False else "")
        ver = f" v{i.version}" if i.version else ""
        print(f"  image     {i.format}{ver} {c(sig, 'dim')} {c(i.path, 'dim')}".rstrip())
    print()
    if rep.anchors:
        print(c("  trust anchors", "bold"))
        for a in rep.anchors:
            risk = alg_risk(a.alg)
            fixed = {"no": "fused", "limited": f"limited({a.spare_slots} spare)" if a.spare_slots is not None else "limited",
                     "yes": "replaceable", "unknown": "?"}[a.rekeyable]
            print(f"    {c(a.alg.ljust(16), RISK_STYLE[risk])} {a.purpose.ljust(15)} {a.storage.ljust(10)} {fixed.ljust(17)} "
                  f"{c(a.location[:60], 'dim')}")
    print()
    print(f"  verdict   {c(label, color)}")
    pq = {"yes": c("yes", "green"), "no": c("NO — this silicon can never verify a post-quantum signature", "red"),
          "unknown": c("unknown", "dim")}[rep.pq_path]
    print(f"  PQ boot   {pq}")
    for r in rep.reasons:
        print(f"    · {r}")
    for w in rep.warnings:
        print(c(f"    ! {w}", "dim"))


def _expand(patterns: list[str]) -> list[Path]:
    """Expand globs ourselves: Windows shells do not."""
    import glob

    out = []
    for p in patterns:
        hits = sorted(glob.glob(p)) if any(ch in p for ch in "*?[") else [p]
        out.extend(Path(h) for h in hits)
    return out


def cmd_firmware(args) -> int:
    from .firmware import analyze

    rc = 0
    reports = []
    paths = _expand(args.images)
    missing = [p for p in paths if not p.is_file()]
    if missing or not paths:
        for p in missing or args.images:
            print(f"keyfall: no such file: {p}", file=sys.stderr)
        return 2
    for path in paths:
        rep = analyze(path, raw_scan=not args.no_raw)
        reports.append(rep)
        if not args.json:
            print_firmware(rep)
            print()
        if rep.fixability == "unfixable-in-silicon":
            rc = max(rc, 3)
    if args.json:
        out = [r.to_dict() for r in reports]
        print(json.dumps(out[0] if len(out) == 1 else out, indent=2))
    if args.cbom:
        from .cbom import to_cbom
        Path(args.cbom).write_text(json.dumps(to_cbom(reports), indent=2), encoding="utf-8")
    return rc


def cmd_atlas(args) -> int:
    from datetime import date

    from .atlas import bundle, schema

    if args.atlas_cmd == "add":
        from .firmware import analyze

        rep = analyze(Path(args.image))
        rid = f"{args.vendor}/{args.model}/{args.version}".lower()
        rec = {
            "kind": "firmware", "id": rid, "model_id": f"{args.vendor}/{args.model}".lower(),
            "versions": f"=={args.version}", "image_sha256": [rep.image_sha256],
            "report": rep.to_dict(), "contributor": args.contributor, "date": date.today().isoformat(),
        }
        errs = schema.validate(rec)
        if errs:
            print("\n".join(f"invalid record: {e}" for e in errs), file=sys.stderr)
            return 1
        out = Path(args.atlas_dir) / f"{rid}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {out} ({rep.fixability})")
        return 0
    if args.atlas_cmd == "build":
        records = bundle.load_dir(args.atlas_dir)
        bundle.build_bundle(records, args.out)
        if args.key:
            bundle.sign_bundle(args.out, args.key)
        print(f"{len(records)} records -> {args.out}" + (" (signed ML-DSA-65)" if args.key else ""))
        return 0
    if args.atlas_cmd == "verify":
        pub = Path(args.pubkey).read_bytes() if args.pubkey else bundle.trusted_public_key()
        if pub is None:
            print("no public key: pass --pubkey", file=sys.stderr)
            return 2
        try:
            records = bundle.verify_bundle(args.bundle, pub)
        except bundle.BundleError as e:
            print(f"REJECTED: {e}", file=sys.stderr)
            return 1
        print(f"OK: {len(records)} records, ML-DSA-65 signature valid")
        return 0
    if args.atlas_cmd == "keygen":
        priv, pub = bundle.generate_keypair(args.dir)
        print(f"private key {priv}\npublic key  {pub}")
        return 0
    return 2


VERDICT_STYLE = {"forgeable": "red", "rejects": "green", "unknown": "dim", "n/a": "dim"}
TEST_MEANING = {
    "unsigned": "image with no signature at all",
    "forged-classical": "image signed by a key the device does not trust",
    "fallback": "signed default config + unsigned alternate config, alternate booted",
    "hybrid-downgrade": "only one of the required keys signs (classical-only under a 2-key policy)",
    "rollback": "older signed image after a newer one",
}


def cmd_prove(args) -> int:
    from .prove import uboot

    if not uboot.wsl_available():
        print("keyfall prove needs Linux or WSL (kali-linux) to build and run the U-Boot twin", file=sys.stderr)
        return 2
    src = Path(args.image)
    try:
        policy = uboot.read_policy(src.read_bytes())
    except ValueError as e:
        print(f"keyfall: {e}", file=sys.stderr)
        return 1
    evidence = Path(args.evidence)
    print(c(f"keyfall prove · {src.name}", "bold"))
    print(f"  vendor policy  required-mode={policy['required_mode'] or 'default'}; keys: " +
          ", ".join(f"{k['hint']}({k['algo']}, required={k['required'] or 'NO'})" for k in policy["keys"]))
    print(c("  substituting every trusted key with a fresh one we hold, then attacking the twin…", "dim"))
    verdicts = uboot.prove_uboot(src, args.tag, evidence, uboot_binary_path=src)
    if args.json:
        print(json.dumps({"policy": policy, "verdicts": [v.__dict__ for v in verdicts]}, indent=2))
        return 0
    for v in verdicts:
        print(f"  {c(v.result.upper().ljust(9), VERDICT_STYLE.get(v.result, 'dim'))} {v.test.ljust(17)} "
              f"{v.twin_scope.ljust(13)} {c(TEST_MEANING.get(v.test, ''), 'dim')}")
        if v.detail:
            print(c(f"            {v.detail}", "dim"))
    bad = sorted({v.test for v in verdicts if v.result == "forgeable"})
    print()
    print(f"  verdict  " + (c("FORGEABLE PATHS: " + ", ".join(bad), "red") if bad
                            else c("no forgeable path found (absence of proof is not proof of absence)", "green")))
    print(c(f"  evidence {evidence.resolve()}", "dim"))
    return 3 if bad else 0


ACTION_STYLE = {"replace": "red", "gateway": "yellow", "patch": "yellow", "unknown": "dim", "ok": "green"}


def load_atlas(spec: str | None, pubkey: str | None) -> tuple[list[dict], str]:
    """Atlas from a directory, a signed bundle, or the bundle shipped with keyfall."""
    from importlib import resources

    from .atlas import bundle

    if spec and Path(spec).is_dir():
        return bundle.load_dir(spec), f"directory {spec} (unsigned)"
    if spec is None:
        packaged = resources.files("keyfall.data").joinpath("atlas-bundle.json")
        if not packaged.is_file():
            return [], "none (no atlas bundled with this build)"
        spec = str(packaged)
    key = Path(pubkey).read_bytes() if pubkey else bundle.trusted_public_key()
    if key is None:
        raise SystemExit("keyfall: no trusted atlas public key; pass --pubkey")
    return bundle.verify_bundle(spec, key), f"bundle {Path(spec).name} (ML-DSA-65 verified)"


def cmd_scan(args) -> int:
    from .atlas.join import device_action, join
    from .scan.fingerprint import expand_targets, probe_many
    from .scan.rules import load_rules, match

    try:
        hosts = [h for t in args.targets for h in expand_targets(t, args.allow_public)]
    except (PermissionError, ValueError) as e:
        print(f"keyfall: {e}", file=sys.stderr)
        return 2
    if args.allow_public:
        print(c("! scanning public addresses: only scan networks you own or are authorized to test", "yellow"),
              file=sys.stderr)
    records, atlas_desc = load_atlas(args.atlas, args.pubkey)
    wire = {}
    if args.import_cbom:
        from .scan.cbom_import import load_wire
        for f in args.import_cbom:
            wire.update(load_wire(f))
    rules = load_rules()
    results = []
    for pr in probe_many(hosts, concurrency=args.concurrency, timeout=args.timeout):
        if not (pr.get("ssh_banner") or pr.get("tls") or any((h or {}).get("status") for h in pr.get("http", {}).values())):
            continue  # nothing answered
        fps = match(pr, rules)
        fp = fps[0] if fps else {"vendor": None, "product": None, "version": None, "confidence": "low", "rule_id": None}
        jr = join(fp, records)
        act = device_action(jr, wire.get(pr["host"]))
        results.append({"host": pr["host"], "fingerprint": fp, "action": act["action"], "reasons": act["reasons"],
                        "notes": jr.notes, "probe": pr})
    if args.json:
        print(json.dumps({"atlas": atlas_desc, "devices": results}, indent=2, default=str))
        return 0
    print(c(f"keyfall scan · {len(hosts)} addresses · {len(results)} devices answered · atlas: {atlas_desc}", "bold"))
    for r in results:
        fp = r["fingerprint"]
        ident = f"{fp['vendor'] or '?'} {fp['product'] or ''} {fp['version'] or ''}".strip()
        print(f"  {r['host'].ljust(16)} {c(r['action'].upper().ljust(8), ACTION_STYLE[r['action']])} {ident}"
              f" {c('(' + fp['confidence'] + ')', 'dim')}")
        for reason in r["reasons"]:
            print(c(f"      · {reason}", "dim"))
    counts = {a: sum(r["action"] == a for r in results) for a in ACTION_STYLE}
    print("\n  " + "  ".join(c(f"{a}: {n}", ACTION_STYLE[a]) for a, n in counts.items()))
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    p = argparse.ArgumentParser(prog="keyfall", description="What does your firmware trust, and can it ever go post-quantum?")
    sub = p.add_subparsers(dest="cmd", required=True)

    f = sub.add_parser("firmware", help="analyze firmware images")
    f.add_argument("images", nargs="+")
    f.add_argument("--json", action="store_true", help="print JSON report")
    f.add_argument("--cbom", metavar="FILE", help="write CycloneDX 1.6 CBOM")
    f.add_argument("--no-raw", action="store_true", help="skip raw EC point search in binaries")
    f.set_defaults(func=cmd_firmware)

    s = sub.add_parser("scan", help="identify devices on your network and join them to the atlas")
    s.add_argument("targets", nargs="+", help="IP, hostname or CIDR (private ranges only by default)")
    s.add_argument("--allow-public", action="store_true", help="allow public addresses (authorized testing only)")
    s.add_argument("--import-cbom", action="append", metavar="FILE",
                   help="wire results from pqc-doctor --cbom (repeatable)")
    s.add_argument("--atlas", help="atlas directory or signed bundle (default: bundled atlas)")
    s.add_argument("--pubkey", help="ML-DSA-65 public key for a custom bundle")
    s.add_argument("--concurrency", type=int, default=32)
    s.add_argument("--timeout", type=float, default=3.0)
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_scan)

    pr = sub.add_parser("prove", help="anchor-substitution twin: prove which forged images the bootloader accepts")
    pr.add_argument("image", help="vendor u-boot binary or control DTB")
    pr.add_argument("--tag", help="U-Boot version tag for the twin (default: detected from the binary)")
    pr.add_argument("--evidence", default="keyfall-evidence")
    pr.add_argument("--json", action="store_true")
    pr.set_defaults(func=cmd_prove)

    a = sub.add_parser("atlas", help="build, sign and verify the trust atlas")
    asub = a.add_subparsers(dest="atlas_cmd", required=True)
    ad = asub.add_parser("add", help="analyze an image and write an atlas firmware record")
    ad.add_argument("image")
    ad.add_argument("--vendor", required=True)
    ad.add_argument("--model", required=True)
    ad.add_argument("--version", required=True)
    ad.add_argument("--contributor", default="anonymous")
    ad.add_argument("--atlas-dir", default="atlas")
    ab = asub.add_parser("build", help="bundle atlas records (and sign with ML-DSA-65)")
    ab.add_argument("--atlas-dir", default="atlas")
    ab.add_argument("--out", default="atlas-bundle.json")
    ab.add_argument("--key", help="ML-DSA-65 private key PEM")
    av = asub.add_parser("verify", help="verify a signed bundle")
    av.add_argument("bundle")
    av.add_argument("--pubkey")
    ak = asub.add_parser("keygen", help="generate an ML-DSA-65 signing keypair")
    ak.add_argument("dir")
    a.set_defaults(func=cmd_atlas)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
