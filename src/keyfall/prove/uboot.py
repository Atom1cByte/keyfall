"""U-Boot sandbox anchor-substitution twin for FIT verified boot."""
from __future__ import annotations

import base64
import json
import re
import subprocess
import uuid
from pathlib import Path

from keyfall.formats.dtb import parse_fdt
from keyfall.formats.fit import sig_alg_from_algo
from keyfall.model import Verdict

DEFAULT_UBOOT_TAG = "v2024.10"
WSL_DISTRO = "kali-linux"

# Canonical log strings for U-Boot v2024.10 FIT verified boot (boot/image-fit.c,
# boot/image-fit-sig.c, tools/fit_check_sign.c / tools/image-host.c).
# A verdict of "rejects" requires at least one SIG_VERIFY_FAILURE_MARKER in the log.
BOOT_SUCCESS_CONTINUE = "sandbox: continuing, as we cannot run"

SIG_VERIFY_FAILURE_MARKERS: tuple[str, ...] = (
    "Bad Data Hash",
    "Failed to verify required signature",
    "Failed to verify 'any' of the required signature(s)",
    "Verification failed",
    "Unable to verify required signature",
    "No 'signature' subnode found",
)

# Positive evidence of verifier-only acceptance (tools/fit_check_sign / host verify).
VERIFIER_SUCCESS_MARKERS: tuple[str, ...] = (
    "Signature check OK",
    "Verified OK, loading images",
    "Verified OK",
)

# Backward-compatible alias used by unit tests.
BOOT_FAIL_MARKERS = SIG_VERIFY_FAILURE_MARKERS
FIT_CHECK_FAIL = SIG_VERIFY_FAILURE_MARKERS[1]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_BUILD_SH = _REPO_ROOT / "twins" / "uboot" / "build.sh"
_RUN_TWIN_SH = _REPO_ROOT / "twins" / "uboot" / "run_twin.sh"


def _wsl_bash(script: str, *, timeout: int = 3600) -> subprocess.CompletedProcess[str]:
    cmd = ["wsl", "-d", WSL_DISTRO, "-u", "root", "--", "bash", "-lc", script]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def wsl_available() -> bool:
    try:
        r = subprocess.run(
            ["wsl", "-d", WSL_DISTRO, "-u", "root", "--", "bash", "-lc", "true"],
            capture_output=True,
            timeout=60,
        )
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def win_to_wsl(path: Path) -> str:
    resolved = path.resolve()
    s = str(resolved)
    if len(s) >= 2 and s[1] == ":":
        rest = s[2:].replace("\\", "/").lstrip("/")
        return f"/mnt/{s[0].lower()}/{rest}"
    return s.replace("\\", "/")


def detect_uboot_tag(binary: bytes) -> str | None:
    m = re.search(rb"U-Boot (\d{4})\.(\d{2})", binary)
    if not m:
        return None
    return f"v{m.group(1).decode()}.{m.group(2).decode()}"


def read_policy(control_dtb_bytes: bytes) -> dict:
    """Extract verification policy from a vendor control DTB (key material ignored)."""
    # Accept a bare control DTB or a full u-boot binary with the DTB appended.
    from ..formats.dtb import find_fdts

    FDT_MAGIC = bytes.fromhex("d00dfeed")
    sig = None
    for off in ([0] if control_dtb_bytes[:4] == FDT_MAGIC else []) + find_fdts(control_dtb_bytes):
        try:
            sig = parse_fdt(control_dtb_bytes, off).get("/signature")
        except ValueError:
            continue
        if sig is not None:
            break
    if sig is None:
        raise ValueError("no control DTB with a /signature node found (verified boot keys absent?)")
    required_mode = sig.prop_str("required-mode") or None
    keys: list[dict] = []
    for child in sig.children:
        if not child.name.startswith("key-"):
            continue
        algo = child.prop_str("algo")
        if "required" in child.props:
            req = child.prop_str("required") or None
        else:
            req = None
        hint = child.prop_str("key-name-hint") or child.name.removeprefix("key-")
        keys.append(
            {
                "name": child.name,
                "hint": hint,
                "algo": algo or "sha256,rsa2048",
                "required": req,
                "alg_canonical": sig_alg_from_algo(algo),
            }
        )
    if not keys:
        raise ValueError("control DTB has no /signature/key-* nodes")
    return {"required_mode": required_mode, "keys": keys}


def ensure_uboot_built(tag: str) -> None:
    build_sh = win_to_wsl(_BUILD_SH)
    r = _wsl_bash(f"bash '{build_sh}' '{tag}'", timeout=7200)
    if r.returncode != 0:
        raise RuntimeError(f"U-Boot build failed for {tag}:\n{r.stdout}\n{r.stderr}")


def run_twin(policy: dict, tag: str, workdir_wsl: str) -> list[Verdict]:
    """Run substitution twin tests under WSL; workdir_wsl must be a Linux path."""
    ensure_uboot_built(tag)
    policy_path = f"{workdir_wsl}/policy.json"
    run_sh = win_to_wsl(_RUN_TWIN_SH)
    payload = base64.b64encode(json.dumps(policy).encode()).decode()
    script = (
        f"mkdir -p '{workdir_wsl}' && "
        f"python3 -c \"import json,base64; "
        f"json.dump(json.loads(base64.b64decode('{payload}')), open('{policy_path}','w'))\" && "
        f"sed -i 's/\\r$//' '{run_sh}' && "
        f"bash '{run_sh}' '{tag}' '{workdir_wsl}' '{policy_path}'"
    )
    r = _wsl_bash(script, timeout=1800)
    if r.returncode != 0:
        raise RuntimeError(f"run_twin failed:\n{r.stdout}\n{r.stderr}")
    verdicts_path = f"{workdir_wsl}/verdicts.ndjson"
    out = _wsl_bash(f"cat '{verdicts_path}'", timeout=60)
    if out.returncode != 0:
        raise RuntimeError(f"no verdicts at {verdicts_path}: {out.stderr}")
    verdicts: list[Verdict] = []
    twin_name = f"u-boot-sandbox@{tag}"
    for line in out.stdout.strip().splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        verdicts.append(
            Verdict(
                test=row["test"],
                result=row["result"],
                twin=row.get("twin", twin_name),
                twin_scope=row["twin_scope"],
                evidence_sha256=row.get("evidence_sha256", ""),
                detail=row.get("detail", ""),
            )
        )
    return verdicts


def prove_uboot(
    control_dtb_path: Path,
    tag: str | None,
    evidence_dir: Path,
    *,
    uboot_binary_path: Path | None = None,
) -> list[Verdict]:
    control_bytes = control_dtb_path.read_bytes()
    policy = read_policy(control_bytes)
    use_tag = tag
    if use_tag is None and uboot_binary_path is not None:
        use_tag = detect_uboot_tag(uboot_binary_path.read_bytes())
    if use_tag is None:
        use_tag = DEFAULT_UBOOT_TAG

    evidence_dir.mkdir(parents=True, exist_ok=True)
    work_id = uuid.uuid4().hex[:12]
    workdir_wsl = f"/tmp/keyfall-prove-{work_id}"
    try:
        ensure_uboot_built(use_tag)
    except RuntimeError:
        if use_tag == DEFAULT_UBOOT_TAG:
            raise
        use_tag = DEFAULT_UBOOT_TAG  # vendor's version does not build with this toolchain: fall back
    verdicts = run_twin(policy, use_tag, workdir_wsl)
    # Bring the evidence (its, FITs, control DTBs, logs) back next to the report.
    tar = evidence_dir / f"evidence-{work_id}.tar.gz"
    r = _wsl_bash(f"tar -C '{workdir_wsl}' -czf '{win_to_wsl(tar)}' .", timeout=600)
    if r.returncode != 0 or not tar.is_file():
        for v in verdicts:
            v.detail = (v.detail + "; evidence not exported").lstrip("; ")
    return verdicts