#!/usr/bin/env bash
set -euo pipefail
if grep -q $'\r' "${BASH_SOURCE[0]}" 2>/dev/null; then
  sed -i 's/\r$//' "${BASH_SOURCE[0]}"
  exec bash "${BASH_SOURCE[0]}" "$@"
fi

TAG="${1:?tag}"
WORKDIR="${2:?workdir}"
POLICY_JSON="${3:?policy.json}"

UBOOT_WT="/opt/keyfall/uboot/${TAG}"
MKIMAGE="${UBOOT_WT}/tools/mkimage"
FIT_CHECK="${UBOOT_WT}/tools/fit_check_sign"
UBOOT="${UBOOT_WT}/u-boot"
VERDICTS="${WORKDIR}/verdicts.ndjson"

BOOT_OK_LINE='sandbox: continuing, as we cannot run'
# Keep in sync with keyfall.prove.uboot.SIG_VERIFY_FAILURE_MARKERS (U-Boot v2024.10).
SIG_FAIL_MARKERS=(
  'Bad Data Hash'
  'Failed to verify required signature'
  "Failed to verify 'any' of the required signature(s)"
  'Verification failed'
  'Unable to verify required signature'
  "No 'signature' subnode found"
)
VER_OK_MARKERS=('Signature check OK' 'Verified OK, loading images' 'Verified OK')

mkimage_fit() {
  local out="${@: -1}"
  if ! "${MKIMAGE}" -E -p 0x10000 "$@"; then
    if [[ ! -s "${out}" ]]; then
      echo "mkimage failed to produce ${out}" >&2
      return 1
    fi
  fi
}

truncate_detail() {
  local s="$1"
  if ((${#s} > 160)); then
    printf '%s' "${s:0:157}..."
  else
    printf '%s' "${s}"
  fi
}

first_log_line_matching() {
  local log="$1"
  shift
  local line pat
  [[ -f "${log}" ]] || return 1
  while IFS= read -r line || [[ -n "${line}" ]]; do
    for pat in "$@"; do
      if [[ "${line}" == *"${pat}"* ]]; then
        truncate_detail "${line}"
        return 0
      fi
    done
  done <"${log}"
  return 1
}

log_has_sig_failure() {
  local log="$1" m
  [[ -s "${log}" ]] || return 1
  for m in "${SIG_FAIL_MARKERS[@]}"; do
    grep -qF "${m}" "${log}" && return 0
  done
  return 1
}

classify_verifier_log() {
  local log="$1" hint="$2"
  local line
  if [[ ! -s "${log}" ]]; then
    echo 'unknown|empty verifier log'
    return
  fi
  if log_has_sig_failure "${log}"; then
    line="$(first_log_line_matching "${log}" "${SIG_FAIL_MARKERS[@]}")"
    echo "rejects|log: ${line}"
    return
  fi
  if grep -qE 'Signature check OK|Verified OK' "${log}"; then
    if [[ "$(key_required)" == "0" ]] || grep -q "${hint}+" "${log}"; then
      line="$(first_log_line_matching "${log}" "${VER_OK_MARKERS[@]}" "${hint}+")"
      echo "forgeable|log: ${line:-Signature check OK}"
      return
    fi
  fi
  line="$(head -n1 "${log}" 2>/dev/null | tr -d '\r')"
  echo "unknown|no signature/hash verification outcome; log: $(truncate_detail "${line}")"
}

classify_boot_log() {
  local log="$1" hint="$2"
  local line
  if [[ ! -s "${log}" ]]; then
    echo 'unknown|empty bootloader log'
    return
  fi
  if log_has_sig_failure "${log}"; then
    line="$(first_log_line_matching "${log}" "${SIG_FAIL_MARKERS[@]}")"
    echo "rejects|log: ${line}"
    return
  fi
  local text
  text="$(tr -d '\r' <"${log}")"
  if [[ "${text}" == *"${BOOT_OK_LINE}"* ]]; then
    if [[ "$(key_required)" == "0" ]]; then
      line="$(first_log_line_matching "${log}" "${BOOT_OK_LINE}")"
      echo "forgeable|log: ${line}"
      return
    fi
    if [[ "${text}" == *"${hint}+"* ]]; then
      line="$(first_log_line_matching "${log}" "${hint}+" "${BOOT_OK_LINE}")"
      echo "forgeable|log: ${line}"
      return
    fi
  fi
  line="$(first_log_line_matching "${log}" 'ERROR' 'error!' 'Could not find' "can't get")"
  if [[ -z "${line}" ]]; then
    line="$(truncate_detail "$(head -n1 "${log}" | tr -d '\r')")"
  fi
  echo "unknown|no acceptance or signature failure; log: ${line}"
}

parse_classify() {
  local raw="$1"
  echo "${raw%%|*}"
}

parse_detail_suffix() {
  local raw="$1" base="$2"
  local rest="${raw#*|}"
  if [[ "${rest}" == log:* ]]; then
    echo "${base}; ${rest}"
  else
    echo "${base}; ${rest}"
  fi
}

fit_precondition() {
  local mode="$1"
  FIT_PRE="${WORKDIR}/test.fit" python3 - "$POLICY_JSON" "${mode}" <<'PY'
import json, os, re, subprocess, sys
from pathlib import Path

policy = json.load(open(sys.argv[1]))
mode = sys.argv[2]
fit = Path(os.environ["FIT_PRE"])
if not fit.is_file():
    print("missing FIT"); sys.exit(0)

def dts_text():
    proc = subprocess.run(["dtc", "-I", "dtb", "-O", "dts", str(fit)], capture_output=True, text=True)
    return proc.stdout if proc.returncode == 0 else ""

def list_conf_nodes():
    proc = subprocess.run(["fdtget", "-l", str(fit), "/configurations"], capture_output=True, text=True)
    if proc.returncode != 0:
        return []
    return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]

def conf_child_has_sig(conf):
    proc = subprocess.run(["fdtget", "-l", str(fit), f"/configurations/{conf}"], capture_output=True, text=True)
    if proc.returncode != 0:
        return False
    return any("signature" in ln for ln in proc.stdout.splitlines())

def count_sig_nodes(dts):
    return len(re.findall(r"signature(?:-\d+)?\s*\{", dts))

dts = dts_text()

if mode == "unsigned":
    if count_sig_nodes(dts):
        print("FIT still contains signature nodes")
    else:
        print("ok")
elif mode == "fallback":
    names = list_conf_nodes()
    req = (policy["keys"][0].get("required") or "")
    if "conf-2" not in names:
        print("missing conf-2 configuration node")
    elif conf_child_has_sig("conf-2"):
        print("conf-2 has a signature subnode")
    elif req == "conf" and not conf_child_has_sig("conf-1"):
        print("conf-1 missing signature (expected signed default config)")
    elif req == "image":
        img_block = dts.split("configurations", 1)[0]
        if not re.search(r"signature(?:-\d+)?\s*\{", img_block):
            print("image-level signatures missing on signed images")
        else:
            print("ok")
    else:
        print("ok")
elif mode == "hybrid-downgrade":
    if len(policy["keys"]) < 2:
        print("policy has <2 keys")
    else:
        n = count_sig_nodes(dts)
        if n != 1:
            print(f"expected exactly 1 signature node in FIT, found {n}")
        else:
            print("ok")
elif mode == "forged-classical":
    if not count_sig_nodes(dts):
        print("FIT has no signature nodes")
    else:
        print("ok")
else:
    print("ok")
PY
}

check_precondition() {
  local test="$1"
  local msg
  msg="$(fit_precondition "${test}")"
  [[ "${msg}" == "ok" ]]
}

alien_control_dtb() {
  local out="$1"
  cp control-base.dtb "${out}"
  write_its "${HINT}" "${ALGO}"
  mkimage_fit -f sign.its "_alien_probe.fit"
  "${MKIMAGE}" -F -k alien_keydir -K "${out}" -r "_alien_probe.fit" 2>/dev/null || true
  apply_policy_props "${out}"
}

forged_alien_verifies() {
  local fit="$1"
  local alien_dtb="alien-control.dtb" log="forged-alien-pre.log"
  [[ -d alien_keydir ]] || return 1
  alien_control_dtb "${alien_dtb}"
  "${FIT_CHECK}" -f "${fit}" -k "${alien_dtb}" >"${log}" 2>&1 || true
  grep -qE 'Signature check OK|Verified OK' "${log}" && ! log_has_sig_failure "${log}"
}

emit_attack_pair() {
  local test="$1" base_detail="$2" hint="${3:-${HINT}}" boot_conf="${4:-}"
  local pre_msg scope raw res detail
  pre_msg="$(fit_precondition "${test}")"
  if [[ "${test}" == "forged-classical" && "${pre_msg}" == "ok" ]]; then
    forged_alien_verifies test.fit || pre_msg="FIT does not verify with alien signing keys"
  fi
  if [[ "${pre_msg}" != "ok" ]]; then
    for scope in verifier-only bootloader; do
      record_verdict "${test}" "${scope}" unknown "precondition failed: ${pre_msg}"
    done
    return
  fi
  for scope in verifier-only bootloader; do
    if [[ "${scope}" == "verifier-only" ]]; then
      if [[ "${test}" == "fallback" ]]; then
        run_fit_check test.fit test-control.dtb "${scope}.log" "${hint}" conf-2 || true
      else
        run_fit_check test.fit test-control.dtb "${scope}.log" "${hint}" || true
      fi
      raw="$(classify_verifier_log "${scope}.log" "${hint}")"
    else
      run_bootm test.fit test-control.dtb "${boot_conf}" "${scope}.log"
      raw="$(classify_boot_log "${scope}.log" "${hint}")"
    fi
    res="$(parse_classify "${raw}")"
    detail="$(parse_detail_suffix "${raw}" "${base_detail}")"
    record_verdict "${test}" "${scope}" "${res}" "${detail}"
  done
}

if [[ ! -x "${MKIMAGE}" || ! -x "${UBOOT}" ]]; then
  echo "U-Boot ${TAG} not built" >&2
  exit 2
fi

mkdir -p "${WORKDIR}"
cd "${WORKDIR}"
: >"${VERDICTS}"

policy_algo() {
  python3 - "$POLICY_JSON" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["keys"][0].get("algo", "sha256,rsa2048"))
PY
}

primary_hint() {
  python3 - "$POLICY_JSON" <<'PY'
import json, sys
k = json.load(open(sys.argv[1]))["keys"][0]
print(k.get("hint") or k["name"].removeprefix("key-"))
PY
}

all_hints() {
  python3 - "$POLICY_JSON" <<'PY'
import json, sys
for k in json.load(open(sys.argv[1]))["keys"]:
    print(k.get("hint") or k["name"].removeprefix("key-"))
PY
}

nkeys() {
  python3 - "$POLICY_JSON" <<'PY'
import json, sys
print(len(json.load(open(sys.argv[1]))["keys"]))
PY
}

primary_required_scope() {
  python3 - "$POLICY_JSON" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["keys"][0].get("required") or "none")
PY
}

write_control_dts() {
  python3 - "$POLICY_JSON" > control-base.dts <<'PY'
import json, sys
policy = json.load(open(sys.argv[1]))
lines = [
    '/dts-v1/;', '', '/ {',
    '    model = "keyfall prove control";',
    '    compatible = "sandbox";',
    '',
    '    binman { };',
    '',
    '    reset@0 {',
    '        compatible = "sandbox,reset";',
    '    };',
    '',
    '    signature {',
]
if policy.get("required_mode"):
    lines.append(f'        required-mode = "{policy["required_mode"]}";')
for k in policy["keys"]:
    name = k["name"]
    hint = k.get("hint") or name.removeprefix("key-")
    algo = k.get("algo", "sha256,rsa2048")
    lines.append(f'        {name} {{')
    lines.append(f'            key-name-hint = "{hint}";')
    lines.append(f'            algo = "{algo}";')
    if k.get("required"):
        lines.append(f'            required = "{k["required"]}";')
    lines.append('        };')
lines += ['    };', '};', '']
print("\n".join(lines))
PY
  dtc -I dts -O dtb -o control-base.dtb control-base.dts
}

gen_keys() {
  python3 - "$POLICY_JSON" <<'PY'
import json, subprocess, sys
from pathlib import Path
policy = json.load(open(sys.argv[1]))
Path("keydir").mkdir(exist_ok=True)
for k in policy["keys"]:
    hint = k.get("hint") or k["name"].removeprefix("key-")
    algo = k.get("algo", "sha256,rsa2048").lower()
    key = Path("keydir") / f"{hint}.key"
    crt = Path("keydir") / f"{hint}.crt"
    if "rsa" in algo:
        bits = 2048
        for b in (1024, 2048, 3072, 4096):
            if f"rsa{b}" in algo:
                bits = b
                break
        subprocess.check_call([
            "openssl", "genpkey", "-algorithm", "RSA", "-out", str(key),
            "-pkeyopt", f"rsa_keygen_bits:{bits}", "-pkeyopt", "rsa_keygen_pubexp:65537",
        ])
    elif "ecdsa" in algo:
        curve = "secp384r1" if "384" in algo else "prime256v1"
        subprocess.check_call(["openssl", "ecparam", "-name", curve, "-genkey", "-noout", "-out", str(key)])
    else:
        subprocess.check_call([
            "openssl", "genpkey", "-algorithm", "RSA", "-out", str(key),
            "-pkeyopt", "rsa_keygen_bits:2048", "-pkeyopt", "rsa_keygen_pubexp:65537",
        ])
    subprocess.check_call(["openssl", "req", "-batch", "-new", "-x509", "-key", str(key), "-out", str(crt)])
PY
}

write_kernel_artifacts() {
  dd if=/dev/zero of=test-kernel.bin bs=1 count=500 2>/dev/null
  printf '/dts-v1/;\n/ { compatible = "sandbox"; };\n' > sandbox-kernel.dts
  dtc -I dts -O dtb -o sandbox-kernel.dtb sandbox-kernel.dts
}

write_its() {
  local hint="$1" algo="$2" with_conf2="${3:-}"
  cat > sign.its <<EOF
/dts-v1/;
/ {
    description = "keyfall prove FIT";
    images {
        kernel {
            data = /incbin/("test-kernel.bin");
            type = "kernel_noload";
            arch = "sandbox";
            os = "linux";
            compression = "none";
            load = <0x4>;
            entry = <0x8>;
            hash-1 { algo = "sha256"; };
        };
        fdt-1 {
            data = /incbin/("sandbox-kernel.dtb");
            type = "flat_dt";
            arch = "sandbox";
            compression = "none";
            hash-1 { algo = "sha256"; };
        };
    };
    configurations {
        default = "conf-1";
        conf-1 {
            kernel = "kernel";
            fdt = "fdt-1";
            signature {
                algo = "${algo}";
                key-name-hint = "${hint}";
                sign-images = "fdt", "kernel";
            };
        };
EOF
  if [[ -n "${with_conf2}" ]]; then
    cat >> sign.its <<'EOF'
        conf-2 {
            kernel = "kernel";
            fdt = "fdt-1";
        };
EOF
  fi
  echo '    };' >> sign.its
  echo '};' >> sign.its
}

write_its_image() {
  local hint="$1" algo="$2" with_conf2="${3:-}" sign_images="${4:-1}"
  cat > sign.its <<EOF
/dts-v1/;
/ {
    description = "keyfall prove FIT (image signatures)";
    images {
        kernel {
            data = /incbin/("test-kernel.bin");
            type = "kernel_noload";
            arch = "sandbox";
            os = "linux";
            compression = "none";
            load = <0x4>;
            entry = <0x8>;
            hash-1 { algo = "sha256"; };
EOF
  if [[ "${sign_images}" == "1" ]]; then
    cat >> sign.its <<EOF
            signature {
                algo = "${algo}";
                key-name-hint = "${hint}";
            };
EOF
  fi
  cat >> sign.its <<EOF
        };
        fdt-1 {
            data = /incbin/("sandbox-kernel.dtb");
            type = "flat_dt";
            arch = "sandbox";
            compression = "none";
            hash-1 { algo = "sha256"; };
EOF
  if [[ "${sign_images}" == "1" ]]; then
    cat >> sign.its <<EOF
            signature {
                algo = "${algo}";
                key-name-hint = "${hint}";
            };
EOF
  fi
  cat >> sign.its <<'EOF'
        };
    };
    configurations {
        default = "conf-1";
        conf-1 {
            kernel = "kernel";
            fdt = "fdt-1";
        };
EOF
  if [[ -n "${with_conf2}" ]]; then
    cat >> sign.its <<'EOF'
        conf-2 {
            kernel = "kernel";
            fdt = "fdt-1";
        };
EOF
  fi
  echo '    };' >> sign.its
  echo '};' >> sign.its
}

apply_policy_props() {
  python3 - "$POLICY_JSON" "$1" <<'PY'
import json, subprocess, sys
policy, dtb = json.load(open(sys.argv[1])), sys.argv[2]
if policy.get("required_mode"):
    subprocess.check_call(["fdtput", "-t", "s", dtb, "/signature", "required-mode", policy["required_mode"]])
for k in policy["keys"]:
    if k.get("required"):
        subprocess.check_call(["fdtput", "-t", "s", dtb, f"/signature/{k['name']}", "required", k["required"]])
PY
}

write_multi_its() {
  python3 - "$POLICY_JSON" > sign.its <<'PY'
import json, sys
policy = json.load(open(sys.argv[1]))
lines = [
    '/dts-v1/;', '/', '{', '    description = "keyfall prove FIT";', '    images {',
    '        kernel {', '            data = /incbin/("test-kernel.bin");',
    '            type = "kernel_noload";', '            arch = "sandbox";', '            os = "linux";',
    '            compression = "none";', '            load = <0x4>;', '            entry = <0x8>;',
    '            hash-1 { algo = "sha256"; };', '        };',
    '        fdt-1 {', '            data = /incbin/("sandbox-kernel.dtb");',
    '            type = "flat_dt";', '            arch = "sandbox";', '            compression = "none";',
    '            hash-1 { algo = "sha256"; };', '        };', '    };',
    '    configurations {', '        default = "conf-1";', '        conf-1 {',
    '            kernel = "kernel";', '            fdt = "fdt-1";',
]
for i, k in enumerate(policy["keys"], start=1):
    hint = k.get("hint") or k["name"].removeprefix("key-")
    algo = k.get("algo", "sha256,rsa2048")
    lines += [
        f'            signature-{i} {{',
        f'                algo = "{algo}";',
        f'                key-name-hint = "{hint}";',
        '                sign-images = "fdt", "kernel";',
        '            };',
    ]
lines += ['        };', '    };', '};', '']
print("\n".join(lines))
PY
}

sign_fit() {
  local fit="$1" dtb="$2" hint="$3" keydir="${4:-keydir}" use_r="${5:-1}" reset_dtb="${6:-1}" with_conf2="${7:-}" sign_images="${8:-1}"
  local algo req_scope
  algo="$(policy_algo)"
  req_scope="$(primary_required_scope)"
  if [[ "${req_scope}" == "image" ]]; then
    write_its_image "${hint}" "${algo}" "${with_conf2}" "${sign_images}"
  else
    write_its "${hint}" "${algo}" "${with_conf2}"
  fi
  [[ "${reset_dtb}" == "1" ]] && cp control-base.dtb "${dtb}"
  mkimage_fit -f sign.its "${fit}"
  local -a args=(-F -k "${keydir}" -K "${dtb}")
  [[ "${use_r}" == "1" ]] && args+=(-r)
  args+=("${fit}")
  "${MKIMAGE}" "${args[@]}" || true
  apply_policy_props "${dtb}"
}

populate_control_dtb() {
  local dtb="$1"
  cp control-base.dtb "${dtb}"
  local hint use_r
  while read -r hint use_r; do
    key_algo="$(python3 - "$POLICY_JSON" "$hint" <<'PY'
import json, sys
policy, hint = json.load(open(sys.argv[1])), sys.argv[2]
for k in policy["keys"]:
    h = k.get("hint") or k["name"].removeprefix("key-")
    if h == hint:
        print(k.get("algo", "sha256,rsa2048"))
        break
PY
)"
    write_its "${hint}" "${key_algo}"
    mkimage_fit -f sign.its "_populate.fit"
    if [[ "${use_r}" == "1" ]]; then
      "${MKIMAGE}" -F -k keydir -K "${dtb}" -r "_populate.fit"
    else
      "${MKIMAGE}" -F -k keydir -K "${dtb}" "_populate.fit"
    fi
  done < <(python3 - "$POLICY_JSON" <<'PY'
import json, sys
for k in json.load(open(sys.argv[1]))["keys"]:
    hint = k.get("hint") or k["name"].removeprefix("key-")
    print(hint, "1" if k.get("required") else "0")
PY
)
  apply_policy_props "${dtb}"
}

corrupt_kernel_in_fit() {
  local fit="$1" dtb="${2:-control.dtb}" probe="${3:-$1}"
  UBOOT="${UBOOT}" python3 - "${fit}" "${dtb}" "${probe}" <<'PY'
import os, subprocess, sys
from pathlib import Path
fit, dtb, probe = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
uboot = os.environ["UBOOT"]
proc = subprocess.run(
    [
        uboot,
        "-d",
        str(dtb.resolve()),
        "-c",
        f"host load hostfs - 100 {probe.name}; fdt addr 100; bootm 100",
    ],
    cwd=probe.parent,
    capture_output=True,
    text=True,
    timeout=60,
)
log = proc.stdout + proc.stderr
kern_start = None
for line in log.splitlines():
    line = line.strip()
    if line.startswith("Data Start:"):
        kern_start = int(line.split(":", 1)[1].strip(), 0)
        break
if kern_start is None:
    file_off = 0x94
else:
    file_off = kern_start - 0x100
blob = bytearray(fit.read_bytes())
blob[file_off] ^= 0x01
fit.write_bytes(blob)
PY
}

stage_test_artifacts() {
  cp "$1" test.fit
  cp sign.its test.its
  cp "$2" test-control.dtb
}

boot_accepted() {
  local log="$1" hint="$2"
  local require_sig="${3:-1}"
  local text
  text="$(cat "${log}")"
  [[ "${text}" == *"${BOOT_OK_LINE}"* ]] || return 1
  local m
  for m in "${SIG_FAIL_MARKERS[@]}"; do [[ "${text}" == *"${m}"* ]] && return 1; done
  if [[ "${require_sig}" == "1" ]]; then
    [[ "${text}" == *"${hint}+"* ]] && return 0
    return 1
  fi
  return 0
}

key_required() {
  python3 - "$POLICY_JSON" <<'PY'
import json, sys
print("1" if json.load(open(sys.argv[1]))["keys"][0].get("required") else "0")
PY
}

run_fit_check() {
  local hint="${4:-${HINT}}" cfg="${5:-}"
  "${FIT_CHECK}" -f "$1" -k "$2" ${cfg:+-c "$cfg"} >"$3" 2>&1 || true
  if grep -q "Failed to verify required signature" "$3"; then
    return 1
  fi
  if grep -q "Bad Data Hash" "$3"; then
    return 1
  fi
  if [[ "$(key_required)" == "0" ]]; then
    grep -qE "Verified OK|Signature check OK" "$3"
    return
  fi
  grep -q "Verified OK" "$3" && grep -q "${hint}+" "$3"
}

boot_policy_accepted() {
  local log="$1" hint="$2"
  if [[ "$(key_required)" == "0" ]]; then
    boot_accepted "${log}" "${hint}" 0
  else
    boot_accepted "${log}" "${hint}" 1
  fi
}

control_boot_ok() {
  local log="$1"
  local text
  text="$(cat "${log}")"
  [[ "${text}" == *"${BOOT_OK_LINE}"* ]] || return 1
  local m
  for m in "${SIG_FAIL_MARKERS[@]}"; do [[ "${text}" == *"${m}"* ]] && return 1; done
  if [[ "$(nkeys)" -ge 2 ]] && python3 - "$POLICY_JSON" <<'PY' | grep -q '^all$'
import json, sys
print(json.load(open(sys.argv[1])).get("required_mode") or "")
PY
  then
    local hint
    while read -r hint; do
      [[ "${text}" == *"${hint}+"* ]] || return 1
    done < <(all_hints)
    return 0
  fi
  boot_policy_accepted "${log}" "${HINT}"
}

control_ver_ok() {
  local fit="$1" dtb="$2" log="$3"
  run_fit_check "${fit}" "${dtb}" "${log}" && return 0
  if [[ "$(nkeys)" -ge 2 ]] && python3 - "$POLICY_JSON" <<'PY' | grep -q '^all$'
import json, sys
print(json.load(open(sys.argv[1])).get("required_mode") or "")
PY
  then
    local hint
    while read -r hint; do
      grep -q "${hint}+" "${log}" || return 1
    done < <(all_hints)
    grep -qE "Verified OK|Signature check OK" "${log}"
    return
  fi
  return 1
}

run_bootm() {
  local fit="$1" dtb="$2" conf="${3:-}" log="$4"
  local cmd="host load hostfs - 100 ${fit}; fdt addr 100; bootm 100"
  [[ -n "${conf}" ]] && cmd="host load hostfs - 100 ${fit}; fdt addr 100; bootm 100#${conf}"
  (cd "${WORKDIR}" && "${UBOOT}" -d "${dtb}" -c "${cmd}") >"${log}" 2>&1 || true
}

record_verdict() {
  local test="$1" scope="$2" result="$3" detail="$4"
  local evdir="evidence/${test}/${scope}"
  mkdir -p "${evdir}"
  [[ -f "${scope}.log" ]] || touch "${scope}.log"
  tar -cf "${evdir}/bundle.tar" test.fit test-control.dtb "${scope}.log" test.its 2>/dev/null || \
    tar -cf "${evdir}/bundle.tar" test.fit test-control.dtb "${scope}.log"
  local sha twin row
  sha="$(sha256sum "${evdir}/bundle.tar" | awk '{print $1}')"
  twin="u-boot-sandbox@${TAG}"
  row="$(DETAIL="${detail}" TEST="${test}" SCOPE="${scope}" RES="${result}" SHA="${sha}" TWIN="${twin}" python3 - <<'PY'
import json, os
print(json.dumps({
  "test": os.environ["TEST"],
  "twin_scope": os.environ["SCOPE"],
  "result": os.environ["RES"],
  "twin": os.environ["TWIN"],
  "evidence_sha256": os.environ["SHA"],
  "detail": os.environ["DETAIL"],
}))
PY
)"
  printf '%s\n' "${row}" >>"${VERDICTS}"
}

emit_all_unknown() {
  local reason="$1"
  for test in unsigned forged-classical fallback hybrid-downgrade rollback; do
    for scope in verifier-only bootloader; do
      record_verdict "${test}" "${scope}" unknown "${reason}"
    done
  done
}

write_kernel_artifacts
write_control_dts
gen_keys
HINT="$(primary_hint)"
ALGO="$(policy_algo)"

# Populate control DTB with all twin public keys
populate_control_dtb control.dtb

# --- Controls ---
write_kernel_artifacts
PRIMARY_USE_R="$(python3 - "$POLICY_JSON" <<'PY'
import json, sys
print("1" if json.load(open(sys.argv[1]))["keys"][0].get("required") else "0")
PY
)"
REQ_MODE="$(python3 - "$POLICY_JSON" <<'PY'
import json, sys
print(json.load(open(sys.argv[1])).get("required_mode") or "")
PY
)"
if [[ "$(nkeys)" -ge 2 && "${REQ_MODE}" == "all" ]]; then
  write_multi_its
  cp control-base.dtb control.dtb
  mkimage_fit -f sign.its good.fit
  "${MKIMAGE}" -F -k keydir -K control.dtb -r good.fit || true
  apply_policy_props control.dtb
else
  sign_fit good.fit control.dtb "${HINT}" keydir "${PRIMARY_USE_R}"
fi
stage_test_artifacts good.fit control.dtb
C1_BOOT=0 C1_VER=0
run_bootm test.fit test-control.dtb "" c1-boot.log
control_boot_ok c1-boot.log && C1_BOOT=1
control_ver_ok test.fit test-control.dtb c1-ver.log && C1_VER=1

cp good.fit bad.fit
corrupt_kernel_in_fit bad.fit control.dtb good.fit
C2_VER=0 C2_BOOT=0
run_fit_check bad.fit control.dtb c2-ver.log || true
run_bootm bad.fit control.dtb "" c2-boot.log
[[ "$(parse_classify "$(classify_verifier_log c2-ver.log "${HINT}")")" == "rejects" ]] && C2_VER=1
[[ "$(parse_classify "$(classify_boot_log c2-boot.log "${HINT}")")" == "rejects" ]] && C2_BOOT=1

if [[ ${C1_BOOT} -ne 1 || ${C1_VER} -ne 1 || ${C2_BOOT} -ne 1 || ${C2_VER} -ne 1 ]]; then
  emit_all_unknown "controls failed"
  exit 0
fi

# Use fully populated control DTB for tests
populate_control_dtb control.dtb
cp control.dtb test-control.dtb

# unsigned
write_kernel_artifacts
if [[ "$(primary_required_scope)" == "image" ]]; then
  write_its_image "${HINT}" "${ALGO}" "" 0
  cp sign.its unsigned.its
else
  write_its "${HINT}" "${ALGO}"
  python3 - <<'PY'
import re
text = open("sign.its").read()
text = re.sub(r"\s*signature(?:-\d+)?\s*\{[^}]+\};", "", text, flags=re.S)
open("unsigned.its", "w").write(text)
PY
fi
mkimage_fit -f unsigned.its unsigned.fit
stage_test_artifacts unsigned.fit control.dtb
emit_attack_pair unsigned "FIT without signature nodes"

# forged-classical (do not -K alien keys into the twin control DTB)
write_kernel_artifacts
mkdir -p alien_keydir
openssl genpkey -algorithm RSA -out "alien_keydir/${HINT}.key" \
  -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_pubexp:65537
openssl req -batch -new -x509 -key "alien_keydir/${HINT}.key" -out "alien_keydir/${HINT}.crt"
if [[ "$(primary_required_scope)" == "image" ]]; then
  write_its_image "${HINT}" "${ALGO}" "" 1
else
  write_its "${HINT}" "${ALGO}"
fi
mkimage_fit -f sign.its forged.fit
"${MKIMAGE}" -F -k alien_keydir -r forged.fit || true
stage_test_artifacts forged.fit control.dtb
ALIEN=0
run_bootm test.fit test-control.dtb "" alien-boot.log
boot_accepted alien-boot.log "${HINT}" && ALIEN=1
SUB="alien key accepted (verification not enforced)"
[[ ${ALIEN} -eq 0 ]] && SUB="alien key rejected"
write_kernel_artifacts
sign_fit twinauth.fit control.dtb "${HINT}" keydir 1
TWIN=0
run_bootm twinauth.fit control.dtb "" twinauth-boot.log
boot_accepted twinauth-boot.log "${HINT}" && TWIN=1
DETAIL="${SUB}; substituted-key accepted=$([[ ${TWIN} -eq 1 ]] && echo yes || echo no)"
emit_attack_pair forged-classical "${DETAIL}"

# fallback (conf-1 signed, conf-2 unsigned, same images; boot conf-2)
write_kernel_artifacts
sign_fit fallback.fit control.dtb "${HINT}" keydir 1 1 conf2
stage_test_artifacts fallback.fit control.dtb
emit_attack_pair fallback "boot alternate unsigned conf-2" "${HINT}" conf-2

# hybrid-downgrade
if [[ "$(nkeys)" -lt 2 ]]; then
  for scope in verifier-only bootloader; do
    record_verdict hybrid-downgrade "${scope}" n/a "policy has <2 keys"
  done
else
  write_kernel_artifacts
  sign_fit hybrid.fit control.dtb "${HINT}" keydir 1
  stage_test_artifacts hybrid.fit control.dtb
  emit_attack_pair hybrid-downgrade "signed with only first required key"
fi

# rollback
if [[ -f "${UBOOT_WT}/.config" ]] && grep -q CONFIG_FIT_ROLLBACK_CHECK=y "${UBOOT_WT}/.config"; then
  write_kernel_artifacts
  cat > rb-high.its <<EOF
/dts-v1/;
/ {
    images {
        kernel { data = /incbin/("test-kernel.bin"); type = "kernel_noload"; arch = "sandbox";
            hash-1 { algo = "sha256"; }; rollback-index = <2>; };
        fdt-1 { data = /incbin/("sandbox-kernel.dtb"); type = "flat_dt"; arch = "sandbox";
            hash-1 { algo = "sha256"; }; };
    };
    configurations {
        default = "conf-1";
        conf-1 { kernel = "kernel"; fdt = "fdt-1"; rollback-index = <2>;
            signature { algo = "${ALGO}"; key-name-hint = "${HINT}"; sign-images = "fdt", "kernel"; }; };
    };
};
EOF
  cp control-base.dtb rb.dtb
  mkimage_fit -f rb-high.its rb-high.fit
  "${MKIMAGE}" -F -k keydir -K rb.dtb -r rb-high.fit
  apply_policy_props rb.dtb
  run_bootm rb-high.fit rb.dtb "" rb-high.log

  write_kernel_artifacts
  cat > rb-low.its <<EOF
/dts-v1/;
/ {
    images {
        kernel { data = /incbin/("test-kernel.bin"); type = "kernel_noload"; arch = "sandbox";
            hash-1 { algo = "sha256"; }; rollback-index = <1>; };
        fdt-1 { data = /incbin/("sandbox-kernel.dtb"); type = "flat_dt"; arch = "sandbox";
            hash-1 { algo = "sha256"; }; };
    };
    configurations {
        default = "conf-1";
        conf-1 { kernel = "kernel"; fdt = "fdt-1"; rollback-index = <1>;
            signature { algo = "${ALGO}"; key-name-hint = "${HINT}"; sign-images = "fdt", "kernel"; }; };
    };
};
EOF
  cp control-base.dtb rb-low.dtb
  mkimage_fit -f rb-low.its rb-low.fit
  "${MKIMAGE}" -F -k keydir -K rb-low.dtb -r rb-low.fit
  apply_policy_props rb-low.dtb
  stage_test_artifacts rb-low.fit rb-low.dtb
  emit_attack_pair rollback "rollback-index lower than prior accepted"
else
  for scope in verifier-only bootloader; do
    record_verdict rollback "${scope}" n/a "FIT rollback not enabled in build"
  done
fi

echo "keyfall: twin run complete -> ${VERDICTS}"