#!/usr/bin/env bash
# Build a vendor-like control DTB (vendor keys embedded) from policy.json.
set -euo pipefail

TAG="${1:-v2024.10}"
POLICY_JSON="${2:?policy.json}"
OUT_DTB="${3:?out.dtb}"

UBOOT_WT="/opt/keyfall/uboot/${TAG}"
MKIMAGE="${UBOOT_WT}/tools/mkimage"
mkimage_fit() {
  local out="${@: -1}"
  "${MKIMAGE}" -E -p 0x10000 "$@" || test -s "${out}"
}
WORKDIR="$(mktemp -d /tmp/keyfall-vendor-XXXX)"
trap 'rm -rf "${WORKDIR}"' EXIT

cp "${POLICY_JSON}" "${WORKDIR}/policy.json"
cd "${WORKDIR}"

python3 - policy.json > control-base.dts <<'PY'
import json
policy = json.load(open("policy.json"))
lines = [
    '/dts-v1/;', '', '/ {',
    '    compatible = "sandbox";',
    '    binman { };',
    '    reset@0 { compatible = "sandbox,reset"; };',
    '',
    '    signature {',
]
if policy.get("required_mode"):
    lines.append(f'        required-mode = "{policy["required_mode"]}";')
for k in policy["keys"]:
    name = k["name"]
    hint = k.get("hint") or name.removeprefix("key-")
    algo = k.get("algo", "sha256,rsa2048")
    lines += [f'        {name} {{', f'            key-name-hint = "{hint}";', f'            algo = "{algo}";']
    if k.get("required"):
        lines.append(f'            required = "{k["required"]}";')
    lines.append('        };')
lines += ['    };', '};', '']
print("\n".join(lines))
PY
dtc -I dts -O dtb -o control-base.dtb control-base.dts

mkdir -p vendor_keydir
python3 - <<'PY'
import json, subprocess
from pathlib import Path
policy = json.load(open("policy.json"))
for k in policy["keys"]:
    hint = k.get("hint") or k["name"].removeprefix("key-")
    key = Path("vendor_keydir") / f"{hint}.key"
    crt = Path("vendor_keydir") / f"{hint}.crt"
    subprocess.check_call([
        "openssl", "genpkey", "-algorithm", "RSA", "-out", str(key),
        "-pkeyopt", "rsa_keygen_bits:2048", "-pkeyopt", "rsa_keygen_pubexp:65537",
    ])
    subprocess.check_call(["openssl", "req", "-batch", "-new", "-x509", "-key", str(key), "-out", str(crt)])
PY

dd if=/dev/zero of=test-kernel.bin bs=1 count=64 2>/dev/null
printf '/dts-v1/;\n/ { compatible = "sandbox"; };\n' > sandbox-kernel.dts
dtc -I dts -O dtb -o sandbox-kernel.dtb sandbox-kernel.dts

cp control-base.dtb vendor.dtb
while read -r hint algo use_r; do
  cat > sign.its <<EOF
/dts-v1/;
/ {
    images {
        kernel { data = /incbin/("test-kernel.bin"); type = "kernel_noload"; arch = "sandbox";
            hash-1 { algo = "sha256"; }; };
        fdt-1 { data = /incbin/("sandbox-kernel.dtb"); type = "flat_dt"; arch = "sandbox";
            hash-1 { algo = "sha256"; }; };
    };
    configurations {
        default = "conf-1";
        conf-1 { kernel = "kernel"; fdt = "fdt-1";
            signature { algo = "${algo}"; key-name-hint = "${hint}"; sign-images = "fdt", "kernel"; }; };
    };
};
EOF
  mkimage_fit -f sign.its vendor.fit
  if [[ "${use_r}" == "1" ]]; then
    "${MKIMAGE}" -F -k vendor_keydir -K vendor.dtb -r vendor.fit || true
  else
    "${MKIMAGE}" -F -k vendor_keydir -K vendor.dtb vendor.fit || true
  fi
done < <(python3 - <<'PY'
import json
for k in json.load(open("policy.json"))["keys"]:
    hint = k.get("hint") or k["name"].removeprefix("key-")
    algo = k.get("algo", "sha256,rsa2048")
    use_r = "1" if k.get("required") else "0"
    print(hint, algo, use_r)
PY
)

python3 - <<'PY'
import json, subprocess
policy = json.load(open("policy.json"))
if policy.get("required_mode"):
    subprocess.check_call(["fdtput", "-t", "s", "vendor.dtb", "/signature", "required-mode", policy["required_mode"]])
for k in policy["keys"]:
    if k.get("required"):
        subprocess.check_call(["fdtput", "-t", "s", "vendor.dtb", f"/signature/{k['name']}", "required", k["required"]])
PY

cp vendor.dtb "${OUT_DTB}"