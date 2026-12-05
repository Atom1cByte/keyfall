#!/usr/bin/env bash
set -euo pipefail
WT="${1:-/opt/keyfall/uboot/v2024.10}"
MF="${WT}/scripts/dtc/Makefile"
if [[ -f "${MF}" ]]; then
  grep -q 'skip pylibfdt' "${MF}" || sed -i '/pylibfdt/s/^/# keyfall skip /' "${MF}"
fi