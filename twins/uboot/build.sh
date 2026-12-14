#!/usr/bin/env bash
# Build U-Boot sandbox with FIT signature support for keyfall prove twin.
set -euo pipefail

TAG="${1:-v2024.10}"
UBOOT_ROOT="/opt/keyfall/uboot"
SRC="${UBOOT_ROOT}/src"
WT="${UBOOT_ROOT}/${TAG}"
MARKER="${WT}/.keyfall-built"

if [[ -f "${MARKER}" && -x "${WT}/u-boot" && -x "${WT}/tools/mkimage" ]]; then
  echo "keyfall: U-Boot ${TAG} already built at ${WT}"
  exit 0
fi

mkdir -p "${UBOOT_ROOT}"

if [[ ! -d "${SRC}/.git" ]]; then
  echo "keyfall: cloning u-boot into ${SRC}"
  git clone --filter=blob:none https://github.com/u-boot/u-boot.git "${SRC}"
fi

if [[ ! -d "${WT}" ]]; then
  echo "keyfall: worktree ${TAG} -> ${WT}"
  git -C "${SRC}" fetch --tags --depth 1 origin "refs/tags/${TAG}:refs/tags/${TAG}" 2>/dev/null || \
    git -C "${SRC}" fetch --tags origin
  git -C "${SRC}" worktree add -f "${WT}" "${TAG}"
fi

cd "${WT}"

if ! command -v dtc >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq \
    build-essential bc bison flex swig libssl-dev \
    python3 python3-dev python3-setuptools python3-pyelftools \
    device-tree-compiler libsdl2-dev uuid-dev libgnutls28-dev \
    git openssl sbsigntool efitools
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bash "${SCRIPT_DIR}/patch_pylibfdt.sh" "${WT}"

make sandbox_defconfig
if [[ -x ./scripts/config ]]; then
  ./scripts/config --enable CONFIG_FIT_SIGNATURE
  ./scripts/config --enable CONFIG_RSA
  ./scripts/config --enable CONFIG_ECDSA
  ./scripts/config --disable CONFIG_FIT_CIPHER
  ./scripts/config --set-val CONFIG_PYLIBFDT n 2>/dev/null || true
  ./scripts/config --enable CONFIG_FIT_ROLLBACK_CHECK 2>/dev/null || true
fi
make olddefconfig
make -j"$(nproc)" NO_SDL=1 2>&1
make tools-only NO_SDL=1 2>&1

touch "${MARKER}"
echo "keyfall: U-Boot ${TAG} ready: ${WT}"