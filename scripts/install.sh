#!/usr/bin/env bash
set -euo pipefail

REPO="${AIFUZZER_REPO:-Shura5860/aifuzzer}"
INSTALL_DIR="${AIFUZZER_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Linux:x86_64)
    ASSET="aifuzzer-linux-x86_64.tar.gz"
    ;;
  Darwin:arm64)
    ASSET="aifuzzer-macos-arm64.tar.gz"
    ;;
  *)
    echo "Unsupported platform: ${OS}/${ARCH}. Install from source via 'cargo install --path crates/aifuzzer'." >&2
    exit 1
    ;;
esac

URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${URL}..."
curl -fsSL "$URL" -o "${TMP_DIR}/${ASSET}"
mkdir -p "${INSTALL_DIR}"
tar -xzf "${TMP_DIR}/${ASSET}" -C "${TMP_DIR}"
install -m 0755 "${TMP_DIR}/aifuzzer" "${INSTALL_DIR}/aifuzzer"
echo "Installed aifuzzer to ${INSTALL_DIR}/aifuzzer"
