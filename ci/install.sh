#!/bin/sh
# Install the shawsec CLI (and optionally syft) on a CI runner, verifying SHA-256 checksums.
#
#   sh ci/install.sh                 # shawsec only
#   sh ci/install.sh --with-syft     # shawsec + syft for SBOM generation
#
# Environment:
#   SHAWSEC_VERSION       CLI release to install (default below)
#   SYFT_VERSION          syft release to install (default below)
#   SHAWSEC_INSTALL_DIR   where to put the binaries (default: $HOME/.shawsec/bin)
#   SHAWSEC_DOWNLOAD_URL  override the CLI download base URL (mirrors, testing)
# Prints the install directory on the last line; add it to PATH.
set -eu

SHAWSEC_VERSION="${SHAWSEC_VERSION:-v0.3.1}"
SYFT_VERSION="${SYFT_VERSION:-v1.57.2}"
DIR="${SHAWSEC_INSTALL_DIR:-$HOME/.shawsec/bin}"
BASE="${SHAWSEC_DOWNLOAD_URL:-https://github.com/shawsec/shawsec-cli/releases/download/$SHAWSEC_VERSION}"
WITH_SYFT=0
[ "${1:-}" = "--with-syft" ] && WITH_SYFT=1

log() { echo "shawsec-install: $*" >&2; }
fail() { log "error: $*"; exit 1; }

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  MINGW*|MSYS*|CYGWIN*) os=windows ;;
  *) fail "unsupported OS $(uname -s)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) fail "unsupported CPU $(uname -m)" ;;
esac
ext=""; [ "$os" = windows ] && ext=".exe"

if command -v curl >/dev/null 2>&1; then fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then fetch() { wget -q -O "$2" "$1"; }
else fail "curl or wget is required"; fi

if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else fail "sha256sum or shasum is required"; fi

# verify FILE NAME CHECKSUMS: the checksum line for NAME must match FILE
verify() {
  want=$(awk -v n="$2" '$2 == n || $2 == "*"n {print $1}' "$3")
  [ -n "$want" ] || fail "no checksum listed for $2"
  [ "$(sha "$1")" = "$want" ] || fail "checksum mismatch for $2"
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$DIR"

name="shawsec-$os-$arch$ext"
log "installing shawsec $SHAWSEC_VERSION ($os/$arch)"
fetch "$BASE/$name" "$tmp/$name"
fetch "$BASE/checksums.txt" "$tmp/checksums.txt"
verify "$tmp/$name" "$name" "$tmp/checksums.txt"
mv "$tmp/$name" "$DIR/shawsec$ext"
chmod +x "$DIR/shawsec$ext"

if [ "$WITH_SYFT" = 1 ]; then
  v="${SYFT_VERSION#v}"
  sbase="https://github.com/anchore/syft/releases/download/v$v"
  if [ "$os" = windows ]; then sfile="syft_${v}_windows_$arch.zip"; else sfile="syft_${v}_${os}_$arch.tar.gz"; fi
  log "installing syft v$v"
  fetch "$sbase/$sfile" "$tmp/$sfile"
  fetch "$sbase/syft_${v}_checksums.txt" "$tmp/syft-checksums.txt"
  verify "$tmp/$sfile" "$sfile" "$tmp/syft-checksums.txt"
  if [ "$os" = windows ]; then
    # Git Bash on Windows runners has no unzip: PowerShell's Expand-Archive instead
    if command -v unzip >/dev/null 2>&1; then (cd "$tmp" && unzip -q "$sfile" syft.exe)
    else powershell.exe -NoProfile -Command "Expand-Archive -Force -Path '$(cygpath -w "$tmp/$sfile")' -DestinationPath '$(cygpath -w "$tmp")'"; fi
  else tar -xzf "$tmp/$sfile" -C "$tmp" syft; fi
  mv "$tmp/syft$ext" "$DIR/syft$ext"
  chmod +x "$DIR/syft$ext"
fi

log "installed to $DIR"
echo "$DIR"
