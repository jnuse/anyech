#!/bin/bash
# Build the Windows release bundle.
#
# Produces, under $OUT:
#   anyech.exe                      the binary
#   anyech.conf                     DoH configuration, ready to edit
#   anyech.conf.example             full annotated reference config
#   setup-cert.ps1                  certificate generate/install/uninstall
#   setup-service.ps1               WinSW service install/uninstall/start/stop
#   mkcert.exe                      local CA tool used by the script
#   anyech-service.exe              WinSW (Windows service wrapper)
#   anyech-service.xml              WinSW configuration (%BASE% based)
#   README.md                       usage notes
#   service_examples.md             WinSW Windows service example
#   SHA256SUMS.txt                  checksums
#   anyech-<version>-windows-amd64.zip   the above, zipped
#
# Shared by local builds and CI so the published artifact is reproducible.
#
# Usage: ./scripts/package-windows.sh <version> [outdir]
#   MKCERT_EXE=/path/to/mkcert.exe  skip the download (e.g. offline builds)
#   WINSW_EXE=/path/to/winsw.exe    skip the WinSW download (e.g. offline builds)

set -euo pipefail

VERSION="${1:?usage: package-windows.sh <version> [outdir]}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Resolve OUT against the caller's cwd, then make it absolute so paths stay
# correct regardless of later subshells.
mkdir -p "${2:-dist}"
OUT="$(cd "${2:-dist}" && pwd)"

# mkcert is bundled so the certificate script works without extra downloads.
MKCERT_VERSION="v1.4.4"
MKCERT_URL="https://github.com/FiloSottile/mkcert/releases/download/${MKCERT_VERSION}/mkcert-${MKCERT_VERSION}-windows-amd64.exe"
MKCERT_SHA256="d2660b50a9ed59eada480750561c96abc2ed4c9a38c6a24d93e30e0977631398"

WINSW_VERSION="v2.12.0"
WINSW_URL="https://github.com/winsw/winsw/releases/download/${WINSW_VERSION}/WinSW-x64.exe"

PKG="$ROOT/packaging/win"
NAME="anyech-${VERSION}-windows-amd64"

echo "==> packaging anyech ${VERSION} into ${OUT}/"
rm -rf "$OUT"
mkdir -p "$OUT"

echo "==> building anyech.exe"
(cd "$ROOT" && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
  -o "$OUT/anyech.exe" .)

echo "==> fetching mkcert ${MKCERT_VERSION}"
if [ -n "${MKCERT_EXE:-}" ]; then
  cp "$MKCERT_EXE" "$OUT/mkcert.exe"
else
  curl -fsSL --retry 3 -o "$OUT/mkcert.exe" "$MKCERT_URL"
fi

# Verify the bundled tool really is the one we expect.
actual="$(sha256sum "$OUT/mkcert.exe" | cut -d' ' -f1)"
if [ "$actual" != "$MKCERT_SHA256" ]; then
  echo "mkcert.exe checksum mismatch: got $actual, want $MKCERT_SHA256" >&2
  exit 1
fi
echo "    mkcert.exe verified"

echo "==> fetching WinSW ${WINSW_VERSION}"
if [ -n "${WINSW_EXE:-}" ]; then
  cp "$WINSW_EXE" "$OUT/anyech-service.exe"
else
  curl -fsSL --retry 3 -o "$OUT/anyech-service.exe" "$WINSW_URL"
fi
# The WinSW release page does not publish a checksum file; verify the file is
# a PE executable with the expected minimum size instead.
size="$(wc -c < "$OUT/anyech-service.exe" | tr -d ' ')"
if [ "$size" -lt 1000000 ]; then
  echo "anyech-service.exe looks truncated (size $size)" >&2
  exit 1
fi
if [ "$(head -c 2 "$OUT/anyech-service.exe" | od -An -tx1 | tr -d ' \n')" != "4d5a" ]; then
  echo "anyech-service.exe is not a Windows PE executable" >&2
  exit 1
fi
echo "    anyech-service.exe verified (size $size)"

echo "==> copying packaging files"
cp "$PKG/anyech.conf"     "$OUT/anyech.conf"
cp "$PKG/anyech-service.xml" "$OUT/anyech-service.xml"
cp "$ROOT/anyech.conf.example" "$OUT/anyech.conf.example"
cp "$PKG/setup-cert.ps1"  "$OUT/setup-cert.ps1"
cp "$PKG/setup-service.ps1" "$OUT/setup-service.ps1"
cp "$PKG/README.md"       "$OUT/README.md"
cp "$ROOT/service_examples.md" "$OUT/service_examples.md"

echo "==> checksums"
(cd "$OUT" && sha256sum anyech.exe mkcert.exe anyech-service.exe > SHA256SUMS.txt)

echo "==> zipping ${NAME}.zip"
(cd "$OUT" && zip -q -9 "${NAME}.zip" \
  anyech.exe anyech.conf anyech.conf.example anyech-service.exe anyech-service.xml setup-cert.ps1 setup-service.ps1 mkcert.exe README.md service_examples.md SHA256SUMS.txt)

echo "==> done"
(cd "$OUT" && ls -l)
