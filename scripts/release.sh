#!/usr/bin/env bash
# CyberProbe Multi-Arch Release Builder & Checksum/Signing Helper
# Usage:
#   VERSION=0.4.0 ./scripts/release.sh
# Optional offline signing (never commit private keys to git):
#   CYBERPROBE_SIGNING_PRIVATE_KEY="<base64-ed25519-private-key>" VERSION=0.4.0 ./scripts/release.sh

set -euo pipefail

VERSION="${VERSION:-0.4.0}"
OUT_DIR="${OUT_DIR:-dist}"

mkdir -p "${OUT_DIR}"
rm -f "${OUT_DIR}/checksums.txt" "${OUT_DIR}/release-manifest.json"

echo "[release] Building CyberProbe v${VERSION} (CGO_ENABLED=0, pure Go)..."
for arch in amd64 arm64; do
  for bin in server agent; do
    out="${OUT_DIR}/cyberprobe-${bin}-linux-${arch}"
    echo "  -> ${out}"
    CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" \
      go build -trimpath \
      -ldflags="-s -w -X main.Version=${VERSION}" \
      -o "${out}" \
      "./cmd/${bin}"
  done
done

echo "[release] Generating SHA-256 checksums..."
(cd "${OUT_DIR}" && sha256sum cyberprobe-* > checksums.txt)
cat "${OUT_DIR}/checksums.txt"

echo "[release] Writing release-manifest.json..."
{
  printf '{\n'
  printf '  "version": "%s",\n' "${VERSION}"
  printf '  "assets": {\n'
  first=1
  while read -r sha fname; do
    sig="REPLACE_WITH_ED25519_SIGNATURE_B64"
    if [[ -n "${CYBERPROBE_SIGNING_PRIVATE_KEY:-}" ]]; then
      sig="$(go run ./cmd/server -sign-file "${OUT_DIR}/${fname}" | awk '/^signature:/ {print $2}')"
    fi
    if [[ "${first}" -eq 0 ]]; then
      printf ',\n'
    fi
    first=0
    printf '    "%s": { "sha256": "%s", "signature": "%s" }' "${fname}" "${sha}" "${sig}"
  done < "${OUT_DIR}/checksums.txt"
  printf '\n  }\n}\n'
} > "${OUT_DIR}/release-manifest.json"

if command -v minisign >/dev/null 2>&1 && [[ -n "${MINISIGN_SECRET_KEY:-}" ]]; then
  echo "[release] Signing checksums.txt with minisign..."
  minisign -Sm "${OUT_DIR}/checksums.txt" -s "${MINISIGN_SECRET_KEY}"
elif [[ -z "${CYBERPROBE_SIGNING_PRIVATE_KEY:-}" ]]; then
  echo "[release] Offline signing placeholder:"
  echo "  Option A (built-in Ed25519): CYBERPROBE_SIGNING_PRIVATE_KEY=<key> VERSION=${VERSION} ./scripts/release.sh"
  echo "  Option B (minisign):         minisign -Sm ${OUT_DIR}/checksums.txt -s /path/to/offline.key"
fi

echo "[release] Done. Artifacts written to ${OUT_DIR}/"
