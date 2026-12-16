#!/bin/sh
# Build the release archives into dist/: kinko-gate-<os>-<arch>.tar.gz (binary, deploy/,
# README, LICENSE, AGENTS.md), SHA256SUMS and, with SIGN_KEY set, SHA256SUMS.asc.
#   scripts/release.sh 0.1.0
# The archive names carry no version, so .../releases/latest/download/<name> always works.
set -eu
V=${1:?usage: release.sh <version>}
cd "$(dirname "$0")/.."
rm -rf dist
mkdir -p dist
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  os=${t%/*}; arch=${t#*/}
  d=dist/kinko-gate-$V-$os-$arch
  mkdir -p "$d"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$V" -o "$d/kinko-gate" .
  cp -r deploy README.md LICENSE AGENTS.md PROTOCOL.md SECURITY.md "$d/"
  tar -C dist -czf "dist/kinko-gate-$os-$arch.tar.gz" --owner=0 --group=0 "kinko-gate-$V-$os-$arch"
  rm -rf "$d"
done
cp scripts/install-online.sh dist/install.sh
(cd dist && sha256sum kinko-gate-*.tar.gz install.sh > SHA256SUMS)
if [ -n "${SIGN_KEY:-}" ]; then
  gpg ${GNUPGHOME:+--homedir "$GNUPGHOME"} ${SIGN_PASSFILE:+--pinentry-mode loopback --passphrase-file "$SIGN_PASSFILE"} \
    --batch --yes --local-user "$SIGN_KEY" --armor --detach-sign -o dist/SHA256SUMS.asc dist/SHA256SUMS
fi
ls -l dist
