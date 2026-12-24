#!/bin/sh
# Download a pinned capsulectl release into ./bin and the settlement plugin of a pinned actionstate release, each
# checked against its release's SHA256SUMS. The downloads make no api.github.com call, whose anonymous rate limit
# shared CI runners exhaust.
set -eu
VERSION="${CAPSULECTL_VERSION:-v0.1.26}"
PLUGIN_RELEASE="${CAPSULECTL_PLUGIN_RELEASE:-actionstate/v0.45.0}"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in x86_64|amd64) ARCH=amd64 ;; arm64|aarch64) ARCH=arm64 ;; esac
case "$OS-$ARCH" in
  darwin-arm64|linux-amd64|linux-arm64) ;;
  *) echo "No prebuilt capsulectl and settlement plugin for $OS-$ARCH." >&2; exit 1 ;;
esac
mkdir -p bin
# fetch RELEASE ASSET: download ASSET of action-state-group's RELEASE into bin and check its digest.
fetch() {
  curl -fsSL -o "bin/$2" "https://github.com/action-state-group/$1/$2"
  curl -fsSL -o bin/SHA256SUMS "https://github.com/action-state-group/$1/SHA256SUMS"
  (cd bin && grep " $2\$" SHA256SUMS | { command -v sha256sum >/dev/null && sha256sum -c - || shasum -a 256 -c -; })
  rm bin/SHA256SUMS
  chmod +x "bin/$2"
}
CORE="capsulectl-$VERSION-$OS-$ARCH"
PLUGIN="capsulectl-settlement-${PLUGIN_RELEASE##*/}-$OS-$ARCH"
fetch "capsule-evidence/releases/download/capsulectl/$VERSION" "$CORE"
mv "bin/$CORE" bin/capsulectl
fetch "actionstate/releases/download/$PLUGIN_RELEASE" "$PLUGIN"
# The plugin goes under bin/home, not the person's own ~/.local; hello/evidence.py points capsulectl at it.
mkdir -p bin/home
env -u CAPSULECTL_PLUGIN_ROOTS HOME="$PWD/bin/home" bin/capsulectl plugin install "./bin/$PLUGIN" >/dev/null
rm "bin/$PLUGIN"
bin/capsulectl --version
