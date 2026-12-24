#!/bin/sh
# Download a pinned capsulectl release into ./bin and check it against the release's SHA256SUMS, then install its
# settlement plugin from the pinned actionstate release (capsulectl verifies that download's build attestation).
set -eu
VERSION="${CAPSULECTL_VERSION:-v0.1.26}"
PLUGIN_RELEASE="${CAPSULECTL_PLUGIN_RELEASE:-actionstate/v0.45.0}"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in x86_64|amd64) ARCH=amd64 ;; arm64|aarch64) ARCH=arm64 ;; esac
NAME="capsulectl-$VERSION-$OS-$ARCH"
BASE="https://github.com/action-state-group/capsule-evidence/releases/download/capsulectl/$VERSION"
mkdir -p bin
if ! curl -fsSL -o "bin/$NAME" "$BASE/$NAME"; then
  echo "No prebuilt capsulectl for $OS-$ARCH. The demo also needs the settlement plugin of $PLUGIN_RELEASE." >&2
  exit 1
fi
curl -fsSL -o bin/SHA256SUMS "$BASE/SHA256SUMS"
(cd bin && grep " $NAME\$" SHA256SUMS | { command -v sha256sum >/dev/null && sha256sum -c - || shasum -a 256 -c -; })
mv "bin/$NAME" bin/capsulectl
chmod +x bin/capsulectl
rm bin/SHA256SUMS
# The plugin goes under bin/home, not the person's own ~/.local; hello/evidence.py points capsulectl at it.
mkdir -p bin/home
env -u CAPSULECTL_PLUGIN_ROOTS HOME="$PWD/bin/home" bin/capsulectl plugin install settlement --release "$PLUGIN_RELEASE" >/dev/null
bin/capsulectl --version
