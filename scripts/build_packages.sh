#!/usr/bin/env bash
set -euo pipefail

# Build multi-arch (arm64 + amd64) release binaries and nfpm Linux packages
# (`dinkydb` .deb/.rpm + `php8.5-dinkydb` .deb) into dist/packages/ with SHA256SUMS.

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo not found in PATH" >&2
  exit 1
fi
if ! command -v nfpm >/dev/null 2>&1; then
  echo "error: nfpm not found in PATH" >&2
  exit 1
fi
if ! command -v envsubst >/dev/null 2>&1; then
  echo "error: envsubst not found in PATH" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

PKG_VERSION="${PKG_VERSION:-$(awk -F'"' '/^\[workspace\.package\]/{in_pkg=1; next} /^\[/{in_pkg=0} in_pkg && /^version[[:space:]]*=/{print $2; exit}' Cargo.toml)}"
if [[ -z "$PKG_VERSION" ]]; then
  echo "error: failed to read workspace.package.version from Cargo.toml" >&2
  exit 1
fi
export PKG_VERSION

ARCHES="${ARCHES:-arm64 amd64}"
OUT_DIR="$REPO_ROOT/dist/packages"
mkdir -p "$OUT_DIR"
rm -f "$OUT_DIR"/*.deb "$OUT_DIR"/*.rpm "$OUT_DIR/SHA256SUMS"

echo "==> Building dinkydb v${PKG_VERSION} packages for: ${ARCHES}"

for arch in $ARCHES; do
  case "$arch" in
    arm64)
      TRIPLE="aarch64-unknown-linux-gnu"
      PKG_MULTIARCH="aarch64-linux-gnu"
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-aarch64-linux-gnu-gcc}"
      ;;
    amd64)
      TRIPLE="x86_64-unknown-linux-gnu"
      PKG_MULTIARCH="x86_64-linux-gnu"
      ;;
    *)
      echo "error: unsupported arch '$arch' (expected: arm64, amd64)" >&2
      exit 1
      ;;
  esac

  echo "==> Compiling release targets for ${arch} (${TRIPLE})..."
  cargo build --release --target "$TRIPLE" \
    -p dinky-cli \
    -p dinky-client \
    -p dinkydb-ffi \
    -p dinkydb-php

  BIN_DIR="$REPO_ROOT/target/$TRIPLE/release"
  for artifact in dinky dinky-client libdinkydb_ffi.so libdinkydb_php.so; do
    if [[ ! -f "$BIN_DIR/$artifact" ]]; then
      echo "error: missing expected release artifact: $BIN_DIR/$artifact" >&2
      exit 1
    fi
  done

  export PKG_ARCH="$arch"
  export PKG_MULTIARCH
  export PKG_BIN_DIR="$BIN_DIR"
  export PKG_PHP_SO="$BIN_DIR/libdinkydb_php.so"

  # nfpm does not expand ${VAR} inside contents[].src globs; render manifests via envsubst first.
  RENDERED_MAIN="$TMP_DIR/nfpm-${arch}.yaml"
  RENDERED_PHP="$TMP_DIR/nfpm-php85-${arch}.yaml"
  envsubst '${PKG_ARCH} ${PKG_VERSION} ${PKG_BIN_DIR} ${PKG_MULTIARCH}' \
    < packaging/nfpm.yaml > "$RENDERED_MAIN"
  envsubst '${PKG_ARCH} ${PKG_VERSION} ${PKG_PHP_SO}' \
    < packaging/nfpm-php85.yaml > "$RENDERED_PHP"

  echo "==> Packaging dinkydb (${arch}: .deb + .rpm)..."
  nfpm package -f "$RENDERED_MAIN" -p deb -t "$OUT_DIR"
  nfpm package -f "$RENDERED_MAIN" -p rpm -t "$OUT_DIR"

  echo "==> Packaging php8.5-dinkydb (${arch}: .deb)..."
  nfpm package -f "$RENDERED_PHP" -p deb -t "$OUT_DIR"
done

(
  cd "$OUT_DIR"
  sha256sum *.deb *.rpm > SHA256SUMS
)

echo "==> Built packages in $OUT_DIR:"
ls -lh "$OUT_DIR"
cat "$OUT_DIR/SHA256SUMS"
