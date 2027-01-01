#!/usr/bin/env bash
set -euo pipefail

# Universal Linux installer for the DinkyDB suite (`dinky-client` and `dinky` server/CLI).
#
# Usage:
#   bash packaging/install-linux.sh [--mode full|client|server] [--prefix /usr/local|$HOME/.local]
#                                   [--bin-dir <prebuilt_dir>] [--with-service]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

MODE="full"
if [[ "$(id -u)" -eq 0 ]]; then
  PREFIX="/usr/local"
else
  PREFIX="$HOME/.local"
fi
PREBUILT_DIR=""
INSTALL_SERVICE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --bin-dir) PREBUILT_DIR="$2"; shift 2 ;;
    --with-service) INSTALL_SERVICE=1; shift ;;
    -h|--help)
      cat <<'EOF'
Usage: install-linux.sh [OPTIONS]
  --mode full|client|server   What to install (default: full = dinky + dinky-client)
  --prefix <DIR>              Install prefix (default: /usr/local as root, ~/.local otherwise)
  --bin-dir <DIR>             Directory containing prebuilt dinky / dinky-client binaries
  --with-service              Install & reload systemd dinkydb.service (requires root, mode=full|server)
EOF
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

case "$MODE" in
  full|client|server) ;;
  *) echo "Invalid --mode '$MODE' (expected: full, client, server)" >&2; exit 2 ;;
esac

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH_DIR="linux-x86_64" ;;
  aarch64|arm64) ARCH_DIR="linux-aarch64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

resolve_bin() {
  local name="$1"
  local candidate
  for candidate in \
    "${PREBUILT_DIR:+$PREBUILT_DIR/$name}" \
    "$SCRIPT_DIR/$name" \
    "$REPO_ROOT/dist/$ARCH_DIR/$name" \
    "$REPO_ROOT/target/release/$name"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

BIN_DST="$PREFIX/bin"
mkdir -p "$BIN_DST"

if [[ "$MODE" == "full" || "$MODE" == "client" ]]; then
  if ! CLIENT_SRC="$(resolve_bin dinky-client)"; then
    echo "==> Building dinky-client (release)..."
    (cd "$REPO_ROOT" && cargo build --release -p dinky-client)
    CLIENT_SRC="$REPO_ROOT/target/release/dinky-client"
  fi
  install -m 0755 "$CLIENT_SRC" "$BIN_DST/dinky-client"
  echo "==> Installed: $BIN_DST/dinky-client"

  CFG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/dinky-client"
  if [[ "$(id -u)" -eq 0 ]]; then
    CFG_DIR="/etc/dinky-client"
  fi
  if [[ ! -f "$CFG_DIR/dinky-client.toml" && -f "$REPO_ROOT/config/dinky-client.example.toml" ]]; then
    mkdir -p "$CFG_DIR"
    install -m 0644 "$REPO_ROOT/config/dinky-client.example.toml" "$CFG_DIR/dinky-client.toml"
    echo "==> Seeded default client config: $CFG_DIR/dinky-client.toml"
  fi
fi

if [[ "$MODE" == "full" || "$MODE" == "server" ]]; then
  if ! DINKY_SRC="$(resolve_bin dinky)"; then
    echo "==> Building dinky (release)..."
    (cd "$REPO_ROOT" && cargo build --release -p dinky-cli)
    DINKY_SRC="$REPO_ROOT/target/release/dinky"
  fi
  install -m 0755 "$DINKY_SRC" "$BIN_DST/dinky"
  echo "==> Installed: $BIN_DST/dinky"

  # Multi-call argv[0] companion wrapper symlinks sharing the single `dinky` binary
  for wrapper in dinkydump dinkyrestore dinkybackup dinkyexport dinkyadmin dinkycheck dinkytop dinkybench dinkydiff dinkykb dinkyd dinky-web dinkysync dinkypax; do
    ln -sf dinky "$BIN_DST/$wrapper"
  done
  echo "==> Installed companion symlinks: dinkydump, dinkyrestore, dinkybackup, dinkyexport, dinkyadmin, dinkycheck, dinkytop, dinkybench, dinkydiff, dinkykb, dinkyd, dinky-web, dinkysync, dinkypax"

  # Install desktop launcher + scalable icon for GNOME/KDE (`dinky-web --open`)
  if [[ "$(id -u)" -eq 0 ]]; then
    SHARE_DST="$PREFIX/share"
  else
    SHARE_DST="${XDG_DATA_HOME:-$HOME/.local/share}"
  fi
  if [[ -f "$SCRIPT_DIR/dinky-web.desktop" ]]; then
    mkdir -p "$SHARE_DST/applications"
    sed "s|/usr/bin/dinky-web|$BIN_DST/dinky-web|g" "$SCRIPT_DIR/dinky-web.desktop" > "$SHARE_DST/applications/dinky-web.desktop"
    chmod 0644 "$SHARE_DST/applications/dinky-web.desktop"
    if [[ -f "$REPO_ROOT/crates/dinkydb-web/assets/icons/icon-512.svg" ]]; then
      mkdir -p "$SHARE_DST/icons/hicolor/scalable/apps"
      install -m 0644 "$REPO_ROOT/crates/dinkydb-web/assets/icons/icon-512.svg" "$SHARE_DST/icons/hicolor/scalable/apps/dinkydb.svg"
    fi
    echo "==> Installed desktop launcher: $SHARE_DST/applications/dinky-web.desktop"
  fi

  if [[ "$INSTALL_SERVICE" -eq 1 ]]; then
    if [[ "$(id -u)" -ne 0 ]]; then
      echo "error: --with-service requires root (re-run with sudo)" >&2
      exit 1
    fi
    install -m 0644 "$SCRIPT_DIR/dinkydb.service" /etc/systemd/system/dinkydb.service
    sed -i "s|/usr/bin/dinky|$BIN_DST/dinky|g" /etc/systemd/system/dinkydb.service
    if [[ ! -f /etc/dinkydb/dinkydb.toml && -f "$REPO_ROOT/config/dinkydb.example.toml" ]]; then
      install -d -m 0750 /etc/dinkydb
      install -m 0640 "$REPO_ROOT/config/dinkydb.example.toml" /etc/dinkydb/dinkydb.toml
    fi
    sh "$SCRIPT_DIR/postinstall.sh"
    echo "==> Installed systemd unit: /etc/systemd/system/dinkydb.service"
  fi
fi

if [[ ":$PATH:" != *":$BIN_DST:"* ]]; then
  echo "==> Note: add '$BIN_DST' to your PATH (e.g. export PATH=\"$BIN_DST:\$PATH\")"
fi
if [[ -x "$BIN_DST/dinky-client" ]]; then
  "$BIN_DST/dinky-client" --version
fi
if [[ -x "$BIN_DST/dinky" ]]; then
  "$BIN_DST/dinky" --version
fi
