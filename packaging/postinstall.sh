#!/bin/sh
set -e

if ! id -u dinkydb >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /var/lib/dinkydb --shell /usr/sbin/nologin dinkydb || true
fi

install -d -m 0750 -o dinkydb -g dinkydb /var/lib/dinkydb
install -d -m 0750 -o root -g dinkydb /etc/dinkydb
if [ -f /etc/dinkydb/dinkydb.toml ]; then
  chgrp dinkydb /etc/dinkydb/dinkydb.toml 2>/dev/null || true
fi

# Remove stale unmanaged /usr/local/bin/dinky (and companion symlinks pointing to it)
# when the packaged /usr/bin/dinky is present so PATH resolves cleanly to /usr/bin/dinky.
if [ -x /usr/bin/dinky ]; then
  for wrapper in dinkydump dinkyrestore dinkybackup dinkyexport dinkyadmin dinkycheck dinkytop dinkybench dinkydiff dinkykb dinkyd dinky-web dinkysync dinkypax; do
    if [ -L "/usr/local/bin/$wrapper" ]; then
      target="$(readlink "/usr/local/bin/$wrapper" 2>/dev/null || true)"
      case "$target" in
        dinky|/usr/local/bin/dinky)
          rm -f "/usr/local/bin/$wrapper"
          ;;
      esac
    fi
  done
  if [ -f /usr/local/bin/dinky ] || [ -L /usr/local/bin/dinky ]; then
    rm -f /usr/local/bin/dinky
  fi
  # Remove shadowed legacy /etc/systemd/system/dinkydb.service referencing /usr/local/bin/dinky
  # so systemd loads the packaged /lib/systemd/system/dinkydb.service unit cleanly.
  if [ -f /etc/systemd/system/dinkydb.service ] && [ ! -L /etc/systemd/system/dinkydb.service ] \
    && [ -f /lib/systemd/system/dinkydb.service ] \
    && grep -q '/usr/local/bin/dinky' /etc/systemd/system/dinkydb.service 2>/dev/null; then
    rm -f /etc/systemd/system/dinkydb.service
    if [ -L /etc/systemd/system/multi-user.target.wants/dinkydb.service ]; then
      ln -sf /lib/systemd/system/dinkydb.service /etc/systemd/system/multi-user.target.wants/dinkydb.service
    fi
  fi
fi

if command -v ldconfig >/dev/null 2>&1; then
  ldconfig 2>/dev/null || true
fi

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  if systemctl is-active --quiet dinkydb.service || systemctl is-failed --quiet dinkydb.service; then
    systemctl reset-failed dinkydb.service 2>/dev/null || true
    systemctl restart dinkydb.service || true
  else
    systemctl try-restart dinkydb.service || true
  fi
fi
