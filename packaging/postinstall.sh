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

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl try-restart dinkydb.service || true
fi
