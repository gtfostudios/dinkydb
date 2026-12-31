#!/bin/sh
set -e

if command -v phpenmod >/dev/null 2>&1; then
  phpenmod -v 8.5 dinkydb || phpenmod dinkydb || true
fi

if [ -d /run/systemd/system ]; then
  systemctl try-reload-or-restart php8.5-fpm.service 2>/dev/null || true
fi
