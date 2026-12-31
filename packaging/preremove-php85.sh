#!/bin/sh
set -e

if [ "$1" = "remove" ]; then
  if command -v phpdismod >/dev/null 2>&1; then
    phpdismod -v 8.5 dinkydb || phpdismod dinkydb || true
  fi
  if [ -d /run/systemd/system ]; then
    systemctl try-reload-or-restart php8.5-fpm.service 2>/dev/null || true
  fi
fi
