#!/bin/sh
set -e

if [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then
  systemctl stop dinkydb.service || true
  systemctl disable dinkydb.service || true
fi
