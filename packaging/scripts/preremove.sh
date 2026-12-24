#!/bin/sh
set -e
# $1 is "remove" (deb) or 0 (rpm) when this is not an upgrade.
if [ "$1" = remove ] || [ "$1" = 0 ]; then
  if [ -d /run/systemd/system ]; then
    systemctl disable --now mailserver-mcp.service || true
  fi
fi
