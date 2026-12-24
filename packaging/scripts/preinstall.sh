#!/bin/sh
set -e
if ! getent passwd mailserver-mcp >/dev/null; then
  useradd --system --user-group --home-dir /var/lib/mailserver-mcp --no-create-home --shell /usr/sbin/nologin mailserver-mcp
fi
