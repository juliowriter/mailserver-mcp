#!/bin/sh
set -e
chown root:mailserver-mcp /etc/mailserver-mcp /etc/mailserver-mcp/config.toml
chmod 0750 /etc/mailserver-mcp
chmod 0640 /etc/mailserver-mcp/config.toml
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  # An upgrade restarts the service only if it was running.
  systemctl try-restart mailserver-mcp.service || true
fi
if grep -q 'mcp.example.com' /etc/mailserver-mcp/config.toml; then
  echo "Edit /etc/mailserver-mcp/config.toml, then run: mailserver-mcp check"
fi
