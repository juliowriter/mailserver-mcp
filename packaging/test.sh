#!/usr/bin/env bash
# Installs the packages in dist/ and checks that the service runs. For CI: it
# changes the machine it runs on.
set -euxo pipefail
[ "${CI:-}" = true ] || { echo "only for CI" >&2; exit 2; }
sudo apt-get install -y -qq fail2ban >/dev/null
sudo apt-get install -y ./dist/*_linux_amd64.deb
sudo sed -i 's#https://mcp.example.com#http://localhost:8090#' /etc/mailserver-mcp/config.toml
sudo systemctl start mailserver-mcp
for _ in $(seq 20); do curl -fsS http://localhost:8090/healthz && break; sleep 0.5; done
sudo systemctl is-active mailserver-mcp
sudo -u mailserver-mcp mailserver-mcp admin create Ana | grep '/admin/setup#'
curl -fsS http://localhost:8090/admin/login | grep -q 'Admin sign-in'
sudo sh -c 'test "$(stat -c %a:%U /var/lib/mailserver-mcp/server.key)" = 600:mailserver-mcp'
sudo sh -c 'test "$(stat -c %a:%G /etc/mailserver-mcp/config.toml)" = 640:mailserver-mcp'

# A failed sign-in must be found by the fail2ban filter.
for _ in 1 2 3; do curl -sS -o /dev/null -d 'email=x@example.org&password=wrong' http://localhost:8090/portal/login; done
sudo journalctl -u mailserver-mcp -o cat > /tmp/service.log
fail2ban-regex /tmp/service.log /etc/fail2ban/filter.d/mailserver-mcp.conf | tee /tmp/f2b
grep -Eq 'Failregex: 3 total' /tmp/f2b
systemd-analyze security --no-pager mailserver-mcp | tail -1

sudo apt-get install -y --reinstall ./dist/*_linux_amd64.deb   # an upgrade keeps settings and restarts
sleep 1; curl -fsS http://localhost:8090/healthz; grep -q localhost:8090 <(sudo cat /etc/mailserver-mcp/config.toml)
sudo apt-get remove -y mailserver-mcp
! systemctl is-active mailserver-mcp
sudo test -f /var/lib/mailserver-mcp/server.key

docker run --rm -v "$PWD/dist:/dist:ro" almalinux:9 sh -c 'dnf install -y -q /dist/*_linux_amd64.rpm && mailserver-mcp version && id mailserver-mcp && stat -c "%a %G" /etc/mailserver-mcp/config.toml | grep "640 mailserver-mcp"'

image=$(docker images --format '{{.Repository}}:{{.Tag}}' ghcr.io/juliowriter/mailserver-mcp | grep -m1 amd64)
sed 's#https://mcp.example.com#http://localhost:8099#; s#127.0.0.1:8090#0.0.0.0:8090#' packaging/config.toml > /tmp/config.toml; chmod 644 /tmp/config.toml
docker run -d --name msm --read-only --cap-drop ALL -p 127.0.0.1:8099:8090 -v /tmp/config.toml:/etc/mailserver-mcp/config.toml:ro "$image"
sleep 2; curl -fsS http://localhost:8099/healthz || { docker logs msm; exit 1; }
MCP_HOST=x docker compose -f packaging/docker/compose.yaml config -q
