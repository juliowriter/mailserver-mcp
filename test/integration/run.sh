#!/usr/bin/env bash
# Runs the integration tests against one mail server in Docker.
#   test/integration/run.sh dovecot | stalwart
set -euo pipefail
cd "$(dirname "$0")"
kind="${1:-dovecot}"
name="mailserver-mcp-it-$kind"
certs="$(mktemp -d)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=localhost \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout "$certs/key.pem" -out "$certs/cert.pem" 2>/dev/null
chmod 755 "$certs"; chmod 644 "$certs"/*.pem

case "$kind" in
  dovecot)
    docker build -q -t "$name" dovecot
    docker run -d --rm --name "$name" -v "$certs:/certs:ro" -p 127.0.0.1:2993:993 -p 127.0.0.1:2587:587 "$name" ;;
  stalwart)
    docker run -d --rm --name "$name" -v "$certs:/certs:ro" -v "$PWD/stalwart/config.toml:/opt/stalwart/etc/config.toml:ro" \
      -p 127.0.0.1:2993:993 -p 127.0.0.1:2587:587 stalwartlabs/stalwart:v0.13 ;;
  *) echo "unknown server $kind" >&2; exit 2 ;;
esac
trap 'code=$?; [ $code -eq 0 ] || docker logs "$name" 2>&1 | tail -60; docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

for _ in $(seq 30); do
  openssl s_client -connect 127.0.0.1:2993 -CAfile "$certs/cert.pem" </dev/null >/dev/null 2>&1 && break
  sleep 1
done
cd ../..
IT_CA="$certs/cert.pem" go test -count=1 -timeout 120s -tags integration -v ./test/integration/
