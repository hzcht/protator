#!/usr/bin/env bash
# Build protator from the checkout and atomically install the binary.
# Defaults target the build server layout (REPO=/opt/proj, unit=protator).
#   REPO=/opt/proj UNIT=protator READY_URL=http://127.0.0.1:9090/ready ./deploy/deploy.sh
# Restarts the systemd unit only when it is installed and enabled; a first
# install is:
#   sudo install -m 0644 deploy/protator.service /etc/systemd/system/protator.service
#   sudo systemctl daemon-reload && sudo systemctl enable --now protator
set -euo pipefail

REPO=${REPO:-/opt/proj}
UNIT=${UNIT:-protator}
CONFIG=${CONFIG:-config/config.toml}

cd "$REPO"
mkdir -p bin
tmp="bin/.protator.$$"
trap 'rm -f "$tmp"' EXIT
go build -tags with_utls -o "$tmp" ./main
chmod 0755 "$tmp"
mv -f "$tmp" bin/protator
trap - EXIT
echo "deploy: built $REPO/bin/protator"

# Validate the installed config before touching a running service.
if ./bin/protator -check -config "$CONFIG" >/dev/null 2>&1; then
  echo "deploy: config check OK"
else
  echo "deploy: config check FAILED (run: ./bin/protator -check -config $CONFIG)" >&2
  exit 1
fi

if command -v systemctl >/dev/null 2>&1 &&
  systemctl is-enabled "$UNIT.service" >/dev/null 2>&1; then
  systemctl restart "$UNIT.service"
  echo "deploy: restarted $UNIT.service"
  if [ -n "${READY_URL:-}" ]; then
    for _ in $(seq 1 15); do
      if curl -fsS --max-time 2 "$READY_URL" >/dev/null 2>&1; then
        echo "deploy: ready ($READY_URL)"
        exit 0
      fi
      sleep 1
    done
    echo "deploy: $READY_URL not ready after 15s (service still running? check journal)" >&2
    exit 1
  fi
else
  echo "deploy: $UNIT.service is not enabled; binary installed, nothing restarted"
fi
