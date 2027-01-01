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
# A deploy must be reproducible from a commit: a dirty tree builds an
# unreproducible binary that still reports the same version. Override only
# for a deliberate ad-hoc test.
ALLOW_DIRTY=${ALLOW_DIRTY:-0}

cd "$REPO"
if [ -d .git ] && [ -n "$(git status --porcelain)" ]; then
  if [ "$ALLOW_DIRTY" != "1" ]; then
    echo "deploy: refusing to build from a dirty tree at $(git rev-parse --short HEAD); commit first or set ALLOW_DIRTY=1" >&2
    git status --short >&2
    exit 1
  fi
  echo "deploy: WARNING building from a dirty tree (ALLOW_DIRTY=1)" >&2
fi
head_commit=""
if [ -d .git ]; then
  head_commit=$(git rev-parse --short=7 HEAD)
fi
mkdir -p bin
tmp="bin/.protator.$$"
trap 'rm -f "$tmp"' EXIT
go build -tags with_utls -o "$tmp" ./cmd/protator
chmod 0755 "$tmp"
mv -f "$tmp" bin/protator
trap - EXIT
echo "deploy: built $REPO/bin/protator"

# Prove what was installed: -version prints "X.Y.Z (commit, date[, dirty])"
# from the VCS metadata Go embeds at build time.
installed=$(./bin/protator -version 2>&1 | tail -n 1)
echo "deploy: installed $installed"
if [ -n "$head_commit" ]; then
  case "$installed" in
    *"($head_commit"*) ;;
    *)
      echo "deploy: installed binary does not report HEAD $head_commit" >&2
      exit 1
      ;;
  esac
fi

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
    ready_ok=0
    for _ in $(seq 1 15); do
      if curl -fsS --max-time 2 "$READY_URL" >/dev/null 2>&1; then
        echo "deploy: ready ($READY_URL)"
        ready_ok=1
        break
      fi
      sleep 1
    done
    if [ "$ready_ok" != 1 ]; then
      echo "deploy: $READY_URL not ready after 15s (service still running? check journal)" >&2
      exit 1
    fi
  fi
else
  echo "deploy: $UNIT.service is not enabled; binary installed, nothing restarted"
fi

# Fast gate-sync after restart: give the isolated home gate the fresh stable
# slice immediately instead of waiting up to 2 minutes for the
# protator-gate-sync timer. Non-fatal: the timer retries on its own schedule.
# Refresh the installed script from the checkout when running as root so a
# deploy cannot leave an older copy of the gate-sync protocol/config parser.
if [ "$(id -u)" = 0 ] && [ -f deploy/gate/protator-gate-sync.py ]; then
  install -m 0755 deploy/gate/protator-gate-sync.py /usr/local/sbin/protator-gate-sync
fi
if command -v protator-gate-sync >/dev/null 2>&1; then
  # The systemd unit loads /etc/protator/export.env via EnvironmentFile; a
  # direct call here must do the same or a token-protected export answers 401.
  if [ -r /etc/protator/export.env ]; then
    set -a
    . /etc/protator/export.env
    set +a
  fi
  if protator-gate-sync; then
    echo "deploy: gate-sync done"
  else
    echo "deploy: gate-sync failed (non-fatal, timer retries)" >&2
  fi
fi
