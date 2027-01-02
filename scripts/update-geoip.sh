#!/usr/bin/env bash
# update-geoip.sh - refresh the MaxMind GeoIP databases used by the checker.
#
# The databases are opened by the checker at startup, so set PROTATOR_RESTART=1
# (or run your service manager's restart after this script) for a new mmdb to
# take effect. MaxMind requires an account and the official geoipupdate tool
# (https://dev.maxmind.com/geoip/updating-databases); this script never
# downloads from unofficial mirrors.
#
# Usage:
#   GEOIPUPDATE_CONF=/etc/GeoIP.conf ./scripts/update-geoip.sh
#   GEOIPUPDATE_CONF=/etc/GeoIP.conf PROTATOR_RESTART=1 ./scripts/update-geoip.sh
set -euo pipefail

CONF="${GEOIPUPDATE_CONF:-/etc/GeoIP.conf}"
if ! command -v geoipupdate >/dev/null 2>&1; then
    echo "update-geoip.sh: geoipupdate is not installed (see https://dev.maxmind.com/geoip/updating-databases)" >&2
    exit 1
fi
if [ ! -r "$CONF" ]; then
    echo "update-geoip.sh: config $CONF is missing or unreadable" >&2
    exit 1
fi

geoipupdate -f "$CONF"
echo "update-geoip.sh: databases refreshed from $CONF"
if [ "${PROTATOR_RESTART:-0}" = "1" ]; then
    systemctl restart protator
    echo "update-geoip.sh: restarted protator"
else
    echo "update-geoip.sh: restart protator (PROTATOR_RESTART=1 or systemctl restart protator) to reopen the databases"
fi
