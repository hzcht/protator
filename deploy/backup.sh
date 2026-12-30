#!/usr/bin/env bash
# deploy/backup.sh - snapshot protator runtime state (queue, proven proofs,
# source index, candidate pool, config) into a local timestamped tarball and,
# when PROTATOR_BACKUP_REMOTE is set, copy it off-host with rsync.
#
# The tarball contains tokens/credentials from config.toml, hence umask 077
# and mode 0600-equivalent permissions on the destination directory.
set -u
export LC_ALL=C

DATA_DIR="${PROTATOR_DATA_DIR:-/opt/protator-soak/data}"
CFG="${PROTATOR_CONFIG:-/opt/protator-soak/config.toml}"
DEST="${PROTATOR_BACKUP_DIR:-/var/backups/protator}"
KEEP="${PROTATOR_BACKUP_KEEP:-7}"
REMOTE="${PROTATOR_BACKUP_REMOTE:-}"

case "$KEEP" in
    ''|*[!0-9]*)
        echo "backup: invalid PROTATOR_BACKUP_KEEP=$KEEP, using 7" >&2
        KEEP=7
        ;;
esac

umask 077
mkdir -p "$DEST" || { echo "backup: cannot create $DEST" >&2; exit 1; }

members=()
for f in proxy.lst good_proxies.last proven.idx sites.idx candidates.lst private.lst private_quota.json; do
    [ -f "$DATA_DIR/$f" ] && members+=("$f")
done
nfiles=${#members[@]}
args=()
if [ "${#members[@]}" -gt 0 ]; then
    args+=(-C "$DATA_DIR" "${members[@]}")
fi
if [ -f "$CFG" ]; then
    cfg_base="$(basename "$CFG")"
    # A leading dash would be parsed as a tar option.
    case "$cfg_base" in
        -*) cfg_base="./$cfg_base" ;;
    esac
    args+=(-C "$(dirname "$CFG")" "$cfg_base")
    nfiles=$((nfiles + 1))
fi
if [ "${#args[@]}" -eq 0 ]; then
    echo "backup: no state files found under $DATA_DIR or $CFG" >&2
    exit 1
fi

name="protator-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
tmp="$DEST/.$name.tmp"
cleanup() { [ -n "${tmp:-}" ] && rm -f "$tmp"; }
trap cleanup EXIT INT TERM
if ! tar -czf "$tmp" "${args[@]}"; then
    echo "backup: archive failed" >&2
    exit 1
fi
if ! mv -f "$tmp" "$DEST/$name"; then
    echo "backup: cannot install $DEST/$name" >&2
    exit 1
fi
tmp=""

# Keep only the newest $KEEP archives.
if [ "$KEEP" -gt 0 ]; then
    ls -1t "$DEST"/protator-*.tar.gz 2>/dev/null | tail -n +"$((KEEP + 1))" | while read -r old; do
        rm -f "$old"
    done
fi

rc=0
if [ -n "$REMOTE" ]; then
    if rsync -a --partial "$DEST/$name" "$REMOTE/" >/dev/null 2>&1; then
        echo "backup: copied off-host"
    else
        echo "backup: off-host copy failed" >&2
        rc=1
    fi
fi
echo "backup: wrote $name files=$nfiles"
exit "$rc"
