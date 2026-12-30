#!/usr/bin/env bash
# Push the hourly validated-anonymous-proxy snapshot to the validated-proxies
# branch as a single orphan commit (force-pushed, so data commits never bloat
# history or trigger master CI). Run by protator-publish.timer.
set -euo pipefail

PUBLISH_DIR=${PUBLISH_DIR:-/opt/protator-soak/data/publish/validated_proxies}
# Dedicated data repository (not the engine repo): keeps data commits out of
# the engine history and gives the list its own stars and search traffic.
REPO_SLUG=${REPO_SLUG:-hzcht/protator-proxies}
BRANCH=${BRANCH:-main}
TOKEN_FILE=${TOKEN_FILE:-/etc/protator/publish.env}

if [ -z "${GITHUB_TOKEN:-}" ] && [ -f "$TOKEN_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  . "$TOKEN_FILE"
  set +a
fi
if [ -z "${GITHUB_TOKEN:-}" ]; then
  echo "publish: GITHUB_TOKEN is not configured, skipping"
  exit 0
fi
if [ ! -d "$PUBLISH_DIR" ]; then
  echo "publish: $PUBLISH_DIR does not exist, skipping"
  exit 0
fi
nonempty=0
for s in http https socks4 socks5; do
  if [ -s "$PUBLISH_DIR/$s.txt" ]; then nonempty=1; fi
done
if [ "$nonempty" != 1 ]; then
  echo "publish: no non-empty protocol files in $PUBLISH_DIR, skipping"
  exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
askpass="$work/askpass.sh"
cat > "$askpass" <<'EOF'
#!/bin/sh
case "$1" in
  *Username*) printf '%s\n' "x-access-token" ;;
  *) printf '%s\n' "$GITHUB_TOKEN" ;;
esac
EOF
chmod 700 "$askpass"

mkdir -p "$work/repo/validated_proxies"
cp -a "$PUBLISH_DIR"/. "$work/repo/validated_proxies/"
cd "$work/repo"
git init -q
git symbolic-ref HEAD "refs/heads/$BRANCH"
git remote add origin "https://github.com/${REPO_SLUG}.git"
git add validated_proxies
GIT_AUTHOR_NAME="protator-publish" \
GIT_AUTHOR_EMAIL="protator-publish@users.noreply.github.com" \
GIT_COMMITTER_NAME="protator-publish" \
GIT_COMMITTER_EMAIL="protator-publish@users.noreply.github.com" \
git commit -q -m "chore(publish): refresh validated anonymous proxies [skip ci]"
GIT_ASKPASS="$askpass" GIT_TERMINAL_PROMPT=0 \
  git push -q --force origin "HEAD:refs/heads/$BRANCH"
count=$(git ls-files | wc -l)
echo "publish: pushed $count files to $REPO_SLUG/validated_proxies ($BRANCH)"
