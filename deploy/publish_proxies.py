#!/usr/bin/env python3
"""Publish quality anonymous proxies to a dedicated GitHub list repository.

This is an external script on purpose: the protator binary never talks to
GitHub and knows nothing about publication. It reads the running instance's
admin API (scope=checked, jsonl), keeps only credential-free
http/https/socks4/socks5 rows from public sites.txt sources, writes the
snapshot and commits it into an orphan LIST_BRANCH (default `proxies`) of the
same repository; files sit at the branch root (set LIST_FOLDER to nest them).
Master only carries a stub README under protator-proxies/.

Secrets (admin_token, GITHUB_TOKEN, webhook URL) are never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows dev/test runners have no fcntl; the timer runs on Linux
    fcntl = None

SCHEMAS = ("http", "https", "socks4", "socks5")
FRESH_SECONDS = 30 * 60
MAX_HOLD_SECONDS = 6 * 3600
MAX_LATENCY_MS = int(os.environ.get("PUBLISH_MAX_LATENCY_MS", "10000"))
MIN_OK_TOTAL = int(os.environ.get("PUBLISH_MIN_OK", "1"))
MAX_PER_SCHEMA = int(os.environ.get("PUBLISH_MAX_PER_SCHEMA", "500"))
FAST_MIN_OK = int(os.environ.get("PUBLISH_FAST_MIN_OK", "1"))
FAST_MAX_LATENCY_MS = int(os.environ.get("PUBLISH_FAST_MAX_LATENCY_MS", "3000"))
LIST_REPO = os.environ.get("LIST_REPO_SLUG", "hzcht/protator")
LIST_BRANCH = os.environ.get("LIST_BRANCH", "proxies")
REPO_FOLDER = os.environ.get("LIST_FOLDER", "").strip("/")
LIST_REMOTE = os.environ.get("LIST_REMOTE", "")
PUBLISH_DIR = Path(
    os.environ.get("PUBLISH_DIR", "/opt/protator-soak/data/publish/protator-proxies")
)
CONFIG_PATH = Path(os.environ.get("PROTATOR_CONFIG", "/opt/protator-soak/config.toml"))
ADMIN_URL = os.environ.get("PROTATOR_ADMIN_URL", "")
TOKEN_FILE = Path(os.environ.get("PUBLISH_TOKEN_FILE", "/etc/protator/publish.env"))
LOCK_PATH = Path(os.environ.get("PUBLISH_LOCK", "/run/protator-publish/publish.lock"))
ALERT_STATE = Path(
    os.environ.get("PUBLISH_ALERT_STATE", "/run/protator-publish/alerted")
)
EXCLUDE_ENV = os.environ.get("PUBLISH_EXCLUDE_SOURCES", "")

LICENSE_TEXT = """CC0 1.0 Universal (public domain dedication)

The proxy list data in this directory is dedicated to the public domain
under CC0 1.0 Universal:
https://creativecommons.org/publicdomain/zero/1.0/

No warranty is provided; entries are third-party hosts and validity can
change at any time.
"""


def read_config_value(path: Path, section: str, key: str, default: str = "") -> str:
    """Minimal TOML scalar reader for the few keys this external script needs."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return default
    cur = None
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = line[1:-1].strip()
            continue
        if cur != section:
            continue
        m = re.match(rf"^{re.escape(key)}\s*=\s*(.+)$", line)
        if not m:
            continue
        val = m.group(1).split("#", 1)[0].strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        return val
    return default


def load_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip("\"'")
    except OSError:
        pass
    return out


def admin_target() -> tuple[str, str]:
    listen = read_config_value(CONFIG_PATH, "server", "admin_listen", "127.0.0.1:9090")
    token = read_config_value(CONFIG_PATH, "server", "admin_token", "")
    base = ADMIN_URL or f"http://{listen}"
    return base.rstrip("/"), token


def fetch_checked_rows(base: str, token: str) -> list[dict]:
    url = base + "/api/proxies?scope=checked&format=jsonl&limit=100000"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/x-ndjson",
            "User-Agent": "protator-publish/1",
            **({"Authorization": f"Bearer {token}"} if token else {}),
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=20) as resp:
        body = resp.read(32 << 20).decode("utf-8", "replace")
    rows = []
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def load_allowed_sources(sites_file: Path, extra_exclude: str = "") -> set[str]:
    exclude = {s.strip() for s in extra_exclude.split(",") if s.strip()}
    allowed: set[str] = set()
    try:
        lines = sites_file.read_text(encoding="utf-8-sig").splitlines()
    except OSError as exc:
        print(f"publish: read sources {sites_file}: {exc}", file=sys.stderr)
        return allowed
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("static://"):
            continue
        if line in exclude or line.startswith("private://"):
            continue
        allowed.add(line)
    return allowed


def is_anonymous_url(row: dict) -> bool:
    try:
        parts = urllib.parse.urlsplit(str(row.get("url", "")))
    except ValueError:
        return False
    if (
        parts.scheme not in SCHEMAS
        or parts.username is not None
        or parts.password is not None
    ):
        return False
    if "@" in (parts.netloc or ""):
        return False
    return True


def row_host_port(row: dict) -> tuple[str, int] | None:
    host = str(row.get("host", "")).strip().strip("[]")
    if not host or "@" in host:
        return None
    try:
        port = int(row.get("port", 0))
    except (TypeError, ValueError):
        return None
    if port <= 0 or port > 65535:
        return None
    if ":" in host:
        host = f"[{host}]"
    return host, port


def eligible_row(row: dict, allowed: set[str], now: float | None = None) -> bool:
    del now  # proof_age_s is supplied by the admin API already
    schema = row.get("schema")
    if schema not in SCHEMAS:
        return False
    if row.get("source", "") not in allowed:
        return False
    if not is_anonymous_url(row):
        return False
    if row_host_port(row) is None:
        return False
    try:
        ok_total = int(row.get("ok_total", 0))
        consec = int(row.get("consec_fails", 0))
        latency = int(row.get("latency_ms", 0))
        age = float(row.get("proof_age_s", 1e9))
    except (TypeError, ValueError):
        return False
    if ok_total < MIN_OK_TOTAL or consec != 0:
        return False
    if age > FRESH_SECONDS:
        return False
    if latency <= 0 or latency > MAX_LATENCY_MS:
        return False
    return True


def select_rows(
    rows: list[dict], allowed: set[str], cap: int = MAX_PER_SCHEMA
) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {s: [] for s in SCHEMAS}
    for row in rows:
        if eligible_row(row, allowed):
            out[row["schema"]].append(row)
    for schema in SCHEMAS:
        items = out[schema]
        items.sort(
            key=lambda r: (
                -int(r.get("ok_total", 0)),
                int(r.get("latency_ms", 0)),
                str(r.get("host", "")),
                int(r.get("port", 0)),
            )
        )
        if cap > 0:
            items = items[:cap]
        out[schema] = items
    return out


def addr(row: dict) -> str:
    hp = row_host_port(row)
    if hp is None:
        return ""
    return f"{hp[0]}:{hp[1]}"


def fast_rows(selected: dict[str, list[dict]]) -> list[dict]:
    out: list[dict] = []
    for schema in SCHEMAS:
        for row in selected.get(schema, []):
            try:
                if (
                    int(row.get("ok_total", 0)) >= FAST_MIN_OK
                    and 0 < int(row.get("latency_ms", 0)) <= FAST_MAX_LATENCY_MS
                ):
                    out.append(row)
            except (TypeError, ValueError):
                continue
    return out


def render_readme(
    now: datetime, counts: dict[str, int], stale: bool, fast_total: int = 0
) -> str:
    total = sum(counts.values())
    raw = f"https://raw.githubusercontent.com/{LIST_REPO}/{LIST_BRANCH}/"
    if REPO_FOLDER:
        raw += f"{REPO_FOLDER}/"
    lines = [
        "# Free proxy list — validated anonymous HTTP, HTTPS, SOCKS4 and SOCKS5",
        "",
    ]
    if stale:
        lines.append(
            "> **STALE:** no fresh proxies passed validation for more than 6 hours; the files below are the last known list."
        )
    else:
        lines.append(
            "> Updated every 10 minutes. Every entry passed anonymity and connectivity checks; no credentials are included."
        )
    lines += [
        "",
        f"Updated (UTC): {now.strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "",
        "## Download",
        "",
    ]
    lines.append(f"- [all.txt]({raw}all.txt)")
    lines.append(
        f"- [fast.txt]({raw}fast.txt) — {fast_total} proxies "
        f"({FAST_MIN_OK}+ successful checks, latency ≤ {FAST_MAX_LATENCY_MS} ms)"
    )
    lines.append(
        f"- [proxies.json]({raw}proxies.json) — schema/host/port/country/latency metadata"
    )
    lines.append(f"- [badge.json]({raw}badge.json) — shields.io endpoint badge")
    for s in SCHEMAS:
        lines.append(f"- [{s}.txt]({raw}{s}.txt) — {counts.get(s, 0)} proxies")
    lines += [
        "",
        "One `host:port` per line. `stats.json` carries counts and the stale flag.",
        "",
        "| Protocol | Proxies |",
        "| --- | ---: |",
    ]
    for s in SCHEMAS:
        lines.append(f"| {s} | {counts.get(s, 0)} |")
    lines += [
        f"| **Total** | **{total}** |",
        f"| fast (≤{FAST_MAX_LATENCY_MS} ms, ≥{FAST_MIN_OK} checks) | {fast_total} |",
        "",
        "## Validation",
        "",
        "Entries come only from public sources listed in protator's `sites.txt` (never local files or subscription imports) and contain no credentials. Selection: proof of life within 30 minutes, at least 1 successful check with zero serving failure streaks, latency within budget, ranked by successful checks then latency, capped per protocol.",
        "",
        "Built by [protator](https://github.com/hzcht/protator), a self-hosted rotating proxy collector and forward proxy.",
        "",
        "## Responsible use, abuse and takedown",
        "",
        "Provided for testing, research and personal use only. Use of any proxy is at the user's own responsibility. These are third-party hosts not operated by this project. To report abuse or request removal, open an issue at "
        f"https://github.com/{LIST_REPO}/issues or contact the maintainer via https://github.com/hzcht.",
        "",
        "Data in this directory is dedicated to the public domain under CC0 1.0 (see `LICENSE`).",
        "",
    ]
    return "\n".join(lines)


def render_stats(
    now: datetime, counts: dict[str, int], stale: bool, fast_total: int = 0
) -> str:
    doc = {
        "updated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "stale": stale,
        "total": sum(counts.values()),
        "fast_total": fast_total,
        "protocols": {s: counts.get(s, 0) for s in SCHEMAS},
    }
    return json.dumps(doc, indent=2) + "\n"


def render_badge(total: int, stale: bool) -> str:
    doc = {
        "schemaVersion": 1,
        "label": "validated proxies",
        "message": f"{total} stale" if stale else str(total),
        "color": "orange" if stale else "brightgreen",
    }
    return json.dumps(doc, indent=2) + "\n"


def render_proxies_json(selected: dict[str, list[dict]]) -> str:
    entries: list[dict] = []
    for schema in SCHEMAS:
        for row in selected.get(schema, []):
            hp = row_host_port(row)
            if hp is None:
                continue
            ok_total = int(row.get("ok_total", 0) or 0)
            fail_total = int(row.get("fail_total", 0) or 0)
            reliability = round((ok_total + 1) / (ok_total + fail_total + 2), 3)
            entries.append(
                {
                    "schema": schema,
                    "host": hp[0],
                    "port": hp[1],
                    "country": str(row.get("country", "") or ""),
                    "asn": str(row.get("asn", "") or ""),
                    "latency_ms": int(row.get("latency_ms", 0) or 0),
                    "reliability": reliability,
                    "ok_total": ok_total,
                    "fail_total": fail_total,
                    "served": bool(row.get("served", False)),
                    "checked": bool(row.get("checked", False)),
                    "proof_age_s": int(float(row.get("proof_age_s", 0) or 0)),
                }
            )
    return json.dumps(entries, indent=2) + "\n"


def read_previous_updated(out_dir: Path) -> datetime | None:
    try:
        for line in (out_dir / "README.md").read_text(encoding="utf-8").splitlines():
            m = re.match(r"^Updated \(UTC\): (.+)$", line.strip())
            if m:
                return datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(
                    tzinfo=timezone.utc
                )
    except (OSError, ValueError):
        pass
    return None


def read_previous_counts(out_dir: Path) -> dict[str, int]:
    try:
        doc = json.loads((out_dir / "stats.json").read_text(encoding="utf-8"))
        proto = doc.get("protocols", {})
        return {s: int(proto.get(s, 0)) for s in SCHEMAS}
    except (OSError, ValueError, TypeError):
        return {s: 0 for s in SCHEMAS}


def atomic_write(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".publish-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def write_snapshot(
    out_dir: Path, now: datetime, selected: dict[str, list[dict]], stale: bool
) -> dict[str, int]:
    counts: dict[str, int] = {}
    all_lines: list[str] = []
    out_dir.mkdir(parents=True, exist_ok=True)
    for schema in SCHEMAS:
        lines = [addr(r) for r in selected.get(schema, []) if addr(r)]
        counts[schema] = len(lines)
        all_lines.extend(lines)
        atomic_write(out_dir / f"{schema}.txt", "".join(line + "\n" for line in lines))
    fast = fast_rows(selected)
    fast_lines = [addr(r) for r in fast if addr(r)]
    atomic_write(out_dir / "all.txt", "".join(line + "\n" for line in all_lines))
    atomic_write(out_dir / "fast.txt", "".join(line + "\n" for line in fast_lines))
    atomic_write(out_dir / "proxies.json", render_proxies_json(selected))
    atomic_write(
        out_dir / "README.md", render_readme(now, counts, stale, len(fast_lines))
    )
    atomic_write(
        out_dir / "stats.json", render_stats(now, counts, stale, len(fast_lines))
    )
    atomic_write(out_dir / "badge.json", render_badge(sum(counts.values()), stale))
    atomic_write(out_dir / "LICENSE", LICENSE_TEXT)
    return counts


def send_webhook(kind: str, severity: str, message: str) -> bool:
    url = os.environ.get("PROTATOR_ALERT_WEBHOOK", "") or read_config_value(
        CONFIG_PATH, "alerts", "webhook_url", ""
    )
    if not url:
        return False
    payload = json.dumps(
        {
            "kind": kind,
            "severity": severity,
            "message": message,
            "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    ).encode()
    req = urllib.request.Request(
        url, data=payload, method="POST", headers={"Content-Type": "application/json"}
    )
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=5) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        print(f"publish: webhook {kind} failed: {type(exc).__name__}", file=sys.stderr)
        return False


def repo_remote_url() -> str:
    return LIST_REMOTE or f"https://github.com/{LIST_REPO}.git"


def snapshot_target(repo_dir: Path) -> Path:
    return repo_dir / REPO_FOLDER if REPO_FOLDER else repo_dir


def sync_snapshot(out_dir: Path, target: Path) -> None:
    """Replace the published files in target with the snapshot directory.

    For a root-level orphan branch target is the repository root, so .git is
    preserved and only published files are replaced.
    """
    target.mkdir(parents=True, exist_ok=True)
    for child in list(target.iterdir()):
        if child.name == ".git":
            continue
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()
    for item in sorted(out_dir.iterdir()):
        if item.is_file() and not item.name.startswith("."):
            shutil.copy2(item, target / item.name)


def push_to_github(out_dir: Path, token: str, dry_run: bool = False) -> bool:
    if not token:
        print("publish: GITHUB_TOKEN is not configured, skipping push")
        return False
    if dry_run:
        print("publish: dry-run, skipping push")
        return True
    work = Path(tempfile.mkdtemp(prefix="protator-publish-"))
    try:
        repo_dir = work / "repo"
        askpass = work / "askpass.sh"
        askpass.write_text(
            "#!/bin/sh\n"
            'case "$1" in\n'
            '  *Username*) printf "%s\\n" "x-access-token" ;;\n'
            '  *) printf "%s\\n" "$GITHUB_TOKEN" ;;\n'
            "esac\n",
            encoding="utf-8",
        )
        os.chmod(askpass, 0o700)
        env = os.environ.copy()
        env["GITHUB_TOKEN"] = token
        env["GIT_ASKPASS"] = str(askpass)
        env["GIT_TERMINAL_PROMPT"] = "0"
        env.update(
            {
                "GIT_AUTHOR_NAME": "protator-publish",
                "GIT_AUTHOR_EMAIL": "protator-publish@users.noreply.github.com",
                "GIT_COMMITTER_NAME": "protator-publish",
                "GIT_COMMITTER_EMAIL": "protator-publish@users.noreply.github.com",
            }
        )

        def run(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
            # Before the clone the repository directory does not exist yet;
            # run that first git command from the temporary work directory.
            cwd = repo_dir if repo_dir.exists() else work
            return subprocess.run(
                args,
                cwd=cwd,
                env=env,
                check=check,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

        run("git", "init", "-q", str(repo_dir))
        run("git", "remote", "add", "origin", repo_remote_url())
        fetched = run(
            "git", "fetch", "-q", "--depth", "1", "origin", LIST_BRANCH, check=False
        )
        if fetched.returncode == 0:
            run("git", "checkout", "-q", "-B", LIST_BRANCH, "FETCH_HEAD")
        else:
            # First publish: the orphan branch does not exist yet. A shared
            # repository history is never inherited.
            run("git", "checkout", "-q", "--orphan", LIST_BRANCH)
        target = snapshot_target(repo_dir)
        sync_snapshot(out_dir, target)
        run("git", "add", "-A")
        if run("git", "diff", "--cached", "--quiet", check=False).returncode == 0:
            print(f"publish: {LIST_REPO}/{LIST_BRANCH} unchanged, no commit")
            return True
        run(
            "git",
            "commit",
            "-q",
            "-m",
            "chore(publish): refresh anonymous proxy list [skip ci]",
        )
        try:
            run("git", "push", "-q", "origin", f"HEAD:{LIST_BRANCH}")
        except subprocess.CalledProcessError:
            run("git", "pull", "-q", "--rebase", "origin", LIST_BRANCH)
            run("git", "push", "-q", "origin", f"HEAD:{LIST_BRANCH}")
        where = f"{REPO_FOLDER}/" if REPO_FOLDER else ""
        print(
            f"publish: pushed {counts_files(target)} files to {LIST_REPO}@{LIST_BRANCH}/{where}"
        )
        return True
    except subprocess.CalledProcessError as exc:
        print(
            f"publish: git {' '.join(exc.cmd)} failed ({exc.returncode})",
            file=sys.stderr,
        )
        return False
    finally:
        shutil.rmtree(work, ignore_errors=True)


def counts_files(directory: Path) -> int:
    return sum(1 for p in directory.iterdir() if p.is_file())


def run() -> int:
    lock = None
    if fcntl is not None:
        LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
        lock = open(LOCK_PATH, "w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("publish: another run is in progress, skipping")
            lock.close()
            return 0

    now = datetime.now(timezone.utc).replace(microsecond=0)
    sites_file = Path(
        read_config_value(
            CONFIG_PATH, "collector", "sites_file", "/opt/proj/config/sites.txt"
        )
    )
    allowed = load_allowed_sources(sites_file, EXCLUDE_ENV)
    rows: list[dict] = []
    try:
        base, token = admin_target()
        rows = fetch_checked_rows(base, token)
    except (
        urllib.error.URLError,
        urllib.error.HTTPError,
        TimeoutError,
        OSError,
        ValueError,
    ) as exc:
        print(f"publish: admin fetch failed: {type(exc).__name__}", file=sys.stderr)
    selected = select_rows(rows, allowed)
    total = sum(len(v) for v in selected.values())

    if total == 0:
        prev = read_previous_updated(PUBLISH_DIR)
        if prev is None:
            print("publish: no eligible anonymous proxies and no previous snapshot")
            return 0
        age = (now - prev).total_seconds()
        if age < MAX_HOLD_SECONDS:
            if rows:
                print(
                    f"publish: no eligible anonymous proxies; keeping previous files ({int(age // 60)}m old)"
                )
                return 0
            # Admin fetch failed: treat as hold only once past max-hold.
            print(
                f"publish: admin unavailable; keeping previous files ({int(age // 60)}m old)"
            )
            return 0
        counts = read_previous_counts(PUBLISH_DIR)
        # Keep protocol files, only mark README/stats/badge stale.
        atomic_write(PUBLISH_DIR / "README.md", render_readme(prev, counts, True))
        atomic_write(PUBLISH_DIR / "stats.json", render_stats(prev, counts, True))
        atomic_write(
            PUBLISH_DIR / "badge.json", render_badge(sum(counts.values()), True)
        )
        if not ALERT_STATE.exists():
            ALERT_STATE.parent.mkdir(parents=True, exist_ok=True)
            ALERT_STATE.write_text(now.strftime("%Y-%m-%dT%H:%M:%SZ"), encoding="utf-8")
            send_webhook(
                "publish_hold",
                "warning",
                f"validated proxy publication has no fresh entries for {int(age // 60)}m",
            )
        print(f"publish: HOLD {age / 3600:.1f}h without fresh entries; marked stale")
        envfile = load_env_file(TOKEN_FILE)
        push_to_github(
            PUBLISH_DIR,
            os.environ.get("GITHUB_TOKEN", "") or envfile.get("GITHUB_TOKEN", ""),
            dry_run=os.environ.get("PUBLISH_DRY_RUN", "") == "1",
        )
        return 0

    counts = write_snapshot(PUBLISH_DIR, now, selected, False)
    try:
        ALERT_STATE.unlink()
    except OSError:
        pass
    print(
        "publish: wrote {} proxies (http={} https={} socks4={} socks5={}) to {}".format(
            total,
            counts["http"],
            counts["https"],
            counts["socks4"],
            counts["socks5"],
            PUBLISH_DIR,
        )
    )
    envfile = load_env_file(TOKEN_FILE)
    push_to_github(
        PUBLISH_DIR,
        os.environ.get("GITHUB_TOKEN", "") or envfile.get("GITHUB_TOKEN", ""),
        dry_run=os.environ.get("PUBLISH_DRY_RUN", "") == "1",
    )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Publish validated anonymous proxies")
    parser.add_argument(
        "--dry-run", action="store_true", help="write local files, skip git push"
    )
    args = parser.parse_args(argv)
    if args.dry_run:
        os.environ["PUBLISH_DRY_RUN"] = "1"
    return run()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
