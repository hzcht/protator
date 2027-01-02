import importlib.util
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "publish_proxies", Path(__file__).with_name("publish_proxies.py")
)
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)

SRC = "https://public.example/list.txt"
ALLOWED = {SRC}


def row(schema="http", host="1.2.3.4", port=8080, **kw):
    base = {
        "url": f"{schema}://{host}:{port}",
        "schema": schema,
        "host": host,
        "port": port,
        "source": SRC,
        "ok_total": 3,
        "consec_fails": 0,
        "latency_ms": 100,
        "proof_age_s": 60,
        "served": False,
        "checked": True,
    }
    base.update(kw)
    return base


class PublishScriptTest(unittest.TestCase):
    def test_filter_quality_credentials_and_sources(self):
        rows = [
            row(host="1.1.1.1", ok_total=0),
            row(host="1.1.1.2", consec_fails=1),
            row(host="1.1.1.3", latency_ms=12000),
            row(host="1.1.1.4", proof_age_s=4000),
            row(host="1.1.1.5", source="static://local.txt"),
            row(host="1.1.1.9", source="private://paid.txt"),
            row(host="1.1.1.6", source="https://other.example/list.txt"),
            row(host="1.1.1.7", url="http://user:pass@1.1.1.7:8080"),
            row(schema="vless", host="1.1.1.8", port=443),
            row(host="2.2.2.2", port=8081, latency_ms=50, ok_total=4),
            row(schema="socks5", host="3.3.3.3", port=1080, latency_ms=80, ok_total=2),
        ]
        sel = mod.select_rows(rows, ALLOWED, cap=1)
        self.assertEqual([mod.addr(r) for r in sel["http"]], ["2.2.2.2:8081"])
        self.assertEqual([mod.addr(r) for r in sel["socks5"]], ["3.3.3.3:1080"])
        self.assertEqual(sel["https"], [])
        self.assertEqual(sel["socks4"], [])

    def test_snapshot_files_and_stale_marker(self):
        now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
        rows = [
            row(host="4.4.4.4", port=8080),
            row(schema="socks5", host="5.5.5.5", port=1080),
        ]
        sel = mod.select_rows(rows, ALLOWED)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            counts = mod.write_snapshot(out, now, sel, False)
            self.assertEqual(counts["http"], 1)
            self.assertEqual((out / "http.txt").read_text(), "4.4.4.4:8080\n")
            self.assertEqual(
                (out / "all.txt").read_text(), "4.4.4.4:8080\n5.5.5.5:1080\n"
            )
            self.assertEqual(
                (out / "fast.txt").read_text(), "4.4.4.4:8080\n5.5.5.5:1080\n"
            )
            stats = json.loads((out / "stats.json").read_text())
            self.assertFalse(stats["stale"])
            self.assertEqual(stats["total"], 2)
            self.assertEqual(stats["fast_total"], 2)
            badge = json.loads((out / "badge.json").read_text())
            self.assertEqual(badge["message"], "2")
            proxies = json.loads((out / "proxies.json").read_text())
            self.assertEqual(len(proxies), 2)
            self.assertNotIn("source", proxies[0])
            self.assertIn("reliability", proxies[0])
            self.assertEqual(proxies[0]["ok_total"], 3)
            self.assertEqual(proxies[0]["fail_total"], 0)
            self.assertEqual(proxies[0]["reliability"], 0.8)
            self.assertIn("no credentials", (out / "README.md").read_text())
            self.assertIn("CC0 1.0", (out / "LICENSE").read_text())
            self.assertEqual(mod.read_previous_updated(out), now)
            (out / "README.md").write_text(mod.render_readme(now, counts, True))
            self.assertIn("STALE", (out / "README.md").read_text())

    def test_readme_raw_urls_for_orphan_root(self):
        now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
        counts = {"http": 1, "https": 0, "socks4": 0, "socks5": 0}
        old_branch, old_folder = mod.LIST_BRANCH, mod.REPO_FOLDER
        try:
            mod.LIST_BRANCH, mod.REPO_FOLDER = "proxies", ""
            text = mod.render_readme(now, counts, False)
            self.assertIn(
                "https://raw.githubusercontent.com/hzcht/protator/proxies/all.txt",
                text,
            )
            self.assertNotIn("//all.txt", text)
            mod.LIST_BRANCH, mod.REPO_FOLDER = "master", "protator-proxies"
            nested = mod.render_readme(now, counts, False)
            self.assertIn(
                "https://raw.githubusercontent.com/hzcht/protator/master/protator-proxies/all.txt",
                nested,
            )
        finally:
            mod.LIST_BRANCH, mod.REPO_FOLDER = old_branch, old_folder

    def test_push_creates_and_updates_orphan_branch_at_root(self):
        import os
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bare = tmp_path / "remote.git"
            subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
            # Seed master so the orphan branch must not inherit its files.
            seed = tmp_path / "seed"
            subprocess.run(["git", "init", "-q", str(seed)], check=True)
            env = os.environ.copy()
            env.update(
                {
                    "GIT_AUTHOR_NAME": "t",
                    "GIT_AUTHOR_EMAIL": "t@example.com",
                    "GIT_COMMITTER_NAME": "t",
                    "GIT_COMMITTER_EMAIL": "t@example.com",
                }
            )
            subprocess.run(
                ["git", "-C", str(seed), "remote", "add", "origin", str(bare)],
                check=True,
            )
            (seed / "main.txt").write_text("main\n")
            subprocess.run(["git", "-C", str(seed), "add", "-A"], check=True, env=env)
            subprocess.run(
                ["git", "-C", str(seed), "commit", "-q", "-m", "seed"],
                check=True,
                env=env,
            )
            subprocess.run(
                ["git", "-C", str(seed), "branch", "-M", "master"], check=True
            )
            subprocess.run(
                ["git", "-C", str(seed), "push", "-q", "origin", "master"],
                check=True,
                env=env,
            )

            out = tmp_path / "out"
            out.mkdir()
            (out / "all.txt").write_text("1.2.3.4:8080\n")
            (out / "stats.json").write_text("{}\n")
            old_remote = mod.LIST_REMOTE
            try:
                mod.LIST_REMOTE = str(bare)
                self.assertTrue(mod.push_to_github(out, "tok"))
                files = subprocess.run(
                    [
                        "git",
                        "--git-dir",
                        str(bare),
                        "ls-tree",
                        "--name-only",
                        "proxies",
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.split()
                self.assertIn("all.txt", files)
                self.assertIn("stats.json", files)
                self.assertNotIn("main.txt", files)
                self.assertNotIn("protator-proxies", files)
                # Second push updates the same branch.
                (out / "all.txt").write_text("5.6.7.8:3128\n")
                self.assertTrue(mod.push_to_github(out, "tok"))
                body = subprocess.run(
                    ["git", "--git-dir", str(bare), "show", "proxies:all.txt"],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout
                self.assertEqual(body, "5.6.7.8:3128\n")
            finally:
                mod.LIST_REMOTE = old_remote

    def test_read_config_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config.toml"
            cfg.write_text(
                '[server]\nadmin_listen = "127.0.0.1:19090"\nadmin_token = "tok"\n'
                '[collector]\nsites_file = "/opt/proj/config/sites.txt"\n',
                encoding="utf-8",
            )
            self.assertEqual(
                mod.read_config_value(cfg, "server", "admin_listen"), "127.0.0.1:19090"
            )
            self.assertEqual(mod.read_config_value(cfg, "server", "admin_token"), "tok")
            self.assertEqual(
                mod.read_config_value(cfg, "collector", "sites_file"),
                "/opt/proj/config/sites.txt",
            )


if __name__ == "__main__":
    unittest.main()
